use std::collections::HashSet;
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use ::http::uri::PathAndQuery;
use ::http::{HeaderMap, header};
use agent_core::prelude::AssertSize;
use anyhow::anyhow;
use frozen_collections::Len;
use futures_util::FutureExt;
use headers::HeaderMapExt;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use opentelemetry::KeyValue;
use rand::RngExt;
use rand::seq::{IndexedRandom, IteratorRandom};
use tracing::{debug, trace};
use types::agent::*;
use types::discovery::*;

use crate::cel::{BackendContext, RequestTime};
use crate::client::{ApplicationTransport, HboneHeaders, HboneSourceRole, Transport};
use crate::http::backendtls::{
	BackendTLS, BackendTLSSource, SpiffeBackendTLS, VersionedBackendTLS,
};
use crate::http::buffer::Buffer;
use crate::http::ext_proc::{ExtProcRequest, InferenceRoutingDestinationMode};
use crate::http::filters::{AutoHostname, BackendRequestTimeout};
use crate::http::substrate::{ActorIdentity, EgressRequestProtocol};
use crate::http::transformation_cel::Transformation;
use crate::http::x_headers::TRACEPARENT;
use crate::http::{
	Authority, HeaderName, HeaderValue, Request, Response, Scheme, StatusCode, Uri, auth, filters,
	merge_in_headers, retry,
};
use crate::llm::{
	InputFormat, LLMInfo, LLMRequest, LLMResponse, RequestResult, RouteType, model_router,
};
use crate::proxy::tcpproxy::TCPProxy;
use crate::proxy::{
	ProxyError, ProxyResponseReason, WaypointService, dtrace, resolve_simple_backend,
};
use crate::store::{
	BackendPolicies, FrontendPolices, GatewayPolicies, LLMRequestPolicies, LLMResponsePolicies,
	ResponsePolicy, RoutePath,
};
use crate::telemetry::log;
use crate::telemetry::log::{
	AsyncLog, DropOnLog, RequestLog, SpanWriteOnDrop, SpanWriter, TraceSampler,
};
use crate::telemetry::metrics::{OutboundCallKind, OutboundCallLabels, OutboundCallSubtype};
use crate::telemetry::trc::TraceParent;
use crate::transport::stream::{Extension, Socket, TCPConnectionInfo, TLSConnectionInfo};
use crate::types::local::InternalBackend;
use crate::types::{backend, frontend};
use crate::{ProxyInputs, store, *};

// Inline-awaited futures here can enlarge callers up to the per-request future; boxed ones
// allocate on every call. A larger future usually means some value is now held across an await.
const MAKE_BACKEND_CALL_FUTURE_SIZE: usize = 7 * 1024;
const CONNECT_TUNNEL_FUTURE_SIZE: usize = 11 * 1024;
const EXT_PROC_REQUEST_FUTURE_SIZE: usize = 4 * 1024;
const EXT_PROC_RESPONSE_FUTURE_SIZE: usize = 4 * 1024;
const INFERENCE_RESPONSE_FUTURE_SIZE: usize = 4 * 1024;
const MCP_SERVE_FUTURE_SIZE: usize = 4 * 1024;
const LLM_REQUEST_POLICIES_FUTURE_SIZE: usize = 3 * 1024;
const LLM_PROCESS_RESPONSE_FUTURE_SIZE: usize = 5 * 1024;
const LATE_BACKEND_AUTH_FUTURE_SIZE: usize = 2 * 1024;

fn select_backend(route: &Route, _req: &Request) -> Option<RouteBackendReference> {
	route
		.backends
		.choose_weighted(&mut rand::rng(), |b| b.weight)
		.ok()
		.cloned()
}

#[derive(Debug)]
struct SelectedRouteChain {
	routes: Vec<Arc<Route>>,
	path_match: PathMatch,
	backend: Option<RouteBackendReference>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequestProtocol {
	Http,
	Mcp,
	AI,
}

fn classify_request_protocol(req: &mut Request, backend: &Backend) -> RequestProtocol {
	match backend {
		Backend::MCP(_, _) => {
			if mcp::auth::is_well_known_endpoint(req.uri().path()) {
				req.extensions_mut().insert(mcp::auth::ReservedOAuthPath);
				RequestProtocol::Http
			} else if req.method() == ::http::Method::POST && !crate::http::is_grpc_request(req) {
				RequestProtocol::Mcp
			} else {
				RequestProtocol::Http
			}
		},
		Backend::AI(_, _) | Backend::LLMRouter(_, _) => RequestProtocol::AI,
		_ => RequestProtocol::Http,
	}
}

/// Exposes protocol-specific request details (MCP or LLM) to CEL, if any registered expression needs them.
async fn set_protocol_cel_context(
	req: &mut Request,
	protocol: RequestProtocol,
	backend: &Backend,
	ctx: &cel::ContextBuilder,
) -> Result<(), ProxyError> {
	match (protocol, backend) {
		(RequestProtocol::Mcp, Backend::MCP(_, backend)) if ctx.needs_mcp() => {
			set_mcp_cel_context(req, backend).await;
		},
		(RequestProtocol::AI, _) if ctx.needs_llm_request_context() => {
			if let Err(resp) = model_router::set_llm_cel_context(req, ctx.needs_llm_request()).await {
				return Err(ProxyError::direct_response_from(
					ProxyResponseReason::InvalidRequest,
					*resp,
				));
			}
		},
		_ => {},
	}
	Ok(())
}

async fn set_mcp_cel_context(req: &mut Request, backend: &McpBackend) {
	// Clear first so a failed parse below leaves no MCP context rather than a stale one.
	req.extensions_mut().remove::<mcp::MCPInfo>();
	// CachedRequest is cleared when the body is replaced, so a hit means the body is unchanged.
	let message = match req.body().extension::<mcp::CachedRequest>() {
		Some(cached) => cached.0.clone(),
		None => {
			let Ok(http::BodyInspection::Complete(body)) = http::inspect_body(req).await else {
				return;
			};
			let Ok(message) = serde_json::from_slice::<rmcp::model::ClientJsonRpcMessage>(&body) else {
				return;
			};
			req
				.body_mut()
				.insert_extension(mcp::CachedRequest(message.clone()));
			message
		},
	};
	let info = mcp::MCPInfo::from_request(req.headers(), &message, backend);
	req.extensions_mut().insert(info);
}

fn select_route_chain(
	inputs: &ProxyInputs,
	target_address: SocketAddr,
	listener: &Listener,
	req: &Request,
) -> Result<SelectedRouteChain, ProxyError> {
	let (mut selected_route, mut path_match) =
		http::route::select_best_route(inputs.stores.clone(), target_address, listener, req)
			.ok_or(ProxyError::RouteNotFound)?;

	let mut routes = vec![selected_route.clone()];
	let mut seen = HashSet::from([selected_route.key.clone()]);
	loop {
		let Some(selected_backend) = select_backend(selected_route.as_ref(), req) else {
			return Ok(SelectedRouteChain {
				routes,
				path_match,
				backend: None,
			});
		};
		let RouteBackendTarget::RouteGroup(route_name) = &selected_backend.target else {
			return Ok(SelectedRouteChain {
				routes,
				path_match,
				backend: Some(selected_backend),
			});
		};

		let rg = {
			let binds = inputs.stores.binds.read();
			binds
				.lookup_route_group(route_name)
				.ok_or(ProxyError::RouteNotFound)?
		};
		(selected_route, path_match) =
			http::route::select_best_route_group(rg.as_ref(), req).ok_or(ProxyError::RouteNotFound)?;
		if !seen.insert(selected_route.key.clone()) {
			return Err(ProxyError::RouteCycleDetected);
		}
		routes.push(selected_route.clone());
	}
}

pub fn apply_logging_policy_to_log(log: &mut RequestLog, lp: &frontend::LoggingPolicy) {
	// Merge filter/fields into config for this request
	if lp.preset.is_some() {
		log.access_log_preset = lp.preset;
	}
	if lp.filter.is_some() {
		log.cel.filter = lp.filter.clone();
	}
	if !lp.add.is_empty() {
		log.cel.fields.add = lp.add.clone();
	}
	if !lp.remove.is_empty() {
		log.cel.fields.remove = lp.remove.clone();
	}
	if let Some(otlp) = &lp.otlp {
		log.cel.otlp_filter = otlp.filter.clone().or_else(|| log.cel.filter.clone());
		log.cel.otlp_fields = if let Some(fields) = &otlp.fields {
			log::LoggingFields {
				add: fields.add.clone(),
				remove: fields.remove.clone(),
			}
		} else {
			log.cel.fields.clone()
		};
	}
	if let Some(database) = &lp.database {
		log.database_llm = database.llm;
		if database.llm == Some(frontend::DatabaseLlmMode::Full) {
			log.cel.ctx().register_log_llm_payload();
		}
		log.cel.database_fields.add = database.add.clone();
	}
}

async fn apply_request_policies(
	pol: &store::RoutePolicies,
	c: &PolicyClient,
	l: &mut RequestLog,
	req: &mut Request,
	rp: &mut ResponsePolicies,
	can_use_seat: bool,
	subscription_configs: &[auth::SubscriptionPassthroughAuth],
) -> Result<Option<Arc<retry::Policy>>, ProxyError> {
	// TODO we only need allow policies to be timeout-aware because we odn't have
	// a unified timeout guard that applies during policy evalutation
	rp.timeout = pol.timeout.select("timeout", req).as_deref().cloned();
	if let Some(timeout) = rp.timeout.as_ref().and_then(|t| t.request_timeout) {
		req.extensions_mut().insert(http::filters::RequestDeadline(
			l.start.as_instant() + timeout,
		));
	}

	// CORS must run before authentication, authorization and rate limiting so that:
	// 1. Preflight OPTIONS requests short-circuit without requiring credentials
	// 2. CORS response headers are queued even if the request is later rejected,
	//    allowing browsers to read error responses instead of seeing a CORS error
	pol
		.cors
		.apply_without_response("cors", c, l, req, rp.headers())
		.await?;

	pol
		.oidc
		.apply_without_response("oidc", c, l, req, rp.headers())
		.await?;
	http::strip_request_cookies_by_prefix(req, http::oidc::RESERVED_COOKIE_PREFIX);

	pol
		.jwt
		.apply_without_response("jwt auth", c, l, req, rp.headers())
		.await?;
	pol
		.basic_auth
		.apply_without_response("basic auth", c, l, req, rp.headers())
		.await?;
	pol
		.api_key
		.apply_without_response("api key", c, l, req, rp.headers())
		.await?;
	pol
		.budget
		.apply_without_response("budget", c, l, req, rp.headers())
		.await?;
	if let Some(exceeded) = http::budget::check_route_budgets_preflight(&l.budgets, can_use_seat)
		.map_err(ProxyError::Processing)?
	{
		return Err(ProxyError::BudgetExceeded(exceeded));
	}
	strip_untrusted_seat_headers(req, subscription_configs);

	pol
		.ext_authz
		.apply_without_response("ext authz", c, l, req, rp.headers())
		.await?;

	pol
		.authorization
		.apply_without_response("authorization", c, l, req, rp.headers())
		.await?;
	let egress = pol
		.substrate_egress
		.apply_selected("substrate egress", c, l, req, rp.headers())
		.await?;
	if req.extensions().get::<ActorIdentity>().is_some() && egress.is_none() {
		return Err(ProxyError::SubstrateEgressDenied(
			"missing substrate egress request policy".to_owned(),
		));
	}
	pol
		.substrate_ingress
		.apply_without_response("substrate ingress", c, l, req, rp.headers())
		.await?;

	// Decompression runs after authentication and authorization so denied requests never pay for
	// it; those earlier policies observe the encoded body. Every later body-aware policy sees the
	// decoded body. Installing the decoder replaced the body content, dropping any inspection cached
	// from the encoded bytes, so re-buffer for CEL here.
	let compression = pol
		.compression
		.apply_selected("compression", c, l, req, rp.headers())
		.await?;
	if compression
		.as_ref()
		.is_some_and(|c| c.request.as_ref().is_some_and(|r| r.decompress.is_some()))
	{
		l.cel.ctx().maybe_buffer_request_body(req).await;
	}
	// Capture Accept-Encoding before the request header modifier may strip it for the upstream.
	rp.response_compressor =
		compression.and_then(|c| Some(c.response.as_ref()?.compress.as_ref()?.for_request(req)));

	let route_retry = pol
		.retry
		.select("retry", req)
		.filter(|retry| retry.matches_request(req));
	l.retry_backoff = route_retry.as_ref().and_then(|r| r.backoff);

	rp.llm_request_policies.local_rate_limit = pol
		.local_rate_limit
		.apply_selected("local rate limit", c, l, req, &mut rp.rate_limit_headers)
		.await?;

	rp.llm_request_policies.remote_rate_limit = pol
		.remote_rate_limit
		.apply_selected("remote rate limit", c, l, req, &mut rp.rate_limit_headers)
		.await?;

	pol
		.concurrency_limit
		.apply_without_response("concurrency limit", c, l, req, rp.headers())
		.await?;

	rp.buffer = pol.buffer.apply("buffer", c, l, req, rp.headers()).await?;

	// ExtProc uses RequestPolicy for conditional selection and CEL registration only.
	// The selected config is built into per-request state, which must be retained for
	// the response mutation phase instead of applying ExtProc directly.
	rp.ext_proc = pol
		.ext_proc
		.select("ext proc", req)
		.map(|p| p.build(c.clone()));
	if let Some(x) = rp.ext_proc.as_mut() {
		x.mutate_request(req)
			.assert_size::<{ EXT_PROC_REQUEST_FUTURE_SIZE }>()
			.boxed()
			.await?;
		dtrace::snapshot!(Request, "ext proc", &req);
	}

	rp.transformation = pol
		.transformation
		.apply("transformation", c, l, req, rp.headers())
		.await?;

	pol
		.csrf
		.apply_without_response("csrf", c, l, req, rp.headers())
		.await?;

	// Select route response header filter now so request conditions are evaluated once, but run it
	// on the response path.
	rp.route_response_header = pol
		.response_header_modifier
		.select_response("response header modifier", req);
	pol
		.request_header_modifier
		.apply_without_response("request header modifier", c, l, req, rp.headers())
		.await?;

	// Enable Auto Hostname rewrite by default. This may be disabled by a URL Rewrite, or explicitly
	// setting hostname_rewrite = None
	let hostname_rewrite = pol.hostname_rewrite.select("hostname rewrite", req);
	if hostname_rewrite
		.as_deref()
		.copied()
		.unwrap_or(HostRedirectOverride::Auto)
		== HostRedirectOverride::Auto
	{
		req.extensions_mut().insert(AutoHostname {
			explicit: hostname_rewrite.is_some(),
			target: None,
		});
	}
	pol
		.url_rewrite
		.apply_without_response("url rewrite", c, l, req, rp.headers())
		.await?;
	pol
		.request_redirect
		.apply_without_response("request redirect", c, l, req, rp.headers())
		.await?;

	// delay should happen after auth but before direct response
	pol
		.delay
		.apply_without_response("delay", c, l, req, rp.headers())
		.await?;
	pol
		.direct_response
		.apply_without_response("direct response", c, l, req, rp.headers())
		.await?;

	// Mirror is handled separately
	mark_subscription_sensitive_headers(req, &c.inputs.cfg.sensitive_headers, subscription_configs);
	Ok(route_retry)
}

#[derive(Default)]
struct NonSubscriptionHeaderStrip<'a> {
	headers: &'a [HeaderName],
	strip_auth_headers: bool,
}

#[allow(clippy::result_large_err)]
async fn apply_backend_policies(
	backend_info: auth::BackendInfo,
	client: PolicyClient,
	backend_call: &BackendCall,
	req: &mut Request,
	log: &mut Option<&mut RequestLog>,
	rp: &mut ResponsePolicies,
	header_strip: NonSubscriptionHeaderStrip<'_>,
) -> Result<(), ProxyError> {
	let BackendPolicies {
		backend_tls: _,
		backend_auth,
		a2a,
		http,
		// Applied by the upstream connector.
		tcp: _,
		// Applied elsewhere
		tunnel: _,
		// Applied elsewhere
		llm_provider: _,
		// Applied elsewhere
		llm: _,
		// Applied elsewhere
		mcp_authorization: _,
		// Applied elsewhere
		mcp_authentication: _,
		// Applied elsewhere (in mcp/handler.rs + mcp/session.rs)
		mcp_guardrails: _,
		// Applied elsewhere
		inference_routing: _,
		authorization,
		ext_authz,
		request_header_modifier,
		response_header_modifier,
		request_redirect,
		url_rewrite,
		transformation,
		// Applied during service endpoint selection
		session_affinity: _,
		request_mirror,
		// Applied elsewhere
		override_dest: _,
		// Applied elsewhere
		health: _,
	} = &*backend_call.backend_policies;
	rp.backend_response_header = response_header_modifier.as_response_policy();

	let _ = authorization
		.apply("backend authorization", &client, log, req, rp.headers())
		.await?;

	let sub_cfg = match backend_auth.as_ref().and_then(|a| a.kind.as_ref()) {
		Some(auth::BackendAuthKind::SubscriptionPassthrough(cfg)) => Some(cfg.as_ref()),
		_ => None,
	};
	// Strip untrusted client-supplied seat-pooling headers before backend ext_authz runs,
	// while preserving headers already injected by gateway or route ext_authz.
	if let Some(cfg) = sub_cfg {
		strip_untrusted_seat_headers(req, std::slice::from_ref(cfg));
	}

	// Ext auth has no response-side
	let _ = ext_authz
		.apply("backend ext authz", &client, log, req, rp.headers())
		.await?;

	if let Some(cfg) = sub_cfg
		&& auth::is_pool_exhausted(req, cfg)
	{
		log.add(|l| l.credential_mode = llm::CredentialBillingMode::SeatPool);
		return Err(ProxyError::SeatPoolExhausted);
	}
	if sub_cfg.is_none() {
		for header in header_strip.headers {
			req.headers_mut().remove(header);
		}
		if header_strip.strip_auth_headers {
			req.headers_mut().remove(::http::header::AUTHORIZATION);
			req.headers_mut().remove("x-api-key");
		}
	}

	if let Some(auth) = backend_auth {
		auth::apply_backend_auth(&backend_info, auth, req).await?;
		if let Some(applied) = req
			.extensions()
			.get::<auth::AppliedCredentialMode>()
			.cloned()
		{
			log.add(|l| {
				l.credential_mode = applied.mode;
				l.seat_id = applied.seat_id;
			});
		}
		dtrace::snapshot!(Request, "backend auth", &req);
	}
	rp.backend_transformation = transformation
		.apply("backend transformation", &client, log, req, rp.headers())
		.await?;
	if let Some(rhm) = request_header_modifier {
		rhm.apply_request(req).map_err(ProxyError::from)?;
		dtrace::snapshot!(Request, "backend request header modifier", &req);
	}
	if let Some(ur) = url_rewrite {
		ur.apply(req).map_err(ProxyError::from)?;
		dtrace::snapshot!(Request, "backend url rewrite", &req);
	}
	if let Some(rr) = request_redirect {
		return Err(ProxyError::direct_response(
			rr.apply(req).map_err(ProxyError::from)?,
		));
	}

	if let Some(a2a) = a2a {
		let a2a_type = a2a::apply_to_request(a2a, req).await;
		if let a2a::RequestType::Call(method) = &a2a_type {
			log.add(|l| {
				l.a2a_method = Some(method.clone());
			});
		}
		if matches!(
			a2a_type,
			a2a::RequestType::Call(_) | a2a::RequestType::AgentCard(_, _, _)
		) {
			log.add(|l| {
				l.backend_protocol = Some(cel::BackendProtocol::a2a);
			});
		}
		rp.a2a_type = a2a_type;
	}

	// Mirror once per request (not per retry). Backend HTTP settings apply only to the primary call.
	if log.as_ref().is_some_and(|l| l.retry_attempt.is_none()) {
		spawn_mirrors(&backend_info.inputs, &client, request_mirror, req);
	}

	let dh = backend::HTTP::default();
	http
		.as_ref()
		.unwrap_or(&dh)
		.apply(req, backend_call.http_version_override);

	mark_subscription_sensitive_headers(
		req,
		&client.inputs.cfg.sensitive_headers,
		sub_cfg.map(std::slice::from_ref).unwrap_or(&[]),
	);
	Ok(())
}

#[allow(clippy::result_large_err)]
async fn apply_gateway_policies(
	policies: &GatewayPolicies,
	client: PolicyClient,
	l: &mut RequestLog,
	req: &mut Request,
	response_policies: &mut ResponsePolicies,
) -> Result<(), ProxyError> {
	let c = &client;

	// CORS must run before authentication so preflight requests can short-circuit
	// and rejected browser requests still receive the configured response headers.
	policies
		.cors
		.apply_without_response("gateway cors", c, l, req, response_policies.headers())
		.await?;

	policies
		.oidc
		.apply_without_response("gateway oidc", c, l, req, response_policies.headers())
		.await?;

	policies
		.jwt
		.apply_without_response("gateway jwt", c, l, req, response_policies.headers())
		.await?;

	policies
		.basic_auth
		.apply_without_response("gateway basic auth", c, l, req, response_policies.headers())
		.await?;
	policies
		.api_key
		.apply_without_response("gateway api key", c, l, req, response_policies.headers())
		.await?;
	policies
		.budget
		.apply_without_response("gateway budget", c, l, req, response_policies.headers())
		.await?;

	// Strip untrusted client-supplied internal seat-pooling headers before gateway ext_authz runs.
	req
		.headers_mut()
		.remove(auth::DEFAULT_CREDENTIAL_MODE_HEADER_STR);
	req.headers_mut().remove(auth::DEFAULT_SEAT_ID_HEADER_STR);

	policies
		.ext_authz
		.apply_without_response("gateway ext authz", c, l, req, response_policies.headers())
		.await?;

	policies
		.authorization
		.apply_without_response(
			"gateway authorization",
			c,
			l,
			req,
			response_policies.headers(),
		)
		.await?;

	// ExtProc uses RequestPolicy for conditional selection and CEL registration only.
	// The selected config is built into per-request state, which must be retained for
	// the response mutation phase instead of applying ExtProc directly.
	let mut ext_proc = policies
		.ext_proc
		.select("gateway ext proc", req)
		.map(|p| p.build(client.clone()));
	if let Some(x) = ext_proc.as_mut() {
		x.mutate_request(req)
			.assert_size::<{ EXT_PROC_REQUEST_FUTURE_SIZE }>()
			.boxed()
			.await?;
		dtrace::snapshot!(Request, "gateway ext proc", &req);
	}
	response_policies.gateway_ext_proc = ext_proc;

	response_policies.gateway_transformation = policies
		.transformation
		.apply(
			"gateway transformation",
			c,
			l,
			req,
			response_policies.headers(),
		)
		.await?;

	crate::http::mark_sensitive_headers(req, &client.inputs.cfg.sensitive_headers);
	Ok(())
}

#[allow(clippy::result_large_err)]
async fn apply_llm_request_policies(
	policies: &store::LLMRequestPolicies,
	client: PolicyClient,
	req: &mut Request,
	llm_req: &LLMRequest,
	response_headers: &mut HeaderMap,
) -> Result<store::LLMResponsePolicies, ProxyError> {
	// Token limits are settled here, where the parsed request gives the token count.
	let mut local_rate_limit = Vec::new();
	let mut local_status: Option<http::localratelimit::RateLimitStatus> = None;
	let limits = policies
		.local_rate_limit
		.as_deref()
		.map(|limits| limits.as_slice())
		.unwrap_or_default();
	if !limits.is_empty() {
		let exec = cel::Executor::new_request(req);
		let admitted = limits.iter().try_for_each(|lrl| {
			if let Some((status, charged)) = lrl.charge_tokens(llm_req.input_tokens, &exec)? {
				local_status =
					http::localratelimit::RateLimitStatus::most_constrained(local_status, Some(status));
				local_rate_limit.push(charged);
			}
			Ok::<(), ProxyError>(())
		});
		if let Err(e) = admitted {
			// The request is rejected, so it must not count against the rules that admitted it.
			for charged in &local_rate_limit {
				charged.refund();
			}
			return Err(e);
		}
	}
	if let Some(status) = local_status {
		http::x_headers::set_ratelimit_headers(
			response_headers,
			status.limit,
			status.remaining,
			status.reset_seconds,
		);
	}
	let (rl_resp, response) = if let Some(rrl) = &policies.remote_rate_limit {
		// For the LLM request side, request either the count of the input tokens (if tokenization was done)
		// or 0.
		// Either way, we will 'true up' on the response side.
		rrl
			.check_llm(client, req, llm_req.input_tokens.unwrap_or_default())
			.await?
	} else {
		(http::PolicyResponse::default(), None)
	};
	rl_resp.apply(response_headers);
	let prompt_guard = policies
		.llm
		.as_deref()
		.and_then(|llm| llm.prompt_guard.as_ref());
	Ok(store::LLMResponsePolicies {
		local_rate_limit,
		remote_rate_limit: response,
		request_traceparent: req.headers().get(TRACEPARENT).cloned(),
		prompt_guard: prompt_guard.map(|g| g.response.clone()).unwrap_or_default(),
		streaming_prompt_guard_enabled: prompt_guard.is_some_and(|g| g.streaming.is_enabled()),
	})
}

/// Marks a request received on a listener that terminated HTTPS. Outer TLS (CONNECT, HBONE) carried
/// onto an inner plaintext connection does not count.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HttpsListener;

#[derive(Clone)]
pub struct HTTPProxy {
	pub(super) bind_name: BindKey,
	pub(super) inputs: Arc<ProxyInputs>,
	pub(super) selected_listener: Option<Arc<Listener>>,
	pub(super) target_address: SocketAddr,
}

/// SnapshottedProxyError is just a marker to avoid accidentally returning a response that is not snapshotted.
#[derive(Debug)]
pub struct SnapshottedProxyError(ProxyError);

trait ResultWithSnapshot<T, E>
where
	E: Into<ProxyError>,
{
	#[allow(clippy::result_large_err)]
	fn snapshot_on_err(
		self,
		log: &mut RequestLog,
		req: &mut Request,
	) -> Result<T, SnapshottedProxyError>;
	fn explicitly_skip_snapshot(self) -> Result<T, SnapshottedProxyError>;
}

impl<T, E> ResultWithSnapshot<T, E> for Result<T, E>
where
	E: Into<ProxyError>,
{
	#[allow(clippy::result_large_err)]
	fn snapshot_on_err(
		self,
		log: &mut RequestLog,
		req: &mut Request,
	) -> Result<T, SnapshottedProxyError> {
		self.map_err(|e| {
			log.request_snapshot = log
				.cel
				.cel_context
				.maybe_snapshot_request(req, true)
				.map(Arc::new);
			SnapshottedProxyError(e.into())
		})
	}
	#[allow(clippy::result_large_err)]
	fn explicitly_skip_snapshot(self) -> Result<T, SnapshottedProxyError> {
		self.map_err(|e| SnapshottedProxyError(e.into()))
	}
}

impl HTTPProxy {
	fn is_https(&self) -> bool {
		self
			.selected_listener
			.as_ref()
			.is_some_and(|l| l.protocol.is_https())
	}

	pub async fn proxy(&self, connection: Arc<Extension>, mut req: Request) -> Response {
		let start = agent_core::Timestamp::now();

		dtrace::trace(|f| f.request_started());
		// Copy connection level attributes into request level attributes
		let tcp = connection
			.copy::<TCPConnectionInfo>(req.extensions_mut())
			.expect("tcp connection must be set")
			.clone();
		connection.copy::<TLSConnectionInfo>(req.extensions_mut());
		let is_https = self.is_https();
		if is_https {
			req.extensions_mut().insert(HttpsListener);
		}
		if connection
			.copy::<ActorIdentity>(req.extensions_mut())
			.is_some()
		{
			// Outer CONNECT TLS authenticates the actor but does not make inner HTTP HTTPS.
			let protocol = if is_https {
				EgressRequestProtocol::Https
			} else {
				EgressRequestProtocol::Http
			};
			req.extensions_mut().insert(protocol);
		}
		connection.copy::<cel::SourceContext>(req.extensions_mut());
		connection.copy::<crate::transport::stream::ConnectAuthority>(req.extensions_mut());
		connection.copy::<cel::DestinationContext>(req.extensions_mut());
		connection.copy::<WaypointService>(req.extensions_mut());
		req
			.extensions_mut()
			.insert(RequestTime(start.as_datetime()));
		let log = RequestLog::new(
			log::CelLogging::new(
				self.inputs.cfg.logging.clone(),
				self.inputs.cfg.metrics.clone(),
			),
			self.inputs.metrics.clone(),
			self.inputs.model_catalog.clone(),
			start,
			tcp.clone(),
		);
		let mut log: DropOnLog = log.into();

		// Setup ResponsePolicies outside of proxy_internal, so we have can unconditionally run them even on errors
		// or direct responses
		let mut response_policies = ResponsePolicies::default();
		let is_grpc_request = http::is_grpc_request(&req);
		let ret = self
			.proxy_internal(req, log.as_mut().unwrap(), &mut response_policies)
			.await
			.map_err(|e| e.0);
		let (mut resp, mut reason) = resolve_response(ret, log.as_mut().unwrap(), is_grpc_request);
		let is_upstream_response = reason == ProxyResponseReason::Upstream;
		if let Some(l) = log.as_mut() {
			l.cel.ctx().maybe_buffer_response_body(&mut resp).await;
		}

		if let Err(failure) = response_policies
			.apply(&mut resp, log.as_mut().unwrap(), is_upstream_response)
			.await
		{
			(resp, reason) = resolve_response(Err(failure), log.as_mut().unwrap(), is_grpc_request);
		}
		// LLM buffering deliberately leaves decoded bodies plain so response policies can safely read
		// and replace them. Restore the upstream-selected encoding only after every such policy ran.
		llm::encode_deferred_response(&mut resp);
		if let Some(log) = log.as_mut() {
			dtrace::snapshot!(Response, "final response", log, &resp);
		}

		log.with(|l| {
			if let Some(start) = l.response_processing_start {
				l.response_processing_duration = Some(start.elapsed());
			}
		});

		// Pass the log into the body so it finishes once the stream is entirely complete.
		// We will also record trailer info there.
		log.with(|l| set_final_response_fields(l, &reason, &mut resp));
		// Compress after the log snapshot so logs see the plaintext body.
		if let Some(compressor) = response_policies.response_compressor.take() {
			compressor.apply(&mut resp);
		}

		if let Some(connect) = resp.extensions_mut().remove::<ConnectTunnel>() {
			handle_connect_tunnel(connect, resp, log)
		} else if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
			let Some(req_upgrade) = resp.extensions_mut().remove::<RequestUpgrade>() else {
				return ProxyError::UpgradeFailed(None, None).into_response_with_grpc(is_grpc_request);
			};
			let realtime_guard_context = resp.extensions_mut().remove::<RealtimeGuardContext>();
			handle_upgrade(req_upgrade, resp, log, realtime_guard_context)
				.await
				.unwrap_or_else(|e| e.into_response_with_grpc(is_grpc_request))
		} else {
			resp.map(move |body| body.with_observer(log))
		}
	}

	fn prepare_request(
		&self,
		req: &mut Request,
		log: &mut RequestLog,
	) -> Result<BindSnapshot, ProxyError> {
		log.tls_info = req.extensions().get::<TLSConnectionInfo>().cloned();
		log.backend_protocol = Some(cel::BackendProtocol::http);
		if let Some(actor) = req.extensions().get::<ActorIdentity>() {
			log.ate_actor_name = Some(actor.actor_name.clone());
			log.ate_actor_uid = actor.actor_uid.clone();
			log.ate_atespace = Some(actor.atespace.clone());
		}
		let bind_name = &self.bind_name;
		debug!(bind=%bind_name, "route for bind");

		let bind = self
			.inputs
			.stores
			.read_binds()
			.bind(bind_name)
			.ok_or(ProxyError::BindNotFound)?;
		log.bind_name = Some(bind_name.clone());
		cel::ProxyContext::mutate(req, |ctx| {
			ctx.bind = Some(bind_name.clone());
		});

		crate::http::mark_sensitive_headers(req, &self.inputs.cfg.sensitive_headers);
		normalize_uri(self.is_https(), req)?;
		let original_url = http::filters::OriginalUrl(req.uri().clone());
		req.extensions_mut().insert(original_url);
		set_destination_hostname(req);
		Ok(bind)
	}

	#[allow(clippy::result_large_err)]
	async fn proxy_internal(
		&self,
		mut req: Request,
		log: &mut RequestLog,
		response_policies: &mut ResponsePolicies,
	) -> Result<Response, SnapshottedProxyError> {
		let bind = self
			.prepare_request(&mut req, log)
			.snapshot_on_err(log, &mut req)?;
		let selected_listener = self.selected_listener.clone();
		let inputs = self.inputs.clone();
		let bind_name = self.bind_name.clone();
		let connect_upgrade = if req.method() == ::http::Method::CONNECT {
			req.extensions_mut().remove::<OnUpgrade>()
		} else {
			None
		};
		let substrate_upgrade = req
			.extensions()
			.get::<ActorIdentity>()
			.map(|_| crate::http::substrate::reject_upgrade(&req));
		let mut req_upgrade = hop_by_hop_headers(&mut req);

		let host = http::get_host(&req)
			.map(|s| s.to_string())
			.snapshot_on_err(log, &mut req)?;
		log.host = Some(host.clone());
		log.server_port = req.uri().port_u16();
		log.scheme = req.uri().scheme().cloned();
		log.method = Some(req.method().clone());
		log.path = Some(
			if req.method() == ::http::Method::CONNECT && req.uri().path().is_empty() {
				"/".to_string()
			} else {
				req
					.uri()
					.path_and_query()
					.map(|pq| pq.to_string())
					.unwrap_or_else(|| req.uri().path().to_string())
			},
		);
		log.version = Some(req.version());
		http::session::apply(self.inputs.cfg.logging.session.load().as_deref(), &mut req);
		dtrace::snapshot!(Request, "initial request", &req);

		// Now check if we actually have a listener - fail after tracing is set up
		let selected_listener = selected_listener
			.or_else(|| bind.listeners.best_match_http(&host))
			.ok_or(ProxyError::ListenerNotFound);
		let selected_listener = match selected_listener {
			Ok(l) => {
				debug!(bind=%bind_name, listener=%l.key, "selected listener");
				log.listener_name = Some(l.name.clone());
				cel::ProxyContext::mutate(&mut req, |ctx| {
					ctx.gateway = Some(cel::ProxyGatewayContext {
						namespace: l.name.gateway_namespace.clone(),
						name: l.name.gateway_name.clone(),
					});
					ctx.listener = Some(cel::ProxyListenerContext {
						name: l.name.listener_name.clone(),
					});
				});
				let frontend_policies = inputs.stores.read_binds().listener_frontend_policies(
					&l.name,
					Some(bind.address.port()),
					req
						.extensions()
						.get::<WaypointService>()
						.map(WaypointService::as_policy_ref),
				);

				self
					.handle_frontend_policies(&frontend_policies, log, &mut req)
					.await
					.snapshot_on_err(log, &mut req)?;
				if let Some(result) = substrate_upgrade {
					result.snapshot_on_err(log, &mut req)?;
				}
				if req.method() == ::http::Method::CONNECT {
					let mode = frontend_policies
						.connect
						.as_ref()
						.map(|p| p.mode)
						.unwrap_or(frontend::ConnectMode::Deny);
					match mode {
						frontend::ConnectMode::Deny | frontend::ConnectMode::Tunnel => {
							return Err(ProxyError::MethodNotAllowed).snapshot_on_err(log, &mut req);
						},
						frontend::ConnectMode::Route => {},
					}
				}
				l
			},
			Err(e) => {
				let frontend_policies = inputs
					.stores
					.read_binds()
					.frontend_policies(self.inputs.cfg.gateway_port_ref(bind.address.port()));
				self
					.handle_frontend_policies(&frontend_policies, log, &mut req)
					.await
					.snapshot_on_err(log, &mut req)?;
				return Err(e).snapshot_on_err(log, &mut req);
			},
		};

		let (listener_error, gateway_policies, gateway_cache_excluded) = {
			let binds = inputs.stores.read_binds();
			// The serving listener may be a snapshot from connection setup; use the current error.
			let listener_error = binds
				.get_bind_listener(&bind_name, &selected_listener.key)
				.map_or_else(|| selected_listener.error.clone(), |l| l.error.clone());
			let gateway_cache_excluded = binds.subscription_registry().cache_excluded_headers.clone();
			(
				listener_error,
				binds.gateway_policies(&bind_name, &selected_listener),
				gateway_cache_excluded,
			)
		};
		if let Some(e) = listener_error {
			return Err(ProxyError::InvalidListener(e)).snapshot_on_err(log, &mut req);
		}
		if !gateway_cache_excluded.is_empty() {
			req
				.extensions_mut()
				.insert(http::ext_authz::SubscriptionCacheExcludedHeaders(
					gateway_cache_excluded,
				));
		}
		gateway_policies.register_cel_expressions(log.cel.ctx());
		// This is unfortunate but we record the request twice possibly; we want to record it as early as possible
		// (for logging, etc) and also after we register the expressions since new fields may be available.
		log.cel.ctx().maybe_buffer_request_body(&mut req).await;

		apply_gateway_policies(
			&gateway_policies,
			self.policy_client().with_parent(&req),
			log,
			&mut req,
			response_policies,
		)
		.await
		.snapshot_on_err(log, &mut req)?;
		dtrace::snapshot!(Request, "gateway policies", &req);

		Self::detect_misdirected(&bind, &req, &selected_listener).snapshot_on_err(log, &mut req)?;

		let selected_route_chain =
			select_route_chain(&inputs, self.target_address, &selected_listener, &req)
				.snapshot_on_err(log, &mut req)?;
		let selected_route = selected_route_chain
			.routes
			.last()
			.expect("route chain always contains the initially selected route")
			.clone();
		let path_match = selected_route_chain.path_match.clone();
		log.route_name = Some(selected_route.name.clone());
		// Record the matched path for tracing/logging span names
		log.path_match = Some(match &path_match {
			PathMatch::Exact(p) => p.clone(),
			PathMatch::PathPrefix(p) => {
				if p == "/" {
					strng::literal!("/*")
				} else {
					strng::format!("{}/*", p)
				}
			},
			PathMatch::Regex(r) => PathMatch::regex_pattern(r).into(),
			PathMatch::Invalid => strng::literal!("<invalid>"),
		});
		cel::ProxyContext::mutate(&mut req, |ctx| {
			ctx.route = Some(cel::ProxyRouteContext {
				namespace: selected_route.name.namespace.clone(),
				name: selected_route.name.name.clone(),
				kind: selected_route.name.kind.clone(),
				rule: selected_route.name.rule_name.clone(),
			});
		});
		req.extensions_mut().insert(path_match);

		debug!(bind=%bind_name, listener=%selected_listener.key, route=%selected_route.key, "selected route");

		let route_inlines = selected_route_chain
			.routes
			.iter()
			.map(|route| route.inline_policies.as_slice())
			.collect();
		let route_path = RoutePath {
			listener: &selected_listener.name,
			service: selected_route_chain
				.routes
				.last()
				.and_then(|route| route.service_key.as_ref()),
			routes: selected_route_chain
				.routes
				.iter()
				.map(|route| &route.name)
				.collect(),
			route_inlines,
		};
		let route_policies = inputs.stores.read_binds().route_policies(&route_path);
		// Register all expressions
		route_policies.register_cel_expressions(log.cel.ctx());
		let explicit_route_retry = !route_policies.retry.is_empty();

		// Resolve early so request policies can use the backend protocol. Defer any
		// error because backendless policies such as redirects and direct responses
		// must still be allowed to terminate the request successfully.
		let selected_backend_key =
			selected_route_chain
				.backend
				.as_ref()
				.and_then(|b| match &b.target {
					RouteBackendTarget::Backend(key) => Some(key.clone()),
					_ => None,
				});
		let selected_backend = selected_route_chain
			.backend
			.map(|backend| resolve_backend(backend, self.inputs.as_ref()))
			.transpose();
		let request_protocol = selected_backend
			.as_ref()
			.ok()
			.and_then(Option::as_ref)
			.map(|backend| classify_request_protocol(&mut req, &backend.backend.backend))
			.unwrap_or(RequestProtocol::Http);
		if request_protocol == RequestProtocol::AI {
			req
				.extensions_mut()
				.get_or_insert_with(|| crate::transport::BufferLimit::new(llm::DEFAULT_BUFFER_LIMIT));
		}
		log.cel.ctx().maybe_buffer_request_body(&mut req).await;
		if let Ok(Some(selected_backend)) = selected_backend.as_ref() {
			let backend = &selected_backend.backend.backend;
			let info = backend.backend_info();
			req.extensions_mut().insert(BackendContext {
				name: info.backend_name,
				endpoint: None,
				backend_type: info.backend_type,
				protocol: backend
					.backend_protocol()
					.unwrap_or(cel::BackendProtocol::http),
			});
			set_protocol_cel_context(&mut req, request_protocol, backend, log.cel.ctx())
				.await
				.snapshot_on_err(log, &mut req)?;
		}

		let (can_use_seat, subscription_configs, excluded_cache_headers) = {
			let binds = self.inputs.stores.read_binds();
			let (can_use_seat, subscription_configs) = match selected_backend.as_ref() {
				Ok(Some(selected)) => {
					let parent_backend_policies = matches!(
						&selected.backend.backend,
						Backend::AI(_, _) | Backend::LLMRouter(_, _)
					)
					.then(|| {
						binds.backend_policies(
							selected.backend.backend.target_ref(),
							&[&selected.backend.inline_policies, &selected.inline_policies],
							Some(route_path.clone()),
						)
					});
					let parent_auth = parent_backend_policies
						.as_ref()
						.and_then(|p| p.backend_auth.as_ref());
					match &selected.backend.backend {
						Backend::AI(n, ai) => (
							ai.has_subscription_passthrough_with_parent(&binds, n, parent_auth),
							ai.subscription_auth_configs_with_parent(&binds, n, parent_auth),
						),
						Backend::LLMRouter(_, router) => {
							if parent_auth.is_none()
								&& let Some(cached) = selected_backend_key
									.as_ref()
									.and_then(|key| binds.router_subscription_capabilities(key))
							{
								(cached.0, cached.1.clone())
							} else {
								router.subscription_capabilities_with_parent(&binds, parent_auth)
							}
						},
						_ => (false, Vec::new()),
					}
				},
				_ => (false, Vec::new()),
			};
			let registry = binds.subscription_registry();
			let excluded = merge_subscription_cache_excluded_headers(
				&registry.cache_excluded_headers,
				&subscription_configs,
			);
			(can_use_seat, subscription_configs, excluded)
		};
		if !excluded_cache_headers.is_empty() {
			req
				.extensions_mut()
				.insert(http::ext_authz::SubscriptionCacheExcludedHeaders(
					excluded_cache_headers,
				));
		}
		mark_subscription_sensitive_headers(
			&mut req,
			&self.inputs.cfg.sensitive_headers,
			&subscription_configs,
		);
		let policy_client = self.policy_client().with_parent(&req);
		let route_retry = apply_request_policies(
			&route_policies,
			&policy_client,
			log,
			&mut req,
			response_policies,
			can_use_seat,
			&subscription_configs,
		)
		.await;
		let route_retry = mcp::maybe_convert_mcp_error(route_retry, request_protocol, &mut req).await;
		let route_retry = route_retry.snapshot_on_err(log, &mut req)?;
		dtrace::snapshot!(Request, "route policies", &req);
		// With no explicit retry policy, Substrate only retries stale actor assignments.
		let substrate_default_retry = !explicit_route_retry
			&& req
				.extensions()
				.get::<http::substrate::SubstrateRequestState>()
				.is_some();

		// No policy terminated the request, so forwarding now requires a valid backend.
		let selected_backend = selected_backend
			.snapshot_on_err(log, &mut req)?
			.ok_or(ProxyError::NoValidBackends)
			.snapshot_on_err(log, &mut req)?;
		let backend_policies = Arc::new(get_backend_policies(
			self.inputs.as_ref(),
			&selected_backend.backend,
			&selected_backend.inline_policies,
			Some(route_path.clone()),
		));
		backend_policies.register_cel_expressions(log.cel.ctx());
		// Backend-policy expressions are registered only after route policies run, which may also
		// have changed the request, so refresh the protocol context.
		set_protocol_cel_context(
			&mut req,
			request_protocol,
			&selected_backend.backend.backend,
			log.cel.ctx(),
		)
		.await
		.snapshot_on_err(log, &mut req)?;
		log.cel.ctx().maybe_buffer_request_body(&mut req).await;
		log.health_policy = backend_policies.health.clone();
		log.backend_info = Some(selected_backend.backend.backend.backend_info());
		if let Some(bp) = selected_backend.backend.backend.backend_protocol() {
			log.backend_protocol = Some(bp)
		}

		if req.method() == ::http::Method::CONNECT {
			let connect_upgrade = connect_upgrade
				.ok_or_else(|| ProxyError::ProcessingString("CONNECT missing upgrade".to_string()))
				.snapshot_on_err(log, &mut req)?;
			if matches!(&selected_backend.backend.backend, Backend::LLMRouter(_, _)) {
				return Err(ProxyError::InvalidBackendType).snapshot_on_err(log, &mut req);
			}
			return self
				.connect_tunnel(
					log,
					connect_upgrade,
					&selected_backend,
					backend_policies,
					response_policies,
					&mut req,
				)
				.assert_size::<{ CONNECT_TUNNEL_FUTURE_SIZE }>()
				.await
				.snapshot_on_err(log, &mut req);
		}

		// Backend mirrors are sent from apply_backend_policies, after backend authorization.
		if let Some(mirrors) = route_policies.request_mirror.select("request mirror", &req) {
			spawn_mirrors(&inputs, &self.policy_client(), &mirrors, &req);
		}
		let route_llm = route_policies.llm.select("llm", &req);
		// Bodies up to the request buffer limit can be retried; `precondition` can opt out sooner.
		let max_buffered_bytes = http::buffer_limit(&req);
		let (head, body) = req.into_parts();
		let retries = route_retry;

		// LLM token rate limiting reuses the rate-limit policy selected above in the normal
		// request-policy flow. Conditional rate-limit expressions are evaluated only once there;
		// the LLM path must not re-run conditions against the provider-specific rewritten request.
		let mut llm_request_policies = std::mem::take(&mut response_policies.llm_request_policies);
		llm_request_policies.llm = route_llm;
		llm_request_policies.has_llm_authorization = route_policies.authorization.iter().any(|pol| {
			pol
				.condition
				.as_deref()
				.is_some_and(expression_references_llm)
				|| pol.pol.expressions().any(expression_references_llm)
		});
		let llm_request_policies = Arc::new(llm_request_policies);

		let max_retries = if substrate_default_retry {
			2
		} else {
			retries.as_ref().map(|r| r.attempts).unwrap_or(0)
		};
		let retry_backoff = retries
			.as_ref()
			.and_then(|r| r.backoff)
			.or_else(|| substrate_default_retry.then_some(std::time::Duration::from_millis(100)));
		let request_timeout = response_policies
			.timeout
			.as_ref()
			.and_then(|t| t.request_timeout);
		let mut replay_state = None;
		let body = if max_retries > 0
			&& http_body::Body::size_hint(&body).lower() <= max_buffered_bytes as u64
		{
			// If we are going to attempt a retry we will need to track the incoming bytes for replay
			let (content, state) = body.into_replay_parts();
			replay_state = Some(state);
			Ok(
				http::retry::ReplayBody::try_new(content, max_buffered_bytes)
					.expect("body size was checked before separating replay state"),
			)
		} else {
			if max_retries > 0 {
				debug!("initial body is too large to retry, disabling retries");
			}
			Err(body)
		};
		let mut substrate_state = None;
		let mut attempted_providers = Vec::new();
		let mut prev_attempt_was_seat = false;
		let mut next = match body {
			Ok(retry) => Some(retry),
			Err(body) => {
				trace!("no retries");
				// no retries at all, just send the request as normal
				let req = Request::from_parts(head, body);
				let response = self
					.attempt_upstream(
						log,
						&mut req_upgrade,
						llm_request_policies,
						&selected_backend,
						backend_policies,
						Some(route_path.clone()),
						response_policies,
						req,
						&mut substrate_state,
						&mut attempted_providers,
						prev_attempt_was_seat,
					)
					.await
					// attempt_upstream always snapshots
					.explicitly_skip_snapshot();
				// The body cannot be retried, but future requests must not reuse this assignment.
				let stale_assignment = is_stale_assignment(&response);
				if stale_assignment && let Some(state) = substrate_state.as_mut() {
					state.evict();
				}
				return if stale_assignment && substrate_state.is_some() {
					Ok(http::substrate::stale_assignment_unavailable())
				} else {
					response
				};
			},
		};
		let mut last_res: Option<Result<Response, SnapshottedProxyError>> = None;
		for n in 0..=max_retries {
			let last = n == max_retries;
			let this = next.take().expect("next should be set");
			debug!("attempt {n}/{max_retries}");
			if matches!(this.is_capped(), None | Some(true)) {
				// This could be either too much buffered, or it could mean we got a response before we read the request body.
				debug!("buffered too much to attempt a retry");
				return last_res.expect("should only be capped if we had a previous attempt");
			}
			if !last {
				// Stop cloning on our last
				next = Some(this.clone());
			}
			let mut head = head.clone();
			if let Some(state) = substrate_state.as_ref() {
				head.extensions.insert(state.clone());
			}
			if n > 0 {
				log.retry_attempt = Some(n);
				head.headers.insert(
					HeaderName::from_static("x-retry-attempt"),
					HeaderValue::try_from(format!("{n}")).expect("number is always a valid header value"),
				);
			}
			let body = replay_state
				.as_ref()
				.expect("retry state is initialized")
				.wrap(http::RawBody::new(this));
			let req = Request::from_parts(head, body);
			let mut res = self
				.attempt_upstream(
					log,
					&mut req_upgrade,
					llm_request_policies.clone(),
					&selected_backend,
					backend_policies.clone(),
					Some(route_path.clone()),
					response_policies,
					req,
					&mut substrate_state,
					&mut attempted_providers,
					prev_attempt_was_seat,
				)
				.await
				// attempt_upstream always snapshots
				.explicitly_skip_snapshot();
			let this_attempt_was_seat = log.credential_mode != llm::CredentialBillingMode::VaultedApiKey;
			let stale_assignment = is_stale_assignment(&res);
			if stale_assignment && let Some(state) = substrate_state.as_mut() {
				// Clear the request-local assignment and evict the same generation from the shared cache.
				state.evict();
			}
			let retryable = !last
				&& if substrate_default_retry {
					stale_assignment
				} else {
					should_retry(
						&res,
						retries.as_ref().unwrap(),
						log.request_snapshot.as_deref(),
					)
				};
			if !retryable {
				if !last {
					debug!("response not retry-able");
				}
				return if stale_assignment && substrate_state.is_some() {
					Ok(http::substrate::stale_assignment_unavailable())
				} else {
					res
				};
			}
			debug!(
				backoff=?retry_backoff,
				"attempting another retry, last result was {} {:?}",
				res.is_err(),
				res.as_ref().map(|r| r.status())
			);
			prev_attempt_was_seat |= this_attempt_was_seat;
			finalize_attempt_for_retry(log, &mut res);
			last_res = Some(res);
			if let Some(bo) = retry_backoff {
				let fut = if let Some(request_timeout) = request_timeout {
					let deadline = tokio::time::Instant::from_std(log.start.as_instant() + request_timeout);
					tokio::time::timeout_at(deadline, tokio::time::sleep(bo)).await
				} else {
					tokio::time::sleep(bo).await;
					Ok(())
				};
				fut
					.map_err(|_| ProxyError::RequestTimeout)
					// attempt_upstream always snapshots
					.explicitly_skip_snapshot()?
			}
		}
		unreachable!()
	}

	#[allow(clippy::result_large_err)]
	fn connect_tunnel<'a>(
		&'a self,
		log: &'a mut RequestLog,
		upgrade: OnUpgrade,
		selected_backend: &'a RouteBackend,
		backend_policies: Arc<BackendPolicies>,
		response_policies: &'a mut ResponsePolicies,
		req: &'a mut Request,
	) -> futures_util::future::BoxFuture<'a, Result<Response, ProxyError>> {
		self
			.connect_tunnel_inner(
				log,
				upgrade,
				selected_backend,
				backend_policies,
				response_policies,
				req,
			)
			.boxed()
	}

	#[allow(clippy::result_large_err)]
	async fn connect_tunnel_inner(
		&self,
		log: &mut RequestLog,
		upgrade: OnUpgrade,
		selected_backend: &RouteBackend,
		backend_policies: Arc<BackendPolicies>,
		response_policies: &mut ResponsePolicies,
		req: &mut Request,
	) -> Result<Response, ProxyError> {
		let backend_call = build_connect_backend_call(
			self.inputs.as_ref(),
			&selected_backend.backend.backend,
			backend_policies,
			log,
			req,
		)?;
		let backend_info = auth::BackendInfo {
			target: selected_backend.backend.backend.target(),
			call_target: backend_call.target.clone(),
			inputs: self.inputs.clone(),
		};
		set_backend_cel_context(
			req,
			Some(&log),
			backend_call.static_target.then_some(&backend_call.target),
		);
		{
			let mut maybe_log = Some(&mut *log);
			apply_backend_policies(
				backend_info,
				self.policy_client(),
				&backend_call,
				req,
				&mut maybe_log,
				response_policies,
				NonSubscriptionHeaderStrip::default(),
			)
			.await?;
		}
		log.endpoint = Some(backend_call.target.clone());
		log.request_snapshot = snapshot_connect_request(log, req).map(Arc::new);

		// CONNECT establishes a raw byte tunnel after any configured backend transport
		// has been established. Backend TLS applies to the gateway-to-backend leg.
		let transport = build_backend_transport(
			&self.inputs,
			&backend_call,
			required_upstream_version(&backend_call, req),
			req
				.extensions()
				.get::<WaypointService>()
				.is_some()
				.then_some(HboneSourceRole::Waypoint),
			None,
		)
		.await?;
		log.upstream_dispatched = true;
		let upstream = self
			.inputs
			.upstream
			.connect_raw(
				backend_call.target,
				client::ConnectionConfig {
					transport,
					tcp: backend_call.backend_policies.tcp.clone(),
					max_connection_duration: None,
					backend: Some(selected_backend.backend.backend.name()),
				},
				matches!(&selected_backend.backend.backend, Backend::Dynamic(_, _)),
			)
			.await?;
		let mut resp = ::http::Response::builder()
			.status(StatusCode::OK)
			.body(http::Body::empty())
			.map_err(ProxyError::Http)?;
		resp.extensions_mut().insert(ConnectTunnel {
			upgrade,
			upstream: Arc::new(Mutex::new(Some(upstream))),
		});
		Ok(resp)
	}

	async fn handle_frontend_policies(
		&self,
		frontend_policies: &FrontendPolices,
		log: &mut RequestLog,
		req: &mut Request,
	) -> Result<(), ProxyError> {
		// Deferred so rejected requests still get logging and tracing set up below.
		let normalized = frontend_policies.http.as_ref().map_or(Ok(()), |p| {
			http::normalize_path_for_proxy(req, &p.normalize)
		});

		frontend_policies.register_cel_expressions(log.cel.ctx());

		if let Some(lp) = &frontend_policies.access_log {
			apply_logging_policy_to_log(log, lp);
		}

		if let Some(mf) = &frontend_policies.metrics_fields
			&& !mf.add.is_empty()
		{
			log.cel.metric_fields = crate::telemetry::log::MetricFields {
				add: mf.add.clone(),
			};
		}

		if let Some(alp) = frontend_policies.access_log_otlp.as_deref() {
			log.otel_logger = alp
				.get_or_init(self.policy_client())
				.map(|l| Some(l.clone()))
				.unwrap_or_else(|e| {
					warn!("failed to initialize OTLP access logger: {e}");
					None
				});
		}

		let mut sampler = TraceSampler::default();
		if let Some(tp) = frontend_policies.tracing.as_deref() {
			// Apply sampling overrides if present
			if let Some(rs) = &tp.config.random_sampling {
				sampler.random_sampling = Some(rs.clone());
				log.cel.cel_context.register_expression(rs.as_ref());
			}
			if let Some(cs) = &tp.config.client_sampling {
				sampler.client_sampling = Some(cs.clone());
				log.cel.cel_context.register_expression(cs.as_ref());
			}
			if let Some(pns) = &tp.config.parent_not_sampled {
				sampler.parent_not_sampled = Some(pns.clone());
				log.cel.cel_context.register_expression(pns.as_ref());
			}
			if let Some(f) = &tp.config.filter {
				log.cel.cel_context.register_log_expression(f.as_ref());
			}
			// Re-apply request so any newly required attributes are captured before sampling
		}
		log.cel.ctx().maybe_buffer_request_body(req).await;

		let trace_parent = trc::TraceParent::from_request(req);
		let (trace_sampled, trace_decision) = sampler.trace_sampled(req, trace_parent.as_ref());
		dtrace::trace(|trace| trace.trace_sampling(trace_decision));
		// Recorded even when unsampled so the access log can still correlate by trace id
		log.incoming_span = trace_parent.clone();

		// Use dynamic tracer from frontend policy if available, otherwise use static tracer
		if trace_sampled {
			log.tracer = if let Some(tp) = frontend_policies.tracing.as_deref() {
				debug!(
					resources_count=%tp.config.resources.len(),
					attrs_count=%tp.config.attributes.len(),
					"Using dynamic tracer from frontend policy"
				);

				tp.get_or_init(self.policy_client())
					.map(|t| Some(t.clone()))
					.unwrap_or_else(|e| {
						warn!("ignoring invalid tracing policy: {e}");
						None
					})
			} else {
				None
			};
			// Register CEL expressions from the tracer
			if let Some(tracer) = &log.tracer {
				log.cel.register(tracer.fields.as_ref());
			}

			// Now create outgoing span with the correct tracer already set
			let mut ns = match &trace_parent {
				// Build a new span off the existing trace
				Some(tp) => tp.new_span(),
				// Build an entirely new trace
				None => TraceParent::new(),
			};
			ns.set_sampled(true);
			ns.insert_header(req);
			log.outgoing_span = Some(ns);
		}
		log.insert_span_writer(req.extensions_mut());
		normalized
	}

	fn detect_misdirected(
		bind: &BindSnapshot,
		req: &Request,
		selected_listener: &Listener,
	) -> Result<(), ProxyError> {
		if !matches!(
			selected_listener.protocol,
			ListenerProtocol::HTTPS(_) | ListenerProtocol::TLS(_)
		) {
			return Ok(());
		}
		// Substrate checks each HTTP authority independently of the ClientHello SNI.
		if req.extensions().get::<ActorIdentity>().is_some() {
			return Ok(());
		}

		// From the spec:
		// * If another Listener has an exact match or more specific wildcard entry,
		//   the Gateway SHOULD return a 421.
		// * If the current Listener (selected by SNI matching during ClientHello)
		//   does not match the Host:
		//     * If another Listener does match the Host, the Gateway SHOULD return a
		//       421.
		//     * If no other Listener matches the Host, the Gateway MUST return a
		//       404.
		let host = http::get_host(req).map_err(|_| ProxyError::RouteNotFound)?;
		// Use protocol-filtered matching: since we're in a TLS context (checked
		// above), only compare against other TLS-capable listeners. Without this
		// filter, an HTTP listener with the same wildcard hostname could be
		// returned by best_match(), causing a spurious 421 when BindProtocol::auto
		// serves both HTTP and HTTPS listeners on the same bind.
		let new_best_listener = bind
			.listeners
			.best_match_tls(host)
			.filter(|l| l.key != selected_listener.key);

		// "If another listener has a more specific match..."
		if let Some(new_best) = new_best_listener {
			debug!(
				"misdirected, more specific match for {host} ({})",
				new_best.key
			);
			return Err(ProxyError::MisdirectedRequest);
		}
		let host_matches_listener = selected_listener.matches(host);
		// "If the current Listener does not match the host..."
		if !host_matches_listener {
			debug!(
				"misdirected, host {host} no longer matches ({})",
				selected_listener.key
			);
			Err(ProxyError::RouteNotFound)
		} else {
			Ok(())
		}
	}

	#[allow(clippy::too_many_arguments)]
	#[allow(clippy::large_enum_variant)]
	#[allow(clippy::result_large_err)]
	async fn attempt_upstream(
		&self,
		log: &mut RequestLog,
		req_upgrade: &mut Option<RequestUpgrade>,
		route_policies: Arc<store::LLMRequestPolicies>,
		selected_backend: &RouteBackend,
		backend_policies: Arc<BackendPolicies>,
		route_path: Option<RoutePath<'_>>,
		response_policies: &mut ResponsePolicies,
		mut req: Request,
		substrate_state: &mut Option<http::substrate::SubstrateRequestState>,
		attempted_providers: &mut Vec<Strng>,
		prev_attempt_was_seat: bool,
	) -> Result<Response, ProxyError> {
		if let Some(backend_timeout) = response_policies
			.timeout
			.as_ref()
			.and_then(|t| t.backend_request_timeout)
		{
			req
				.extensions_mut()
				.insert(BackendRequestTimeout(backend_timeout));
		}
		let upgrade_req_headers = req_upgrade.is_some().then(|| req.headers().clone());
		let mut req_opt = Some(req);
		let timeout = response_policies
			.timeout
			.as_ref()
			.and_then(|t| t.request_timeout);
		let start = log.start;
		let call = make_backend_call(
			self.inputs.clone(),
			route_policies.clone(),
			&selected_backend.backend.backend,
			backend_policies,
			route_path,
			MustSnapshot::new(&mut req_opt),
			Some(log),
			response_policies,
			substrate_state,
			attempted_providers,
			prev_attempt_was_seat,
		)
		.assert_size::<{ MAKE_BACKEND_CALL_FUTURE_SIZE }>();

		// Setup timeout
		let call_result = if let Some(timeout) = timeout {
			let deadline = tokio::time::Instant::from_std(start.as_instant() + timeout);
			let fut = tokio::time::timeout_at(deadline, call);
			fut.await
		} else {
			Ok(call.await)
		};

		// Any path that sent the request upstream took (and snapshotted) it. If it is still here,
		// the response was generated locally (error, timeout, or direct response); snapshot it now.
		if let Some(mut req) = req_opt.take() {
			log.request_snapshot = log
				.cel
				.cel_context
				.maybe_snapshot_request(&mut req, true)
				.map(Arc::new);
		}

		// If ext_proc returned an ImmediateResponse during the request body phase, it stored
		// the response and dropped the body channel.  Return it regardless of whether the
		// upstream call succeeded (with empty body) or failed (body parse error).
		if let Some(resp) = response_policies.take_ext_proc_body_immediate_response() {
			return Err(ProxyError::direct_response_from(
				ProxyResponseReason::ExtProc,
				resp,
			));
		}

		// Run the actual call
		let mut resp = match call_result {
			Ok(Ok(resp)) => resp,
			Ok(Err(e)) => return Err(e),
			Err(_) => {
				return Err(ProxyError::RequestTimeout);
			},
		};
		if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
			let Some(upgrade) = req_upgrade.take() else {
				return Err(ProxyError::UpgradeFailed(None, None));
			};
			resp.extensions_mut().insert(upgrade);
			// Store prompt guard + policy client for the WebSocket upgrade path.
			if let Some(prompt_guard) = route_policies
				.llm
				.as_deref()
				.and_then(|p| p.prompt_guard.clone())
				.filter(|g| g.streaming.is_enabled())
			{
				let policy_client = self
					.policy_client()
					.with_parent_extensions(resp.extensions());
				resp.extensions_mut().insert(RealtimeGuardContext {
					prompt_guard,
					policy_client,
					req_headers: upgrade_req_headers.unwrap_or_default(),
					request_snapshot: log.request_snapshot.clone(),
				});
			}
		}

		// gRPC status can be in the initial headers or a trailer, add if they are here
		maybe_set_grpc_status(&log.grpc_status, resp.headers());

		Ok(resp)
	}

	fn policy_client(&self) -> PolicyClient {
		PolicyClient::new(self.inputs.clone())
	}
}

pub(crate) fn resolve_backend(
	b: RouteBackendReference,
	pi: &ProxyInputs,
) -> Result<RouteBackend, ProxyError> {
	let backend_ref = b
		.target
		.as_backend_reference()
		.ok_or(ProxyError::InvalidBackendType)?;
	let backend = super::resolve_backend(&backend_ref, pi)?;
	Ok(RouteBackend {
		weight: b.weight,
		backend,
		inline_policies: b.inline_policies,
	})
}

async fn handle_upgrade(
	req_upgrade_type: RequestUpgrade,
	mut resp: Response,
	mut log: DropOnLog,
	realtime_guard_context: Option<RealtimeGuardContext>,
) -> Result<Response, ProxyError> {
	let RequestUpgrade {
		upgrade_type,
		upgrade,
	} = req_upgrade_type;
	let buffer_limit = http::response_buffer_limit(&resp);
	let resp_upgrade_type = get_upgrade_type(resp.headers());
	// Case insensitive: https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.1
	if !resp_upgrade_type
		.as_ref()
		.is_some_and(|rt| upgrade_type.as_bytes().eq_ignore_ascii_case(rt.as_bytes()))
	{
		return Err(ProxyError::UpgradeFailed(
			Some(upgrade_type),
			resp_upgrade_type,
		));
	}
	let response_upgraded = resp
		.extensions_mut()
		.remove::<OnUpgrade>()
		.ok_or_else(|| ProxyError::ProcessingString("no upgrade".to_string()))?
		.await
		.map_err(|e| ProxyError::ProcessingString(format!("upgrade failed: {e:?}")))?;
	tokio::task::spawn(async move {
		let req = match upgrade.await {
			Ok(u) => u,
			Err(e) => {
				error!("upgrade error: {e}");
				return;
			},
		};
		let mut server = TokioIo::new(response_upgraded);
		let ws_session = log.as_mut().and_then(|log| {
			let llm_req = log.llm_request.as_ref()?;
			if !matches!(
				llm_req.input_format,
				InputFormat::Realtime | InputFormat::Responses
			) {
				return None;
			}
			let input_format = llm_req.input_format;
			let llm = log.llm_response.clone();
			let llm_info = LLMInfo::new(llm_req.clone(), LLMResponse::default());
			llm.store(Some(llm_info));
			let budgets = std::mem::take(&mut log.budgets);
			let session_budgets =
				(!budgets.is_empty()).then(|| parse::websocket::WebSocketBudgetSession {
					budgets,
					catalog: log.model_catalog.clone(),
					credential_mode: log.credential_mode,
					seat_id: log.seat_id.as_ref().map(ToString::to_string),
					spilled_over: log.spilled_over,
				});
			Some((input_format, llm, session_budgets, log.guardrails.clone()))
		});
		if let Some((input_format, llm, session_budgets, guardrails)) = ws_session {
			if input_format == InputFormat::Realtime
				&& let Some(guard_context) = realtime_guard_context
			{
				parse::websocket::guarded_realtime_proxy(
					TokioIo::new(req),
					server,
					buffer_limit,
					guard_context.prompt_guard,
					guard_context.policy_client,
					llm,
					guard_context.req_headers,
					guard_context.request_snapshot,
					guardrails,
					session_budgets,
				)
				.await;
				return;
			}
			parse::websocket::proxy_metered_websocket(
				TokioIo::new(req),
				server,
				llm,
				buffer_limit,
				input_format,
				session_budgets,
			)
			.await;
		} else {
			let _ = agent_core::copy::copy_bidirectional(
				&mut TokioIo::new(req),
				&mut server,
				&agent_core::copy::ConnectionResult {},
			)
			.await;
		}
		// Make sure we only emit log after we are done with the entire connection
		drop(log);
	});
	Ok(resp)
}

fn handle_connect_tunnel(connect: ConnectTunnel, resp: Response, log: DropOnLog) -> Response {
	tokio::task::spawn(async move {
		let Some(mut upstream) = connect
			.upstream
			.lock()
			.expect("CONNECT upstream lock")
			.take()
		else {
			return;
		};
		let downstream = match connect.upgrade.await {
			Ok(u) => u,
			Err(e) => {
				error!("CONNECT upgrade error: {e}");
				return;
			},
		};
		let mut downstream = TokioIo::new(downstream);
		let _ = agent_core::copy::copy_bidirectional(
			&mut downstream,
			&mut upstream,
			&agent_core::copy::ConnectionResult {},
		)
		.await;
		drop(log);
	});
	resp
}

fn snapshot_connect_request(
	log: &mut RequestLog,
	req: &mut Request,
) -> Option<cel::RequestSnapshot> {
	let mut snapshot = log.cel.cel_context.maybe_snapshot_request(req, false)?;
	if snapshot.path.path().is_empty()
		&& let Some(authority) = snapshot.host.clone()
	{
		let scheme = if log.tls_info.is_some() {
			Scheme::HTTPS
		} else {
			Scheme::HTTP
		};
		let mut parts = ::http::uri::Parts::default();
		parts.scheme = Some(scheme.clone());
		parts.authority = Some(authority);
		parts.path_and_query = Some(PathAndQuery::from_static("/"));
		if let Ok(uri) = Uri::from_parts(parts) {
			snapshot.path = uri;
			snapshot.scheme = Some(scheme);
		}
	}
	Some(snapshot)
}

/// Build the `x-istio-source` / `x-forwarded-network` / `baggage` headers added
/// to outbound HBONE CONNECTs.
pub(crate) fn build_hbone_headers(
	inputs: &ProxyInputs,
	source: Option<HboneSourceRole>,
) -> HboneHeaders {
	let baggage = inputs
		.stores
		.read_discovery()
		.self_workload
		.get()
		.map(format_baggage)
		.map(strng::new);
	HboneHeaders {
		source,
		forwarded_network: inputs.cfg.network.clone(),
		baggage,
	}
}

/// Format matches Istio's `baggageFormat`.
fn format_baggage(w: &Workload) -> String {
	format!(
		"k8s.cluster.name={},k8s.namespace.name={},k8s.deployment.name={},service.name={},service.version={}",
		w.cluster_id, w.namespace, w.workload_name, w.canonical_name, w.canonical_revision,
	)
}

/// Selects the ALPN protocol set for a SPIFFE-sourced upstream connection. An explicit `alpn` is
/// used verbatim regardless of the per-request hint; otherwise a version hint narrows the default
/// `h2,http/1.1` set to a single protocol.
fn spiffe_backend_alpns(
	spiffe_tls: &SpiffeBackendTLS,
	version_override: Option<::http::Version>,
) -> Vec<Vec<u8>> {
	match (&spiffe_tls.alpn, version_override) {
		(Some(alpn), _) => alpn.iter().map(|a| a.as_bytes().to_vec()).collect(),
		(None, Some(::http::Version::HTTP_11)) => vec![b"http/1.1".to_vec()],
		(None, Some(::http::Version::HTTP_2)) => vec![b"h2".to_vec()],
		(None, _) => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
	}
}

/// Resolves a [`BackendTLS`] policy into a concrete [`VersionedBackendTLS`] for this connection.
/// Static configs are returned directly; SPIFFE-sourced configs are built from the live
/// [`SpiffeClient`](control::spiffe::SpiffeClient) so they pick up SVID rotation.
fn resolve_backend_tls(
	inputs: &ProxyInputs,
	backend_tls: BackendTLS,
	http_version_override: Option<::http::Version>,
) -> Result<VersionedBackendTLS, ProxyError> {
	match &backend_tls.source {
		BackendTLSSource::Static(per_alpn_config) => {
			let config = per_alpn_config.config_for(http_version_override);
			Ok(VersionedBackendTLS {
				hostname_override: backend_tls.hostname_override.clone(),
				config,
				expected_identities: None,
				peer_identity_mode: transport::tls::PeerIdentityMode::Istio,
				client_certificate: None,
			})
		},
		BackendTLSSource::Spiffe(spiffe_tls) => {
			let spiffe = inputs.spiffe.as_ref().ok_or_else(|| {
				ProxyError::Processing(anyhow!(
					"backend TLS is configured for SPIFFE, but SPIFFE is not enabled; set config.spiffe.endpoint"
				))
			})?;
			let alpns = spiffe_backend_alpns(spiffe_tls, http_version_override);
			let config = spiffe
				.client_config(
					alpns,
					spiffe_tls.verify_sans.clone(),
					spiffe_tls.trust_domains.clone(),
				)
				.map_err(|e| ProxyError::Processing(anyhow!("SPIFFE backend TLS: {e}")))?;
			Ok(VersionedBackendTLS {
				hostname_override: backend_tls.hostname_override.clone(),
				config,
				expected_identities: None,
				peer_identity_mode: transport::tls::PeerIdentityMode::Spiffe,
				client_certificate: None,
			})
		},
		BackendTLSSource::Invalid(err) => Err(ProxyError::Processing(anyhow!(
			"backend TLS policy is invalid: {err}"
		))),
	}
}

pub async fn build_transport(
	inputs: &ProxyInputs,
	backend_call: &BackendCall,
	hbone_source: Option<HboneSourceRole>,
	backend_tls: Option<BackendTLS>,
	backend_tunnel: Option<&backend::Tunnel>,
	backend_http_version_override: Option<::http::Version>,
) -> Result<Transport, ProxyError> {
	let backend_tls = backend_tls
		.map(|btls| resolve_backend_tls(inputs, btls, backend_http_version_override))
		.transpose()?;
	let app_transport = if let Some(tls) = backend_tls {
		ApplicationTransport::Tls(tls)
	} else {
		ApplicationTransport::Plaintext
	};
	if let Some(tun) = backend_tunnel {
		let resolved;
		let call = if let Some(call) = backend_call.tunnel_proxy.as_deref() {
			call
		} else {
			let backend: BackendWithPolicies =
				super::resolve_simple_backend_with_policies(&tun.proxy, inputs)?.into();
			let pols =
				crate::proxy::tcpproxy::get_backend_policies(inputs, &backend, &tun.policies, None);
			resolved =
				TCPProxy::build_backend_call(&mut None, None, inputs, &backend.backend, pols, None)?;
			&resolved
		};
		let tunnel_backend_tls = call.backend_policies.backend_tls.clone();
		let tunnel_auth = call.backend_policies.backend_auth.clone();
		// This is a bounded recursion; this code is only called when backend_tunnel is set, and in this call
		// we never set it.
		let transport = Box::pin(build_transport(
			inputs,
			call,
			hbone_source,
			tunnel_backend_tls,
			None,
			// Currently we only support HTTP/1.1
			Some(::http::Version::HTTP_11),
		))
		.await?;
		trace!("built tunnel to {:?}", call.target);
		let token = if let Some(auth) = tunnel_auth {
			Some(auth::apply_tunnel_auth(&auth)?)
		} else {
			None
		};
		let tc = client::TunnelConfig {
			connection: Box::new(client::ConnectionConfig {
				transport,
				tcp: call.backend_policies.tcp.clone(),
				max_connection_duration: None,
				backend: None,
			}),
			target: call.target.clone(),
			token,
			connect_headers: backend_call.connect_headers.clone(),
			connect: tun.mode == backend::TunnelMode::Connect,
		};
		return Ok(Transport::Tunnel(app_transport, tc));
	}

	// Check if we should route through a waypoint proxy (ingress_use_waypoint)
	if let (Some(wp), Some(ca)) = (backend_call.waypoint(), &inputs.ca) {
		if ca.get_identity().await.is_ok() {
			tracing::debug!("using HBONE waypoint at {} for service", wp.address);
			return Ok(Transport::HboneWaypoint {
				waypoint_address: wp.address,
				identities: wp.identities.clone(),
				inner: app_transport,
			});
		} else {
			return Err(ProxyError::Processing(anyhow::anyhow!(
				"ingress_use_waypoint: wanted HBONE to waypoint but CA is not available"
			)));
		}
	}

	// Check if we need double hbone
	if let (
		Some((gw_addr, gw_identities)),
		Some((InboundProtocol::HBONE, waypoint_identities)),
		Some(ca),
	) = (
		backend_call.network_gateway(),
		&backend_call.transport_override,
		&inputs.ca,
	) {
		if ca.get_identity().await.is_ok() {
			// Extract gateway IP from the gateway address
			let gateway_ip = match &gw_addr.destination {
				types::discovery::gatewayaddress::Destination::Address(net_addr) => net_addr.address,
				types::discovery::gatewayaddress::Destination::Hostname(_) => {
					warn!("hostname-based gateway addresses not yet supported");
					return Ok(app_transport.into());
				},
			};

			let gateway_socket_addr = SocketAddr::new(gateway_ip, gw_addr.hbone_mtls_port);

			tracing::debug!(
				"using double hbone through gateway {:?} at {}",
				gw_addr,
				gateway_socket_addr
			);
			return Ok(Transport::DoubleHbone {
				gateway_address: gateway_socket_addr,
				gateway_identities: gw_identities.clone(),
				waypoint_identities: waypoint_identities.clone(),
				inner: app_transport,
				headers: build_hbone_headers(inputs, hbone_source),
			});
		} else {
			warn!("wanted double hbone but CA is not available");
			return Ok(app_transport.into());
		}
	}

	Ok(match (&backend_call.transport_override, &inputs.ca) {
		// Use legacy mTLS if they did not define a TLS policy. We could do double TLS but Istio doesn't,
		// so maintain bug-for-bug parity
		(Some((InboundProtocol::LegacyIstioMtls, idents)), Some(ca))
			if matches!(app_transport, ApplicationTransport::Plaintext) =>
		{
			if let Ok(id) = ca.get_identity().await {
				Some(id.legacy_mtls(idents.clone())).into()
			} else {
				warn!("wanted TLS but CA is not available");
				app_transport.into()
			}
		},
		(Some((InboundProtocol::HBONE, idents)), Some(ca)) => {
			if ca.get_identity().await.is_ok() {
				Transport::Hbone(
					app_transport,
					backend_call.hbone_port,
					idents.clone(),
					build_hbone_headers(inputs, hbone_source),
				)
			} else {
				warn!("wanted TLS but CA is not available");
				app_transport.into()
			}
		},
		(_, _) => app_transport.into(),
	})
}

/// The upstream HTTP version `req` is pinned to on this backend, if any; see
/// [`backend::HTTP::required_version`]. `build_backend_transport` narrows the backend TLS ALPN offer
/// to it, matching the request version set by [`backend::HTTP::apply`].
fn required_upstream_version(backend_call: &BackendCall, req: &Request) -> Option<::http::Version> {
	let override_version = backend_call.http_version_override;
	match backend_call.backend_policies.http.as_ref() {
		Some(http) => http.required_version(req, override_version),
		None => backend::HTTP::default().required_version(req, override_version),
	}
}

async fn build_backend_transport(
	inputs: &ProxyInputs,
	backend_call: &BackendCall,
	version: Option<::http::Version>,
	hbone_source: Option<HboneSourceRole>,
	client_certificate: Option<&http::backendtls::ClientCertificate>,
) -> Result<Transport, ProxyError> {
	if let Some(certificate) = client_certificate {
		let tls = backend_call
			.backend_policies
			.backend_tls
			.as_ref()
			.ok_or_else(|| {
				ProxyError::SubstrateEgressDenied(
					"provider client certificate requires HTTPS backend TLS".to_owned(),
				)
			})?;
		if tls.has_client_identity() {
			return Err(ProxyError::SubstrateEgressDenied(
				"provider client certificate conflicts with the configured backend TLS identity".to_owned(),
			));
		}
		let tls = resolve_backend_tls(inputs, tls.clone(), version)?;
		return build_transport(
			inputs,
			backend_call,
			hbone_source,
			None,
			backend_call.backend_policies.tunnel.as_ref(),
			version,
		)
		.await
		.map(|transport| replace_application_tls(transport, certificate.apply_to(&tls)));
	}
	build_transport(
		inputs,
		backend_call,
		hbone_source,
		backend_call.backend_policies.backend_tls.clone(),
		backend_call.backend_policies.tunnel.as_ref(),
		version,
	)
	.await
}

fn replace_application_tls(transport: Transport, tls: VersionedBackendTLS) -> Transport {
	let application = ApplicationTransport::Tls(tls);
	match transport {
		Transport::Plain(_) => Transport::Plain(application),
		Transport::Tunnel(_, config) => Transport::Tunnel(application, config),
		Transport::Hbone(_, port, identities, headers) => {
			Transport::Hbone(application, port, identities, headers)
		},
		Transport::DoubleHbone {
			gateway_address,
			gateway_identities,
			waypoint_identities,
			headers,
			..
		} => Transport::DoubleHbone {
			gateway_address,
			gateway_identities,
			waypoint_identities,
			inner: application,
			headers,
		},
		Transport::HboneWaypoint {
			waypoint_address,
			identities,
			..
		} => Transport::HboneWaypoint {
			waypoint_address,
			identities,
			inner: application,
		},
	}
}

fn get_backend_policies(
	inputs: &ProxyInputs,
	// Backend, and policies specifically inlined on this backend object
	backend: &BackendWithPolicies,
	inline_policies: &[BackendTrafficPolicy],
	path: Option<RoutePath>,
) -> BackendPolicies {
	inputs.stores.read_binds().backend_policies(
		backend.backend.target_ref(),
		// Precedence: Selector < Backend inline < backendRef inline
		// Note this differs from the logical chain of objects (Route -> backendRef -> backend),
		// because a backendRef is actually more specific: its one *specific usage* of the backend.
		// For example, we may say to use TLS for a Backend, but in a specific TLSRoute backendRef we disable
		// as it is already TLS.
		&[&backend.inline_policies, inline_policies],
		path,
	)
}

pub struct MustSnapshot<'a>(&'a mut Option<Request>);

impl<'a> MustSnapshot<'a> {
	pub fn new(req: &'a mut Option<Request>) -> Self {
		Self(req)
	}
	pub fn take_and_snapshot_clearing_extensions(
		self,
		log: Option<&mut &mut RequestLog>,
	) -> Result<Request, ProxyError> {
		self.take_and_snapshot(log, true)
	}
	pub fn take_and_snapshot_without_clearing_extensions(
		self,
		log: Option<&mut &mut RequestLog>,
	) -> Result<Request, ProxyError> {
		self.take_and_snapshot(log, false)
	}
	fn take_and_snapshot(
		self,
		mut log: Option<&mut &mut RequestLog>,
		clear: bool,
	) -> Result<Request, ProxyError> {
		if let Some(mut req) = self.0.take() {
			if let Some(l) = log.take() {
				// Do not clear extensions
				l.request_snapshot = l
					.cel
					.cel_context
					.maybe_snapshot_request(&mut req, clear)
					.map(Arc::new);
			};
			Ok(req)
		} else {
			Err(ProxyError::ProcessingString(
				"request already snapshot".into(),
			))
		}
	}
}

impl Deref for MustSnapshot<'_> {
	type Target = Request;
	fn deref(&self) -> &Self::Target {
		self.0.as_ref().expect("unreachable")
	}
}
impl DerefMut for MustSnapshot<'_> {
	fn deref_mut(&mut self) -> &mut Self::Target {
		self.0.as_mut().expect("unreachable")
	}
}

/// A concrete target resolved by an in-process dynamic backend implementation.
///
/// This is deliberately distinct from a configured CEL target expression: the
/// latter is evaluated against the request at the dynamic-backend boundary,
/// while this value is already a trusted, concrete result of that operation.
#[derive(Debug, Clone)]
pub(crate) struct DynamicBackendOverride(pub Target);

fn target_from_request(req: &Request) -> Result<Target, ProxyError> {
	let host = http::get_host(req)?;
	let port = req
		.uri()
		.port_u16()
		.unwrap_or_else(|| match req.uri().scheme() {
			Some(s) if *s == Scheme::HTTPS => 443,
			_ => 80,
		});
	Ok(Target::from((host, port)))
}

/// Resolves a dynamic backend to a concrete target with consistent precedence:
/// an in-process result, then the configured CEL expression, then the
/// caller-provided protocol fallback.
pub(super) fn resolve_dynamic_backend_target<'a>(
	in_process: Option<&'a DynamicBackendOverride>,
	executor: &'a crate::cel::Executor<'a>,
	expr: &'a Option<Arc<crate::cel::Expression>>,
	fallback: impl FnOnce() -> Result<Target, ProxyError>,
) -> Result<Target, ProxyError> {
	match (in_process, expr.as_deref()) {
		(Some(target), _) => Ok(target.0.clone()),
		(None, Some(expr)) => evaluate_dynamic_backend_target(executor, expr),
		(None, None) => fallback(),
	}
}

fn evaluate_dynamic_backend_target(
	executor: &crate::cel::Executor<'_>,
	expr: &crate::cel::Expression,
) -> Result<Target, ProxyError> {
	let value = executor.eval(expr).map_err(|e| {
		ProxyError::ProcessingString(format!("dynamic backend target expression eval: {e}"))
	})?;
	let json = value.json().map_err(|e| {
		ProxyError::ProcessingString(format!(
			"dynamic backend target expression JSON conversion: {e}"
		))
	})?;
	let serde_json::Value::String(s) = json else {
		return Err(ProxyError::ProcessingString(
			"dynamic backend target expression must evaluate to a host:port string".to_string(),
		));
	};
	let target = Target::try_from(s.as_str())
		.map_err(|e| ProxyError::ProcessingString(format!("dynamic backend target {s:?}: {e}")))?;
	match target {
		Target::Address(_) | Target::Hostname(_, _) => Ok(target),
		Target::UnixSocket(_) => Err(ProxyError::ProcessingString(format!(
			"dynamic backend target {s:?} must be a host:port"
		))),
	}
}

fn resolve_tunnel_backend_call(
	inputs: &ProxyInputs,
	tunnel: &backend::Tunnel,
	req: &Request,
) -> Result<BackendCall, ProxyError> {
	let backend = super::resolve_tunnel_backend(&tunnel.proxy, inputs)?;
	let policies =
		crate::proxy::tcpproxy::get_backend_policies(inputs, &backend, &tunnel.policies, None);
	if let Backend::Dynamic(_, expr) = &backend.backend {
		let executor = crate::cel::Executor::new_request(req);
		let target = resolve_dynamic_backend_target(
			req.extensions().get::<DynamicBackendOverride>(),
			&executor,
			expr,
			|| target_from_request(req),
		)?;
		return Ok(BackendCall::new(target, policies));
	}
	TCPProxy::build_backend_call(&mut None, None, inputs, &backend.backend, policies, None)
}

fn check_request_budgets(
	log: &Option<&mut RequestLog>,
	mode: llm::CredentialBillingMode,
) -> Result<(), ProxyError> {
	if let Some(log) = log.as_deref() {
		for budget in &log.budgets {
			if let Some(exceeded) = budget
				.check_for_mode(mode)
				.map_err(ProxyError::Processing)?
			{
				return Err(ProxyError::BudgetExceeded(exceeded));
			}
		}
	}
	Ok(())
}

fn merge_subscription_cache_excluded_headers(
	base: &Arc<Vec<HeaderName>>,
	configs: &[auth::SubscriptionPassthroughAuth],
) -> Arc<Vec<HeaderName>> {
	if configs.is_empty() {
		return Arc::clone(base);
	}
	let mut merged: Option<Vec<HeaderName>> = None;
	let mut push_if_missing = |name: &HeaderName| {
		let already_present = merged.as_deref().unwrap_or(base.as_slice()).contains(name);
		if !already_present {
			merged
				.get_or_insert_with(|| base.as_ref().clone())
				.push(name.clone());
		}
	};
	for cfg in configs {
		push_if_missing(&cfg.source_header);
		if let Some(header) = &cfg.pool_mode_header {
			push_if_missing(header);
		}
		if let Some(header) = &cfg.seat_id_header {
			push_if_missing(header);
		}
	}
	merged.map(Arc::new).unwrap_or_else(|| Arc::clone(base))
}

fn build_non_subscription_strip_headers(
	backend: &Backend,
	registry_has_any: bool,
	cross_backend_ai_strip_headers: &[HeaderName],
	local_configs: &[auth::SubscriptionPassthroughAuth],
	prev_attempt_was_seat: bool,
) -> Vec<HeaderName> {
	let is_ai = matches!(backend, Backend::AI(..));
	if !is_ai && !prev_attempt_was_seat {
		return Vec::new();
	}
	let mut headers = if registry_has_any {
		cross_backend_ai_strip_headers.to_vec()
	} else if !local_configs.is_empty() || prev_attempt_was_seat {
		vec![
			HeaderName::from_static(auth::DEFAULT_UPSTREAM_AUTH_HEADER_STR),
			HeaderName::from_static(auth::DEFAULT_GATEWAY_KEY_HEADER_STR),
			HeaderName::from_static(llm::codex::ACCOUNT_ID_HEADER_STR),
			HeaderName::from_static(auth::DEFAULT_CREDENTIAL_MODE_HEADER_STR),
			HeaderName::from_static(auth::DEFAULT_SEAT_ID_HEADER_STR),
		]
	} else {
		Vec::new()
	};
	if is_ai {
		let mut push_unique = |name: &HeaderName| {
			if !headers.contains(name) {
				headers.push(name.clone());
			}
		};
		for cfg in local_configs {
			push_unique(&cfg.source_header);
			for h in &cfg.strip_gateway_headers {
				push_unique(h);
			}
			for h in &cfg.passthrough_headers {
				push_unique(h);
			}
			if let Some(h) = &cfg.pool_mode_header {
				push_unique(h);
			}
			if let Some(h) = &cfg.seat_id_header {
				push_unique(h);
			}
		}
	}
	headers
}

fn expression_references_llm(expr: &cel::Expression) -> bool {
	let attrs = expr.attributes();
	attrs.contains(crate::cel::Attributes::Llm)
		|| attrs.contains(crate::cel::Attributes::LlmCompletion)
		|| attrs.contains(crate::cel::Attributes::LlmToolCalls)
}

fn map_llm_setup_error(err: anyhow::Error) -> ProxyError {
	match err.downcast::<llm::AIError>() {
		Ok(ai_err) => ProxyError::AIRequest(ai_err),
		Err(err) => ProxyError::Processing(err),
	}
}

fn mark_subscription_sensitive_headers(
	req: &mut Request,
	base: &[HeaderName],
	configs: &[auth::SubscriptionPassthroughAuth],
) {
	if configs.is_empty() {
		crate::http::mark_sensitive_headers(req, base);
		return;
	}
	let mut sensitive = base.to_vec();
	let mut push_unique = |name: &HeaderName| {
		if !sensitive.contains(name) {
			sensitive.push(name.clone());
		}
	};
	for cfg in configs {
		push_unique(&cfg.source_header);
		for header in &cfg.strip_gateway_headers {
			push_unique(header);
		}
		if let Some(header) = &cfg.pool_mode_header {
			push_unique(header);
		}
		if let Some(header) = &cfg.seat_id_header {
			push_unique(header);
		}
	}
	crate::http::mark_sensitive_headers(req, &sensitive);
}

fn strip_untrusted_seat_headers(req: &mut Request, configs: &[auth::SubscriptionPassthroughAuth]) {
	let injected = req
		.extensions()
		.get::<http::ext_authz::ExtAuthzInjectedHeaders>()
		.cloned();
	let is_trusted = |name: &HeaderName| injected.as_ref().is_some_and(|m| m.contains(name));
	for default_name in [
		auth::DEFAULT_CREDENTIAL_MODE_HEADER_STR,
		auth::DEFAULT_SEAT_ID_HEADER_STR,
	] {
		let header = HeaderName::from_static(default_name);
		if !is_trusted(&header) {
			req.headers_mut().remove(&header);
		}
	}
	for cfg in configs {
		if let Some(header) = cfg.pool_mode_header.as_ref()
			&& !is_trusted(header)
		{
			req.headers_mut().remove(header);
		}
		if let Some(header) = cfg.seat_id_header.as_ref()
			&& !is_trusted(header)
		{
			req.headers_mut().remove(header);
		}
	}
}

fn collect_pool_exhausted_providers(
	ai: &llm::AIBackend,
	binds: &store::BindStore,
	backend_name: &ResourceName,
	parent_sub_cfg: Option<&auth::SubscriptionPassthroughAuth>,
	req: &Request,
) -> Vec<Strng> {
	let mut exhausted = Vec::new();
	ai.providers.any(|provider| {
		let sub_backend_name = BackendTargetRef::Backend {
			name: backend_name.name.as_ref(),
			namespace: backend_name.namespace.as_ref(),
			section: Some(provider.name.as_ref()),
			kind: backend_name.kind.as_deref(),
		};
		let policies = binds.sub_backend_policies(sub_backend_name, Some(&provider.inline_policies));
		let cfg = match policies.backend_auth.as_ref().and_then(|a| a.kind.as_ref()) {
			Some(auth::BackendAuthKind::SubscriptionPassthrough(cfg)) => Some(cfg.as_ref()),
			Some(_) => None,
			None => parent_sub_cfg,
		};
		if let Some(cfg) = cfg
			&& auth::is_pool_exhausted(req, cfg)
			&& !exhausted.contains(&provider.name)
		{
			exhausted.push(provider.name.clone());
		}
		false
	});
	exhausted
}

fn responses_websocket_allowed(
	llm_request_policies: &store::LLMRequestPolicies,
	req: &Request,
	provider: &llm::AIProvider,
	has_ext_proc: bool,
	backend_authorization: Option<&http::authorization::HTTPAuthorizationSet>,
) -> bool {
	let Some(llm_policy) = llm_request_policies.llm.as_deref() else {
		return false;
	};
	if !llm_policy.allows_responses_websocket()
		|| llm_policy.requires_request_inspection()
		|| provider.override_model().is_some()
		|| has_ext_proc
		|| llm_request_policies.has_llm_authorization
		|| backend_authorization.is_some_and(|authz| authz.expressions().any(expression_references_llm))
	{
		return false;
	}
	if req
		.extensions()
		.get::<crate::http::apikey::ModelAccessPolicy>()
		.is_some_and(|policy| !policy.allows("\0__unrestricted_model_probe__\0"))
	{
		return false;
	}
	let has_token_rate_limit = llm_request_policies
		.local_rate_limit
		.as_ref()
		.is_some_and(|limits| {
			limits
				.iter()
				.any(|limit| limit.spec.limit_type == http::localratelimit::RateLimitType::Tokens)
		})
		|| llm_request_policies
			.remote_rate_limit
			.as_ref()
			.is_some_and(|limit| {
				limit
					.descriptors
					.0
					.iter()
					.any(|entry| entry.limit_type == http::localratelimit::RateLimitType::Tokens)
			});
	!has_token_rate_limit
}

fn responses_websocket_not_supported_response() -> Response {
	::http::Response::builder()
		.status(::http::StatusCode::METHOD_NOT_ALLOWED)
		.header(::http::header::CONTENT_TYPE, "application/json")
		.header(::http::header::ALLOW, "POST")
		.body(http::Body::from(
			serde_json::json!({
				"error": {
					"message": "Responses WebSocket transport is not supported. Use HTTP POST instead.",
					"type": "invalid_request_error",
					"code": "websocket_not_supported",
				}
			})
			.to_string(),
		))
		.expect("Responses WebSocket error response is valid")
}

fn configure_tunnel_backend_call(
	inputs: &ProxyInputs,
	req: &mut Request,
	backend_call: &mut BackendCall,
) -> Result<(), ProxyError> {
	let Some(tunnel) = backend_call.backend_policies.tunnel.clone() else {
		return Ok(());
	};
	if let Some(state) = req
		.extensions()
		.get::<http::substrate::SubstrateRequestState>()
		&& req.extensions().get::<DynamicBackendOverride>().is_some()
	{
		backend_call.target =
			Target::try_from(state.connect_authority().as_str()).map_err(|error| {
				ProxyError::ProcessingString(format!("invalid Substrate CONNECT authority: {error}"))
			})?;
	}
	if let Some(state) = req
		.extensions()
		.get::<http::substrate::SubstrateRequestState>()
	{
		backend_call.connect_headers = vec![(
			HeaderName::from_static("ate-target-actor"),
			state.target_actor_header(),
		)];
	}
	backend_call.set_tunnel_proxy(resolve_tunnel_backend_call(inputs, &tunnel, req)?);
	Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_inference_routing(
	policies: &BackendPolicies,
	policy_client: PolicyClient,
	req: &mut Request,
	log: &mut Option<&mut RequestLog>,
) -> Result<
	(
		Option<Box<http::ext_proc::InferencePoolRouter>>,
		ServiceCallOverride,
	),
	ProxyError,
> {
	let mut maybe_inference = policies.build_inference(policy_client);
	let inference_result = if let Some(maybe_inference) = maybe_inference.as_mut() {
		Box::pin(maybe_inference.mutate_request(req)).await?
	} else {
		Default::default()
	};
	log.add(|l| l.inference_pool = inference_result.destination.clone());

	let destination_passthrough = inference_result.destination.is_some()
		&& matches!(
			inference_result.destination_mode,
			InferenceRoutingDestinationMode::Passthrough
		);
	// Explicit inference and stateful MCP destinations take precedence over stateless affinity.
	// In practice inference and MCP pinning do not conflict because they target different backends.
	let destination = inference_result
		.destination
		.or(policies.override_dest.map(Target::Address));
	let affinity_key = if destination.is_none() {
		policies
			.session_affinity
			.as_ref()
			.and_then(|policy| policy.affinity_key(req))
	} else {
		None
	};
	let service_override = ServiceCallOverride {
		destination,
		destination_passthrough,
		inference_failed_open: inference_result.failed_open,
		affinity_key,
	};

	Ok((maybe_inference, service_override))
}

/// Builds a call for an already-resolved simple backend without re-entering
/// full AI or MCP backend dispatch.
#[allow(clippy::too_many_arguments)]
async fn build_simple_backend_call(
	inputs: &ProxyInputs,
	policy_client: PolicyClient,
	backend: &SimpleBackend,
	policies: Arc<BackendPolicies>,
	req: &mut Request,
	log: &mut Option<&mut RequestLog>,
	hbone_source: Option<HboneSourceRole>,
) -> Result<
	(
		BackendCall,
		Option<Box<http::ext_proc::InferencePoolRouter>>,
	),
	ProxyError,
> {
	let (maybe_inference, service_override) =
		apply_inference_routing(&policies, policy_client, req, log).await?;
	let backend_call = match backend {
		SimpleBackend::Service(svc, port) => {
			// If user explicitly set auto hostname, we support it for Service.
			// Otherwise, the implicit default only applies to AgentgatewayBackend.
			if let Some(auto) = req.extensions_mut().get_mut::<AutoHostname>()
				&& auto.explicit
			{
				auto.target = Some(svc.hostname.clone());
			}
			build_service_call(
				inputs,
				policies,
				log,
				service_override,
				svc,
				port,
				req.uri().host(),
				hbone_source,
			)?
		},
		SimpleBackend::Opaque(_, target) => BackendCall::from_shared(target.clone(), policies),
		SimpleBackend::Aws(_, config) => {
			http::modify_req_uri(req, |uri| {
				let host_with_port = format!("{}:443", config.get_host());
				uri.authority =
					Some(Authority::try_from(host_with_port.as_str()).map_err(anyhow::Error::msg)?);
				uri.path_and_query = Some(PathAndQuery::from_str(&config.get_path())?);
				Ok(())
			})
			.map_err(ProxyError::Processing)?;

			req.extensions_mut().insert(llm::bedrock::AwsRegion {
				region: config.region().to_string(),
			});

			req
				.extensions_mut()
				.insert(auth::aws::DefaultAwsServiceName(
					config.service_name().to_string(),
				));

			let default_policies = BackendPolicies {
				backend_tls: Some(http::backendtls::SYSTEM_TRUST.clone()),
				backend_auth: Some(auth::BackendAuth::new(auth::BackendAuthKind::Aws(
					auth::AwsAuth::Implicit {
						service_name: Some(config.service_name().to_string()),
						region: None,
						assume_role: None,
						source_credentials_cache: Default::default(),
						assume_role_cache: Default::default(),
					},
				))),
				..Default::default()
			};
			BackendCall::new(
				Target::Hostname(config.get_host().into(), 443),
				default_policies.merge(policies.as_ref().clone()),
			)
		},
		SimpleBackend::Invalid => {
			return Err(ProxyError::BackendDoesNotExist);
		},
	};
	Ok((backend_call, maybe_inference))
}

// Explicit policy routes retain their suffix semantics and override native model classification.
fn resolve_llm_route_type(
	policy: Option<&llm::Policy>,
	model_route_type: Option<RouteType>,
	path: &str,
) -> RouteType {
	if let Some(policy) = policy
		&& !policy.routes.is_empty()
	{
		return policy.resolve_route(path);
	}

	model_route_type.unwrap_or(RouteType::Completions)
}

/// Translates the incoming LLM request for the provider.
///
/// Kept out of `make_backend_call`: in debug builds each boxed provider future here takes several
/// KB of the poll frame, and `make_backend_call` stays on the stack through nested backend calls
/// (e.g. OAuth token exchange).
async fn process_llm_request(
	llm: &llm::NamedAIProvider,
	route_type: RouteType,
	backend_info: &auth::BackendInfo,
	policies: Option<&llm::Policy>,
	req: Request,
	log: &mut Option<&mut RequestLog>,
	catalog: agent_llm::model_catalog::Catalog<'_>,
) -> Result<RequestResult, ProxyError> {
	Ok(match route_type {
		RouteType::Completions => Box::pin(llm.provider.process_completions_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
			catalog,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Messages => Box::pin(llm.provider.process_messages_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
			catalog,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Responses => Box::pin(llm.provider.process_responses_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
			catalog,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Embeddings => Box::pin(llm.provider.process_embeddings_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Rerank => {
			Box::pin(
				llm
					.provider
					.process_rerank_request(backend_info, policies, req, llm.tokenize, log),
			)
			.await
			.map_err(ProxyError::AIRequest)?
		},
		RouteType::Decisions => Box::pin(llm.provider.process_decisions_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::SystemOne => Box::pin(llm.provider.process_systemone_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::AnthropicTokenCount => {
			Box::pin(
				llm
					.provider
					.process_count_tokens_request(backend_info, req, policies, log, catalog),
			)
			.await
			.map_err(ProxyError::AIRequest)?
		},
		RouteType::GenerateContent => Box::pin(llm.provider.process_gemini_request(
			backend_info,
			policies,
			req,
			llm.tokenize,
			log,
			catalog,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::GeminiCountTokens => Box::pin(llm.provider.process_gemini_count_tokens_request(
			backend_info,
			policies,
			req,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		RouteType::Detect => Box::pin(llm.provider.process_detect_request(
			backend_info,
			policies,
			req,
			log,
		))
		.await
		.map_err(ProxyError::AIRequest)?,
		_ => unreachable!(),
	})
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::result_large_err)]
async fn make_backend_call(
	inputs: Arc<ProxyInputs>,
	mut route_policies: Arc<store::LLMRequestPolicies>,
	backend: &Backend,
	mut base_policies: Arc<BackendPolicies>,
	route_path: Option<RoutePath<'_>>,
	mut req: MustSnapshot<'_>,
	mut log: Option<&mut RequestLog>,
	response_policies: &mut ResponsePolicies,
	substrate_state: &mut Option<http::substrate::SubstrateRequestState>,
	attempted_providers: &mut Vec<Strng>,
	prev_attempt_was_seat: bool,
) -> Result<Response, ProxyError> {
	log.add(|l| {
		l.credential_mode = llm::CredentialBillingMode::VaultedApiKey;
		l.seat_id = None;
		l.spilled_over = false;
		l.seat_skipped = false;
		l.upstream_dispatched = false;
	});
	let callout = req.extensions_mut().remove::<Callout>().is_some();
	let resolved_backend;
	let mut model_route_type = None;
	let backend = if let Backend::LLMRouter(_, router) = backend {
		if let Some(path_match) = router.trace_path(&req) {
			log.add(|log| log.path_match = Some(path_match));
		}
		let client = PolicyClient::new(inputs.clone()).with_parent(&req);
		let resolved = router
			.resolve(&mut req, &inputs.model_catalog, &client)
			.await;
		if let Some(original_model) = req.extensions().get::<model_router::OriginalModel>() {
			log.add(|log| log.original_model = Some(original_model.0.clone()));
		}
		let resolved = match resolved {
			model_router::ResolveResult::ModelDiscovery(resp) => {
				log.add(|log| log.model_discovery = true);
				return Err(ProxyError::direct_response(resp));
			},
			model_router::ResolveResult::Rejected(reason, resp) => {
				return Err(ProxyError::direct_response_from(reason, resp));
			},
			model_router::ResolveResult::Error(e) => return Err(ProxyError::ModelRouter(e)),
			model_router::ResolveResult::Backend(resolved) => resolved,
		};
		model_route_type = Some(resolved.route_type);
		let selected_backend = resolve_backend(resolved.backend, inputs.as_ref())?;
		let concrete_policies = get_backend_policies(
			inputs.as_ref(),
			&selected_backend.backend,
			&selected_backend.inline_policies,
			route_path.clone(),
		);
		route_policies = route_policies.merge_backend_policies(Some(resolved.llm_policy));
		base_policies = Arc::new(base_policies.as_ref().clone().merge(concrete_policies));
		resolved_backend = Box::new(selected_backend.backend.backend);
		resolved_backend.as_ref()
	} else {
		backend
	};
	if let Backend::AI(n, ai) = backend {
		let configs = ai.subscription_auth_configs_with_parent(
			&inputs.stores.read_binds(),
			n,
			base_policies.backend_auth.as_ref(),
		);
		mark_subscription_sensitive_headers(&mut req, &inputs.cfg.sensitive_headers, &configs);
	}

	let policy_client = PolicyClient::new(inputs.clone()).with_parent(&req);
	let hbone_source = req
		.extensions()
		.get::<WaypointService>()
		.map(|_| HboneSourceRole::Waypoint)
		.or(Some(HboneSourceRole::Gateway));

	// The MCP backend aggregates multiple backends into a single backend.
	// In some cases, we want to treat this as a normal backend, so we swap it out.
	let (backend, policies) = match backend {
		Backend::MCP(_, mcp_backend) => {
			if let Some(be) =
				inputs
					.clone()
					.mcp_state
					.should_passthrough(&base_policies, mcp_backend, &req)
			{
				let target = super::resolve_simple_backend_with_policies(&be, inputs.as_ref())?;
				let tgt = target.backend.target();
				let policies = inputs
					.stores
					.read_binds()
					.sub_backend_policies(tgt, Some(&target.inline_policies));

				(
					&Backend::from(target.backend),
					Arc::new(base_policies.as_ref().clone().merge(policies)),
				)
			} else {
				(backend, base_policies)
			}
		},
		_ => (backend, base_policies),
	};
	let substrate_selection = Box::pin(handle_substrate_backend_selection(&mut req, backend)).await;
	if let Some(state) = req
		.extensions()
		.get::<http::substrate::SubstrateRequestState>()
	{
		*substrate_state = Some(state.clone());
		let resume = state.resume();
		let actor_uid = state.actor_uid();
		let route_duration = state.route_duration();
		let route_outcome = state.route_outcome();
		log.add(|l| {
			l.ate_router_resume = Some(resume);
			l.ate_actor_uid = actor_uid;
			l.ate_router_route_duration = Some(route_duration);
			l.ate_router_outcome = route_outcome;
		});
	}
	substrate_selection?;

	log.add(|l| {
		l.backend_info = Some(backend.backend_info());
		if let Some(bp) = backend.backend_protocol() {
			l.backend_protocol = Some(bp)
		}
	});

	let parent_backend_auth = policies.backend_auth.clone();
	let mut skipped_for_pool_exhausted = false;
	let (mut backend_call, mut maybe_inference) = match backend {
		Backend::AI(n, ai) => {
			let affinity_key = policies
				.session_affinity
				.as_ref()
				.and_then(|policy| policy.affinity_key(&req));
			let parent_sub_cfg = match policies.backend_auth.as_ref().and_then(|a| a.kind.as_ref()) {
				Some(auth::BackendAuthKind::SubscriptionPassthrough(cfg)) => Some(cfg.as_ref()),
				_ => None,
			};
			let pool_exhausted_providers = {
				let binds = inputs.stores.read_binds();
				collect_pool_exhausted_providers(ai, &binds, n, parent_sub_cfg, &req)
			};
			skipped_for_pool_exhausted = !pool_exhausted_providers.is_empty();
			let mut effective_excluded = attempted_providers.clone();
			for name in &pool_exhausted_providers {
				if !effective_excluded.contains(name) {
					effective_excluded.push(name.clone());
				}
			}
			// A provider backed by a Service is scaled by the mean health of the Service's endpoints,
			// and is unavailable when all of them are evicted.
			let (provider, handle) = {
				let discovery = inputs.stores.read_discovery();
				let avail = |p: &llm::NamedAIProvider| match &p.provider_backend {
					Some(SimpleBackendReference::Service { name, .. }) => discovery
						.services
						.get_by_namespaced_host(name)
						.and_then(|svc| svc.endpoints.mean_health()),
					_ => Some(1.0),
				};
				ai.select_provider_excluding(affinity_key, &effective_excluded, avail)
					.or_else(|| ai.select_provider_excluding(affinity_key, &pool_exhausted_providers, avail))
			}
			.ok_or(ProxyError::NoHealthyEndpoints)?;
			attempted_providers.push(provider.name.clone());
			if provider.provider_backend.is_some() {
				log.add(move |l| l.delegated_provider_request_handle = Some(handle));
			} else {
				log.add(move |l| l.request_handle = Some(handle));
			}
			let sub_backend_name = BackendTargetRef::Backend {
				name: n.name.as_ref(),
				namespace: n.namespace.as_ref(),
				section: Some(provider.name.as_ref()),
				kind: n.kind.as_deref(),
			};
			let sub_backend_policies = inputs
				.stores
				.read_binds()
				.sub_backend_policies(sub_backend_name, Some(&provider.inline_policies));

			let provider_defaults = BackendPolicies {
				health: ai.default_health.clone(),
				llm_provider: Some(provider.clone()),
				..Default::default()
			};
			if let Some(provider_backend) = &provider.provider_backend {
				let provider_policies = provider_defaults
					.merge(policies.as_ref().clone())
					.merge(sub_backend_policies);
				log.add(|l| {
					l.delegated_provider_health_policy = provider_policies.health.clone();
					provider_policies.register_cel_expressions(l.cel.ctx());
				});
				let provider_backend =
					super::resolve_simple_backend_with_policies(provider_backend, inputs.as_ref())?;
				// Use backend_policies (not sub_backend_policies) so policies indexed without a
				// port -- like the InferenceRouting policy the controller attaches to an
				// InferencePool's synthesized service -- are found for the provider backend.
				let provider_backend_policies = inputs.stores.read_binds().backend_policies(
					provider_backend.backend.target(),
					&[&provider_backend.inline_policies],
					None,
				);
				let effective_policies = provider_policies.merge(provider_backend_policies);

				let build_res = build_simple_backend_call(
					&inputs,
					policy_client.clone(),
					&provider_backend.backend,
					effective_policies.into(),
					&mut req,
					&mut log,
					hbone_source,
				)
				.await;
				if build_res.is_err() {
					log.add(|l| l.upstream_dispatched = true);
				}
				build_res?
			} else {
				let provider_defaults = match &provider.host_override {
					Some(_) => provider_defaults,
					None => {
						let pol = provider
							.provider
							.default_connector_policies()
							.ok_or_else(|| {
								ProxyError::ProcessingString(
									"custom providers require an explicit host override or provider backend"
										.to_string(),
								)
							})?;
						pol.merge(provider_defaults)
					},
				};
				// Defaults for the provider < Backend level policies < Sub Backend
				let effective_policies = Arc::new(
					provider_defaults
						.merge(policies.as_ref().clone())
						.merge(sub_backend_policies),
				);
				// Resolve the LLM route before picking the connection target: some providers serve
				// routes from different hosts (e.g. Bedrock rerank uses bedrock-agent-runtime).
				let route_type = resolve_llm_route_type(
					route_policies
						.clone()
						.merge_backend_policies(effective_policies.llm.clone())
						.llm
						.as_deref(),
					model_route_type,
					req.uri().path(),
				);
				let target = match &provider.host_override {
					Some(target) => target.clone(),
					None => provider
						.provider
						.default_connector_target(route_type)
						.ok_or_else(|| {
							ProxyError::ProcessingString(
								"custom providers require an explicit host override or provider backend"
									.to_string(),
							)
						})?,
				};
				let (maybe_inference, _) = apply_inference_routing(
					&effective_policies,
					policy_client.clone(),
					&mut req,
					&mut log,
				)
				.await?;
				(
					BackendCall::from_shared(target, effective_policies),
					maybe_inference,
				)
			}
		},
		Backend::Service(svc, port) => {
			let simple = SimpleBackend::Service(svc.clone(), *port);
			build_simple_backend_call(
				&inputs,
				policy_client.clone(),
				&simple,
				policies,
				&mut req,
				&mut log,
				hbone_source,
			)
			.await?
		},
		Backend::Opaque(name, target) => {
			let simple = SimpleBackend::Opaque(name.clone(), target.clone());
			build_simple_backend_call(
				&inputs,
				policy_client.clone(),
				&simple,
				policies,
				&mut req,
				&mut log,
				hbone_source,
			)
			.await?
		},
		Backend::Aws(name, config) => {
			let simple = SimpleBackend::Aws(name.clone(), config.clone());
			build_simple_backend_call(
				&inputs,
				policy_client.clone(),
				&simple,
				policies,
				&mut req,
				&mut log,
				hbone_source,
			)
			.await?
		},
		Backend::Dynamic(_, _) if policies.inference_routing.is_some() => {
			return Err(ProxyError::ProcessingString(
				"inferenceRouting is not supported with dynamic backends".to_string(),
			));
		},
		Backend::Dynamic(_, expr) => {
			let executor = crate::cel::Executor::new_request(&req);
			let target = resolve_dynamic_backend_target(
				req.extensions().get::<DynamicBackendOverride>(),
				&executor,
				expr,
				|| target_from_request(&req),
			)?;
			let mut policies = policies;
			if req.extensions().get::<ActorIdentity>().is_some()
				&& req.extensions().get::<EgressRequestProtocol>() == Some(&EgressRequestProtocol::Https)
				&& policies.backend_tls.is_none()
			{
				// Originate TLS when the actor used HTTPS.
				// Explicit settings can supply
				// private roots or client identity.
				Arc::make_mut(&mut policies).backend_tls = Some(http::backendtls::SYSTEM_TRUST.clone());
			}
			let backend_call = BackendCall::from_shared(target, policies);
			(backend_call, None)
		},
		Backend::Internal(_, _) => (
			BackendCall::from_shared(Target::Hostname("internal".into(), 80), policies),
			None,
		),
		Backend::MCP(name, backend) => {
			let inputs = inputs.clone();
			let backend = backend.clone();
			set_backend_cel_context(&mut req, log.as_ref(), None);
			check_request_budgets(&log, llm::CredentialBillingMode::VaultedApiKey)?;
			let name = name.clone();
			let Some(log) = log else {
				return Err(ProxyError::ProcessingString(
					"invalid: log required for MCP".to_string(),
				));
			};
			let response = Box::pin(
				inputs
					.clone()
					.mcp_state
					.serve(inputs, name, backend, policies.as_ref().clone(), req, log)
					.assert_size::<{ MCP_SERVE_FUTURE_SIZE }>(),
			)
			.await?;
			return Ok(http::timeout::apply_response_idle_timeout(
				response,
				response_policies.timeout.as_ref(),
			));
		},
		Backend::LLMRouter(_, _) => unreachable!("LLMRouter is resolved before backend calls"),
		Backend::Invalid => return Err(ProxyError::BackendDoesNotExist),
	};
	log.add(|l| l.health_policy = backend_call.backend_policies.health.clone());
	if let Some(log) = log.as_mut() {
		backend_call
			.backend_policies
			.register_cel_expressions(log.cel.ctx());
		// Provider policies are only known once a provider is selected.
		if let Backend::AI(..) = backend {
			Box::pin(set_protocol_cel_context(
				&mut req,
				RequestProtocol::AI,
				backend,
				log.cel.ctx(),
			))
			.await?;
		}
		Box::pin(log.cel.ctx().maybe_buffer_request_body(&mut req)).await;
	}
	set_backend_cel_context(
		&mut req,
		log.as_ref(),
		backend_call.static_target.then_some(&backend_call.target),
	);
	// Apply auth before LLM request setup, so the providers can assume auth is in standardized header
	// Apply auth as early as possible so any ext_proc or transformations won't be repeated on retries in case it fails.
	let sub_cfg = match backend_call
		.backend_policies
		.backend_auth
		.as_ref()
		.and_then(|a| a.kind.as_ref())
	{
		Some(auth::BackendAuthKind::SubscriptionPassthrough(cfg)) => Some(cfg.as_ref()),
		_ => None,
	};
	let should_strip_non_sub =
		sub_cfg.is_none() && (matches!(backend, Backend::AI(..)) || prev_attempt_was_seat);
	let (strip_headers, excluded_cache_headers) = {
		let binds = inputs.stores.read_binds();
		let mut local_configs = match backend {
			Backend::AI(n, ai) => {
				ai.subscription_auth_configs_with_parent(&binds, n, parent_backend_auth.as_ref())
			},
			_ => Vec::new(),
		};
		if let Some(cfg) = sub_cfg {
			local_configs.push(cfg.clone());
		}
		if sub_cfg.is_none() {
			let has_sub = match backend {
				Backend::AI(n, ai) => {
					ai.has_subscription_passthrough_with_parent(&binds, n, parent_backend_auth.as_ref())
				},
				_ => false,
			};
			if prev_attempt_was_seat {
				log.add(|l| l.spilled_over = true);
			} else if has_sub {
				log.add(|l| {
					l.seat_skipped = true;
					if skipped_for_pool_exhausted {
						l.spilled_over = true;
					}
				});
			}
		}
		let registry = binds.subscription_registry();
		let strip_headers = if should_strip_non_sub {
			build_non_subscription_strip_headers(
				backend,
				registry.has_any,
				&registry.cross_backend_ai_strip_headers,
				&local_configs,
				prev_attempt_was_seat,
			)
		} else {
			Vec::new()
		};
		let excluded =
			merge_subscription_cache_excluded_headers(&registry.cache_excluded_headers, &local_configs);
		(strip_headers, excluded)
	};
	if !excluded_cache_headers.is_empty() {
		req
			.extensions_mut()
			.insert(http::ext_authz::SubscriptionCacheExcludedHeaders(
				excluded_cache_headers,
			));
	}
	let backend_info = auth::BackendInfo {
		target: backend.target(),
		call_target: backend_call.target.clone(),
		inputs: inputs.clone(),
	};
	let header_strip = if should_strip_non_sub {
		NonSubscriptionHeaderStrip {
			headers: &strip_headers,
			strip_auth_headers: prev_attempt_was_seat,
		}
	} else {
		NonSubscriptionHeaderStrip::default()
	};
	apply_backend_policies(
		backend_info.clone(),
		policy_client.clone(),
		&backend_call,
		&mut req,
		&mut log,
		response_policies,
		header_strip,
	)
	.await?;
	let resolved_credential_mode = log
		.as_deref()
		.map_or(llm::CredentialBillingMode::VaultedApiKey, |l| {
			l.credential_mode
		});
	check_request_budgets(&log, resolved_credential_mode)?;

	// For Dynamic backends, re-resolve the target from the (now potentially transformed)
	// request URI (or re-evaluate the target expression, if any dynamic metadata it reads
	// could have been affected). This allows policies like `:authority` overrides (e.g., VPC
	// endpoint routing) to take effect on the actual upstream connection target.
	if let Backend::Dynamic(_, expr) = backend {
		let executor = crate::cel::Executor::new_request(&req);
		backend_call.target = resolve_dynamic_backend_target(
			req.extensions().get::<DynamicBackendOverride>(),
			&executor,
			expr,
			|| target_from_request(&req),
		)?;
	}
	configure_tunnel_backend_call(&inputs, &mut req, &mut backend_call)?;

	log.add(|l| {
		l.endpoint = Some(backend_call.target.clone());
	});

	let llm_request_policies =
		route_policies.merge_backend_policies(backend_call.backend_policies.llm.clone());

	set_backend_cel_context(
		&mut req,
		log.as_ref(),
		backend_call.static_target.then_some(&backend_call.target),
	);

	let (mut req, llm_response_policies, llm_request) =
		if let Some(llm) = &backend_call.backend_policies.llm_provider {
			// LLM requires CEL execution after the snapshot so we do not clear extensions
			let mut req = req.take_and_snapshot_without_clearing_extensions(log.as_mut())?;
			let route_type = resolve_llm_route_type(
				llm_request_policies.llm.as_deref(),
				model_route_type,
				req.uri().path(),
			);
			if matches!(route_type, RouteType::Detect | RouteType::Passthrough)
				&& let Some(provider_model) = llm.provider.override_model()
			{
				if let Err(resp) = model_router::rewrite_uri_model(&mut req, provider_model.as_str()) {
					return Err(ProxyError::direct_response_from(
						ProxyResponseReason::InvalidRequest,
						*resp,
					));
				}
				if let Err(resp) = Box::pin(model_router::rewrite_multipart_request_model(
					&mut req,
					provider_model.as_str(),
				))
				.await
				{
					return Err(ProxyError::direct_response_from(
						ProxyResponseReason::InvalidRequest,
						*resp,
					));
				}
			}
			trace!("llm: route {} to {route_type:?}", req.uri().path());
			let llm_provider = llm.provider.provider().to_string();
			dtrace::trace(|trace| {
				trace.llm_route_resolved(llm_provider.clone(), format!("{route_type:?}"))
			});
			// First, we process the incoming request. This entails translating to the relevant provider,
			// and parsing the request to build the LLMRequest for logging/etc, and applying LLM policies like
			// prompt enrichment, prompt guard, etc.
			let responses_ws = is_websocket_upgrade_req(&req)
				&& (route_type == RouteType::Responses
					|| (route_type == RouteType::Detect && req.uri().path().ends_with("/responses")));
			match route_type {
				_ if responses_ws => {
					let has_ext_proc =
						response_policies.ext_proc.is_some() || response_policies.gateway_ext_proc.is_some();
					if !responses_websocket_allowed(
						&llm_request_policies,
						&req,
						&llm.provider,
						has_ext_proc,
						backend_call
							.backend_policies
							.authorization
							.as_ref()
							.map(Arc::as_ref),
					) {
						return Err(ProxyError::direct_response_from(
							ProxyResponseReason::InvalidRequest,
							responses_websocket_not_supported_response(),
						));
					}
					req
						.headers_mut()
						.remove(::http::header::SEC_WEBSOCKET_EXTENSIONS);
					llm
						.provider
						.setup_request(
							&mut req,
							RouteType::Responses,
							None,
							llm.path_override.as_deref(),
							llm.path_prefix.as_deref(),
							llm.host_override.is_some(),
							Some(&mut backend_call.target),
							Some(inputs.model_catalog.as_handle()),
						)
						.map_err(map_llm_setup_error)?;
					let query_model = http::as_url(req.uri())
						.map_err(ProxyError::Processing)?
						.query_pairs()
						.find(|(k, v)| k == "model" && !v.is_empty())
						.map(|(_, v)| strng::new(v));
					let request_model = query_model
						.or_else(|| llm.provider.override_model())
						.unwrap_or_default();
					log.add(|l| {
						l.llm_request = Some(LLMRequest {
							input_format: InputFormat::Responses,
							cache_convention: llm::CacheTokenConvention::pending(),
							request_model,
							streaming: true,
							provider: llm.provider.provider(),
							..Default::default()
						})
					});
					(req, LLMResponsePolicies::default(), None)
				},
				RouteType::Completions
				| RouteType::Messages
				| RouteType::Responses
				| RouteType::AnthropicTokenCount
				| RouteType::GenerateContent
				| RouteType::GeminiCountTokens
				| RouteType::Embeddings
				| RouteType::Rerank
				| RouteType::Decisions
				| RouteType::SystemOne
				| RouteType::Detect => {
					let request_body_limit = crate::http::buffer_limit(&req);
					let req = req.map(|b| {
						dtrace::TracingBody::maybe_wrap("llm request before translation", b, request_body_limit)
					});
					let r = process_llm_request(
						llm,
						route_type,
						&backend_info,
						llm_request_policies.llm.as_deref(),
						req,
						&mut log,
						Some(inputs.model_catalog.as_handle()),
					)
					.await?;
					let (mut req, llm_request, upstream_route_type) = match r {
						RequestResult::Success {
							request,
							llm_request,
							upstream_route_type,
						} => (request, llm_request, upstream_route_type),
						RequestResult::DirectResponse(dr) => return Err(ProxyError::direct_response(dr)),
						RequestResult::Rejected(dr) => {
							return Err(ProxyError::direct_response_from(
								ProxyResponseReason::InvalidRequest,
								dr,
							));
						},
						RequestResult::GuardrailRejected {
							response,
							guardrail,
						} => {
							return Err(ProxyError::GuardrailRejected {
								guardrail,
								response: Box::new(http::SyncResponse::new(response)),
							});
						},
					};
					dtrace::trace(|trace| {
						trace.llm_request_detected(
							llm_provider.clone(),
							format!("{:?}", llm_request.input_format),
							Some(format!("{upstream_route_type:?}")),
							llm_request.request_model.to_string(),
							llm_request.streaming,
						);
					});
					// If a user doesn't configure explicit overrides for connecting to a provider, setup default
					// paths, TLS, etc.
					llm
						.provider
						.setup_request(
							&mut req,
							upstream_route_type,
							Some(&llm_request),
							llm.path_override.as_deref(),
							llm.path_prefix.as_deref(),
							llm.host_override.is_some(),
							Some(&mut backend_call.target),
							Some(inputs.model_catalog.as_handle()),
						)
						.map_err(map_llm_setup_error)?;

					// Apply all policies (rate limits, prompt guards, enrichment)
					// count_tokens skips policies (no tokens generated, no prompts to manipulate)
					let response_policies = if matches!(
						route_type,
						RouteType::AnthropicTokenCount | RouteType::GeminiCountTokens
					) {
						LLMResponsePolicies::default()
					} else {
						Box::pin(
							apply_llm_request_policies(
								&llm_request_policies,
								policy_client.clone(),
								&mut req,
								&llm_request,
								&mut response_policies.rate_limit_headers,
							)
							.assert_size::<{ LLM_REQUEST_POLICIES_FUTURE_SIZE }>(),
						)
						.await?
					};
					log.add(|l| l.llm_request = Some(llm_request.clone()));
					(req, response_policies, Some(llm_request))
				},
				RouteType::Models => {
					return Ok(
						::http::Response::builder()
							.status(::http::StatusCode::NOT_IMPLEMENTED)
							.header(::http::header::CONTENT_TYPE, "application/json")
							.body(http::Body::from(format!(
								"{{\"error\":\"Route '{route_type:?}' not implemented\"}}"
							)))
							.expect("Failed to build response"),
					);
				},
				RouteType::Passthrough | RouteType::Realtime => {
					// For passthrough, we only need to setup the response so we get default TLS, hostname, etc set.
					// We do not need LLM policies nor token-based rate limits, etc.
					// For realtime we do the same and handle everything in the Websocket handler
					llm
						.provider
						.setup_request(
							&mut req,
							route_type,
							None,
							llm.path_override.as_deref(),
							llm.path_prefix.as_deref(),
							llm.host_override.is_some(),
							Some(&mut backend_call.target),
							Some(inputs.model_catalog.as_handle()),
						)
						.map_err(map_llm_setup_error)?;
					if route_type == RouteType::Realtime {
						req
							.headers_mut()
							.remove(::http::header::SEC_WEBSOCKET_EXTENSIONS);
						let request_model = http::as_url(req.uri())
							.map_err(ProxyError::Processing)?
							.query_pairs()
							.find(|(k, _v)| k == "model")
							.map(|(_, v)| strng::new(v))
							.unwrap_or_default();
						log.add(|l| {
							l.llm_request = Some(LLMRequest {
								input_format: InputFormat::Realtime,
								cache_convention: llm::CacheTokenConvention::pending(),
								request_model,
								streaming: true,
								provider: llm.provider.provider(),
								..Default::default()
							})
						});
					}
					(req, LLMResponsePolicies::default(), None)
				},
			}
		} else {
			// Late backend auth (AWS signing) runs before the snapshot: the snapshot
			// should capture the final (signed) headers, and AWS session tag
			// expressions need the extensions (JWT claims, etc.) the snapshot clears.
			apply_auto_hostname(&mut req, &backend_call.target)?;
			auth::apply_late_backend_auth(
				&inputs.upstream,
				backend_call.backend_policies.backend_auth.as_ref(),
				&mut req,
			)
			.assert_size::<{ LATE_BACKEND_AUTH_FUTURE_SIZE }>()
			.await?;
			(
				// Internal handlers consume request attributes such as validated JWT claims.
				if matches!(backend, Backend::Internal(_, _)) {
					req.take_and_snapshot_without_clearing_extensions(log.as_mut())?
				} else {
					req.take_and_snapshot_clearing_extensions(log.as_mut())?
				},
				LLMResponsePolicies::default(),
				None,
			)
		};
	if let Some(llm) = &backend_call.backend_policies.llm_provider {
		// `setup_request` may have rewritten the connection target to a model-aware host
		// (e.g. Bedrock Mantle vs Runtime), so the endpoint captured earlier can be stale.
		// Refresh it from the finalized target rather than coupling logging into authority setup.
		log.add(|l| l.endpoint = Some(backend_call.target.clone()));
		llm.provider.strip_browser_cors_headers(&mut req);
		apply_auto_hostname(&mut req, &backend_call.target)?;
		// Some auth types (AWS) need to be applied after all request processing
		auth::apply_late_backend_auth(
			&inputs.upstream,
			backend_call.backend_policies.backend_auth.as_ref(),
			&mut req,
		)
		.assert_size::<{ LATE_BACKEND_AUTH_FUTURE_SIZE }>()
		.await?;
	}
	if let Backend::Internal(_, internal) = backend {
		apply_internal_path(&mut req, internal).map_err(ProxyError::Processing)?;
		if let InternalBackend::Ui { base_path } = internal {
			req
				.extensions_mut()
				.insert(crate::ui::UiBasePath(base_path.clone()));
		}
		let admin = inputs.admin.clone().ok_or_else(|| {
			ProxyError::ProcessingString("internal backend requires admin service".to_string())
		})?;
		let outbound_start = std::time::Instant::now();
		log.add(|l| {
			if l.request_processing_duration.is_none() {
				l.request_processing_duration = Some(l.request_processing_start.elapsed());
			}
			l.upstream_dispatched = true;
		});
		let resp = admin.handle(req).await;
		let outbound_end = Instant::now();
		log.add(|l| {
			l.metrics
				.upstream_call_duration
				.get_or_create(&OutboundCallLabels {
					kind: OutboundCallKind::Primary,
					subtype: OutboundCallSubtype::Http,
				})
				.observe((outbound_end - outbound_start).as_secs_f64());
			l.upstream_duration = Some(outbound_end - outbound_start);
			l.response_processing_start = Some(outbound_end);
		});
		return Ok(resp);
	}
	let client_certificate = req
		.extensions()
		.get::<http::backendtls::ClientCertificate>();
	let upstream_version = required_upstream_version(&backend_call, &req);
	if upstream_version == Some(::http::Version::HTTP_2) && http::is_http1_upgrade_request(&req) {
		// The backend is pinned to HTTP/2, which drops `Connection` and `Upgrade`: the upstream would
		// see an ordinary request. Refuse here instead of forwarding something the client did not send.
		return Err(ProxyError::UpgradeRequiresHttp1);
	}
	let mut transport = build_backend_transport(
		&inputs,
		&backend_call,
		upstream_version,
		hbone_source,
		client_certificate,
	)
	.await?;
	if callout && !matches!(backend, Backend::Service(..)) {
		transport = inputs
			.upstream
			.callout_transport(transport, &backend_call.target);
	}
	dtrace::snapshot!(Request, "final request", &req);
	let request_body_limit = crate::http::buffer_limit(&req);
	let req = req.map(|b| dtrace::TracingBody::maybe_wrap("final request", b, request_body_limit));
	let mut call = client::Call {
		req,
		target: backend_call.target,
		connection: client::ConnectionConfig {
			transport,
			tcp: backend_call.backend_policies.tcp.clone(),
			max_connection_duration: backend_call
				.backend_policies
				.http
				.as_ref()
				.and_then(|h| h.max_connection_duration),
			backend: Some(backend.name()),
		},
		dynamic_backend: matches!(backend, Backend::Dynamic(_, _)),
	};
	let span_target = backend_call.span_target;
	dtrace::trace(|trace| trace.backend_call_started(&call.target));
	let upstream = inputs.upstream.clone();
	let llm_logging = log.as_ref().map(|l| llm::LLMLogging {
		response: l.llm_response.clone(),
		guardrails: l.guardrails.clone(),
		content: llm::LogContentFields {
			completion: l.cel.cel_context.needs_llm_completion(),
			tool_calls: l.cel.cel_context.needs_llm_tool_calls(),
		},
	});
	let a2a_type = response_policies.a2a_type.clone();

	let outbound_subtype = if backend_call.backend_policies.llm_provider.is_some() {
		OutboundCallSubtype::Llm
	} else {
		OutboundCallSubtype::Http
	};
	let outbound_labels = OutboundCallLabels {
		kind: OutboundCallKind::Primary,
		subtype: outbound_subtype,
	};
	if let Some(log) = log.as_ref() {
		log
			.span_writer()
			.record_outbound(call.req.extensions_mut(), outbound_labels);
	}
	let mut span = log.as_ref().and_then(|log| {
		let writer = log.span_writer();
		writer.is_enabled().then(|| {
			let mut span = Box::new(writer.start_outbound(outbound_labels));
			let method = call.req.method().as_str().to_owned();
			span.rename_span(match &span_target {
				Some(target) => format!("{method} {target}"),
				None => method.clone(),
			});
			span.add_attribute(KeyValue::new("http.method", method));
			if let Some(host) = call.req.uri().host() {
				span.add_attribute(KeyValue::new("http.host", host.to_owned()));
			}
			span.add_attribute(KeyValue::new(
				"http.path",
				http::get_path_and_query(call.req.uri()).to_owned(),
			));
			span.inject_context(&mut call.req);
			span
		})
	});
	let outbound_start = std::time::Instant::now();
	log.add(|l| {
		if l.request_processing_duration.is_none() {
			l.request_processing_duration = Some(l.request_processing_start.elapsed());
		}
		l.upstream_dispatched = true;
	});
	let resp = upstream.call(call).await;
	if let Some(span) = span.as_deref_mut() {
		match &resp {
			Ok(response) => span.record_http_client_status(response.status()),
			Err(error) => span.set_error(error.as_reason().to_string(), error.to_string()),
		}
	}
	let outbound_end = Instant::now();
	log.add(|l| {
		l.metrics
			.upstream_call_duration
			.get_or_create(&outbound_labels)
			.observe((outbound_end - outbound_start).as_secs_f64());
		l.upstream_duration = Some(outbound_end - outbound_start);
		if resp.is_ok() {
			l.response_processing_start = Some(outbound_end);
		}
	});
	dtrace::trace(|trace| match &resp {
		Ok(resp) => trace.backend_call_completed(
			Some(outbound_start),
			Instant::now(),
			Some(resp.status().as_u16()),
			None,
		),
		Err(err) => trace.backend_call_completed(
			Some(outbound_start),
			Instant::now(),
			None,
			Some(err.to_string()),
		),
	});
	// Protect reads from the actual upstream before any policy buffers, transforms,
	// or replaces its body. CONNECT tunnels take a separate path above.
	let mut resp =
		http::timeout::apply_response_idle_timeout(resp?, response_policies.timeout.as_ref());
	if let Some(log) = log.as_ref() {
		resp
			.extensions_mut()
			.insert(cel::ProxyContext::from_std_durations(
				log.request_processing_duration,
				log.upstream_duration,
				log.response_processing_duration,
			));
		dtrace::snapshot!(Response, "raw response", log, &resp);
	}
	if let Some(a2a_response) = a2a::apply_to_response(
		backend_call.backend_policies.a2a.as_ref(),
		a2a_type,
		&mut resp,
	)
	.await
	.map_err(ProxyError::Processing)?
	{
		log.add(|l| {
			l.a2a_response = Some(a2a_response);
		});
	}
	let mut resp = if let (Some(llm), Some(llm_request)) = (
		backend_call.backend_policies.llm_provider.clone(),
		llm_request,
	) {
		Box::pin(
			llm
				.provider
				.process_response(
					policy_client.clone(),
					llm_request,
					llm_response_policies,
					log.as_ref().expect("must be set").request_snapshot.clone(),
					llm_logging.expect("must be set"),
					Some(&inputs.model_catalog),
					resp,
				)
				.assert_size::<{ LLM_PROCESS_RESPONSE_FUTURE_SIZE }>(),
		)
		.await
		.map_err(ProxyError::AIResponse)?
	} else {
		resp
	};
	if let Some(log) = log.as_deref()
		&& let Some(ctx) = resp.extensions_mut().get_mut::<cel::LLMContext>()
	{
		ctx.credential_mode = Some(log.credential_mode);
		ctx.seat_id = log.seat_id.clone();
		ctx.spilled_over = log.spilled_over;
		ctx.seat_skipped = log.seat_skipped;
	}
	if let Some(maybe_inference) = maybe_inference.as_mut() {
		Box::pin(
			maybe_inference
				.mutate_response(&mut resp)
				.assert_size::<{ INFERENCE_RESPONSE_FUTURE_SIZE }>(),
		)
		.await?;
	}
	if let Some(log) = log.as_ref() {
		dtrace::snapshot!(Response, "backend response ready", log, &resp);
	}
	let response_body_limit = crate::http::response_buffer_limit(&resp);
	let resp = resp.map(|b| dtrace::TracingBody::maybe_wrap("response", b, response_body_limit));
	Ok(resp)
}

/// Resolves a Substrate actor assignment into an in-process dynamic backend result.
#[allow(clippy::result_large_err)]
async fn handle_substrate_backend_selection(
	req: &mut Request,
	backend: &Backend,
) -> Result<(), ProxyError> {
	if let Some(state) = req
		.extensions_mut()
		.get_mut::<http::substrate::SubstrateRequestState>()
	{
		if !matches!(backend, Backend::Dynamic(_, _)) {
			return Err(ProxyError::ProcessingString(
				"substrateIngress requires a dynamic route backend".to_owned(),
			));
		}
		let resolved_target = Box::pin(state.resolve_target()).await?;
		req
			.extensions_mut()
			.insert(DynamicBackendOverride(resolved_target));
		Ok(())
	} else if req.extensions().get::<DynamicBackendOverride>().is_some()
		&& !matches!(backend, Backend::Dynamic(_, _))
	{
		Err(ProxyError::ProcessingString(
			"substrateIngress requires a dynamic route backend".to_owned(),
		))
	} else {
		Ok(())
	}
}

fn set_backend_cel_context(
	req: &mut http::Request,
	log: Option<&&mut RequestLog>,
	endpoint: Option<&Target>,
) {
	if let Some(l) = log
		&& let Some(bp) = l.backend_protocol
		&& let Some(bi) = &l.backend_info
	{
		req.extensions_mut().insert(BackendContext {
			name: bi.backend_name.clone(),
			endpoint: endpoint.map(|target| target.to_string().into()),
			backend_type: bi.backend_type,
			protocol: bp,
		});
	}
}

fn connect_authority_target(req: &Request) -> Result<Target, ProxyError> {
	let authority = req.uri().authority().ok_or(ProxyError::InvalidRequest)?;
	let port = authority.port_u16().ok_or(ProxyError::InvalidRequest)?;
	Ok(Target::from((authority.host(), port)))
}

fn build_connect_backend_call(
	inputs: &ProxyInputs,
	backend: &Backend,
	policies: Arc<BackendPolicies>,
	log: &mut RequestLog,
	req: &Request,
) -> Result<BackendCall, ProxyError> {
	match backend {
		Backend::Service(svc, port) => {
			let mut maybe_log = Some(log);
			let service_override = ServiceCallOverride {
				affinity_key: policies
					.session_affinity
					.as_ref()
					.and_then(|policy| policy.affinity_key(req)),
				..Default::default()
			};
			build_service_call(
				inputs,
				policies,
				&mut maybe_log,
				service_override,
				svc,
				port,
				req.uri().host(),
				None,
			)
		},
		Backend::Opaque(_, target) => Ok(BackendCall::from_shared(target.clone(), policies)),
		Backend::Dynamic(_, expr) => {
			// Substrate resolves a dynamic backend from ResumeActor and records the
			// concrete worker endpoint on the request. This has the same precedence
			// for CONNECT as it does for ordinary HTTP requests.
			let executor = crate::cel::Executor::new_request(req);
			let target = resolve_dynamic_backend_target(
				req.extensions().get::<DynamicBackendOverride>(),
				&executor,
				expr,
				|| connect_authority_target(req),
			)?;
			Ok(BackendCall::from_shared(target, policies))
		},
		Backend::Invalid => Err(ProxyError::BackendDoesNotExist),
		Backend::AI(_, _)
		| Backend::LLMRouter(_, _)
		| Backend::MCP(_, _)
		| Backend::Aws(_, _)
		| Backend::Internal(_, _) => Err(ProxyError::InvalidBackendType),
	}
}

#[allow(clippy::too_many_arguments)]
pub fn build_service_call(
	inputs: &ProxyInputs,
	backend_policies: Arc<BackendPolicies>,
	log: &mut Option<&mut RequestLog>,
	service_override: ServiceCallOverride,
	svc: &Arc<Service>,
	port: &u16,
	request_host: Option<&str>,
	hbone_source: Option<HboneSourceRole>,
) -> Result<BackendCall, ProxyError> {
	let port = *port;
	let http_version_override = if svc.port_is_http2(port) {
		Some(::http::Version::HTTP_2)
	} else if svc.port_is_http1(port) {
		Some(::http::Version::HTTP_11)
	} else {
		None
	};
	if let Some(destination) = &service_override.destination
		&& service_override.destination_passthrough
	{
		return Ok(BackendCall {
			static_target: false,
			target: destination.clone(),
			span_target: Some(Target::Hostname(svc.hostname.clone(), port)),
			http_version_override,
			transport_override: None,
			hbone_port: agent_hbone::DEFAULT_HBONE_PORT,
			connect_headers: vec![],
			advanced_routing: None,
			backend_policies,
			tunnel_proxy: None,
		});
	}

	// Validated mode matches against local service endpoints, which only IP destinations can satisfy.
	let validated_dest = match &service_override.destination {
		None => None,
		Some(Target::Address(addr)) => Some(*addr),
		Some(dest) => {
			return Err(ProxyError::Processing(anyhow!(
				"destination {dest} requires destinationMode 'passthrough'"
			)));
		},
	};

	let discovery = inputs.stores.read_discovery();
	let workloads = &discovery.workloads;
	let (ep, handle, wl) = svc
		.endpoints
		.select_endpoint_with_affinity(
			workloads,
			svc.as_ref(),
			port,
			validated_dest,
			service_override.affinity_key,
		)
		.ok_or(ProxyError::NoHealthyEndpoints)?;

	let target_port = select_service_target_port(
		ep.as_ref(),
		svc.as_ref(),
		port,
		validated_dest,
		service_override.inference_failed_open,
	)
	.ok_or(ProxyError::NoHealthyEndpoints)?;

	log.add(move |l| l.request_handle = Some(handle));

	// Check if we need double hbone (workload on remote network with gateway)
	let mut network_gateway = if wl.network != inputs.cfg.network {
		resolve_network_gateway(
			inputs,
			&discovery,
			wl.as_ref(),
			"selected service workload is remote",
		)
	} else {
		None
	};
	let mut transport_override = Some((wl.protocol, workload_and_service_sans(&wl, svc)));

	// Check if the service has ingress_use_waypoint set and a waypoint configured.
	// When set, route traffic through the waypoint instead of directly to the workload.
	// Skip when we are acting as a waypoint: ingress_use_waypoint should only affect
	// ingress gateways, never waypoint-to-waypoint traffic.
	let waypoint = if svc.ingress_use_waypoint && hbone_source != Some(HboneSourceRole::Waypoint) {
		if let Some(wp) = &svc.waypoint {
			let default_wp_port = if wp.hbone_mtls_port > 0 {
				wp.hbone_mtls_port
			} else {
				agent_hbone::DEFAULT_HBONE_PORT
			};
			// Resolve the waypoint to a concrete backing workload so we know its IP (not the
			// service VIP) and its network — the latter lets us detect a remote waypoint and
			// route to it through the network gateway via double HBONE.
			let waypoint_info = match &wp.destination {
				types::discovery::gatewayaddress::Destination::Address(net_addr) => {
					if let Some(wp_wl) = discovery.workloads.find_address(net_addr) {
						// A pod IP: use the workload identity directly (no service SANs available).
						Some((
							SocketAddr::new(net_addr.address, default_wp_port),
							vec![wp_wl.identity()],
							wp_wl,
						))
					} else if let Some(wp_svc) = discovery.services.get_by_vip(net_addr) {
						// A service VIP: resolve a backing endpoint to get a real workload IP.
						resolve_service_endpoint(&discovery, &wp_svc, default_wp_port)
					} else {
						None
					}
				},
				types::discovery::gatewayaddress::Destination::Hostname(nh) => discovery
					.services
					.get_by_namespaced_host(&NamespacedHostname {
						namespace: nh.namespace.clone(),
						hostname: nh.hostname.clone(),
					})
					.and_then(|wp_svc| resolve_service_endpoint(&discovery, &wp_svc, default_wp_port)),
			};
			match waypoint_info {
				Some((address, identities, wp_wl)) => {
					if wp_wl.network != inputs.cfg.network {
						// Remote waypoint: reach it through the network gateway via double HBONE.
						// The inner HBONE identities are the waypoint's; the outer ones are the
						// gateway's, resolved below.
						if let Some(gw) = resolve_network_gateway(
							inputs,
							&discovery,
							wp_wl.as_ref(),
							"ingress_use_waypoint selected a remote waypoint workload",
						) {
							network_gateway = Some(gw);
							transport_override = Some((InboundProtocol::HBONE, identities));
							tracing::debug!(
								service = %svc.hostname,
								waypoint = %address.ip(),
								waypoint_port = %address.port(),
								"ingress_use_waypoint: routing to remote waypoint through network gateway"
							);
						}
						None
					} else {
						tracing::debug!(
							service = %svc.hostname,
							waypoint = %address.ip(),
							waypoint_port = %address.port(),
							"ingress_use_waypoint: routing through waypoint"
						);
						Some(WaypointTarget {
							address,
							service_hostname: svc.hostname.clone(),
							identities,
						})
					}
				},
				None => {
					tracing::warn!(
						service = %svc.hostname,
						"ingress_use_waypoint set but waypoint could not be resolved"
					);
					None
				},
			}
		} else {
			None
		}
	} else {
		None
	};

	// Waypoint: target = service hostname (becomes the inner CONNECT authority).
	// Double HBONE: target = service hostname (resolved by the gateway).
	let target = if let Some(wp) = &waypoint {
		Target::Hostname(wp.service_hostname.clone(), port)
	} else if network_gateway.is_some() {
		tracing::debug!(
			hostname=%svc.hostname,
			port=%port,
			"using hostname-based target for double hbone"
		);
		// Use the original service port, not the target port; the gateway will resolve it
		Target::Hostname(svc.hostname.clone(), port)
	} else {
		// TODO: this should only be used with DNS resolution type! maybe?
		if wl.workload_ips.is_empty()
			&& let Some(hostname) = resolved_workload_target_hostname(&wl.hostname, request_host)
		{
			Target::Hostname(hostname.into(), target_port)
		} else {
			// For direct connections, we need the workload IP
			let Some(ip) = wl.workload_ips.first() else {
				return Err(ProxyError::NoHealthyEndpoints);
			};
			let dest = SocketAddr::from((*ip, target_port));
			Target::Address(dest)
		}
	};

	let hbone_port = if wl.hbone_mtls_port > 0 {
		wl.hbone_mtls_port
	} else {
		agent_hbone::DEFAULT_HBONE_PORT
	};

	Ok(BackendCall {
		static_target: false,
		target,
		span_target: Some(Target::Hostname(svc.hostname.clone(), port)),
		http_version_override,
		transport_override,
		hbone_port,
		connect_headers: vec![],
		advanced_routing: BackendCallAdvancedRouting::new(network_gateway, waypoint),
		backend_policies,
		tunnel_proxy: None,
	})
}

fn select_service_target_port(
	ep: &Endpoint,
	svc: &Service,
	svc_port: u16,
	override_dest: Option<SocketAddr>,
	inference_failed_open: bool,
) -> Option<u16> {
	let svc_target_port = svc.ports.get(&svc_port).copied().unwrap_or_default();
	if let Some(ov) = override_dest {
		// Use the explicit override. select_endpoint ensures this is actually in the endpoint.
		return Some(ov.port());
	}
	if inference_failed_open
		&& let Some(target_port) = ep.port.values().choose(&mut rand::rng()).copied()
	{
		return Some(target_port);
	}
	if let Some(&ep_target_port) = ep.port.get(&svc_port) {
		// prefer endpoint port mapping
		return Some(ep_target_port);
	}
	if svc_target_port > 0 {
		// otherwise, see if the service has this port
		return Some(svc_target_port);
	}
	None
}

/// Combines workload identity with service SANs.
fn workload_and_service_sans(wl: &Workload, svc: &Service) -> Vec<Identity> {
	let wl_id = wl.identity();
	let mut ids = Vec::with_capacity(1 + svc.subject_alt_names.len());
	ids.push(wl_id.clone());
	for id in &svc.subject_alt_names {
		if *id != wl_id {
			ids.push(id.clone());
		}
	}
	ids
}

/// Selects a healthy endpoint for `svc` on `port` and returns its reachable socket address
/// (a real workload IP, not the service VIP), the accepted SPIFFE identities for mTLS
/// verification (workload identity + service SANs, matching ztunnel), and the backing workload.
fn resolve_service_endpoint(
	discovery: &store::DiscoveryStore,
	svc: &Service,
	port: u16,
) -> Option<(SocketAddr, Vec<Identity>, Arc<Workload>)> {
	let (ep, _handle, wl) = svc
		.endpoints
		.select_endpoint(&discovery.workloads, svc, port, None)?;
	// TODO: plumb `_handle` through the waypoint/gateway transports so endpoint selection
	// keeps EWMA, eviction, and latency feedback.
	let resolved_port = select_service_target_port(ep.as_ref(), svc, port, None, false)?;
	let ip = *wl.workload_ips.first()?;
	let identities = workload_and_service_sans(&wl, svc);
	Some((SocketAddr::new(ip, resolved_port), identities, wl))
}

/// Resolves the network gateway used to reach `remote_wl` from the local network via double
/// HBONE. Returns the gateway address and the accepted SPIFFE identities for the outer tunnel.
fn resolve_network_gateway(
	inputs: &ProxyInputs,
	discovery: &store::DiscoveryStore,
	remote_wl: &Workload,
	reason: &'static str,
) -> Option<(GatewayAddress, Vec<Identity>)> {
	let Some(gw_addr) = &remote_wl.network_gateway else {
		tracing::warn!(
			source_network = %inputs.cfg.network,
			dest_network = %remote_wl.network,
			"workload on remote network but no gateway configured"
		);
		return None;
	};
	let resolved = match &gw_addr.destination {
		types::discovery::gatewayaddress::Destination::Address(net_addr) => {
			let Some(gw_wl) = discovery.workloads.find_address(net_addr) else {
				tracing::warn!(
					gateway_address = ?net_addr,
					"network gateway address not found in workload store for remote workload"
				);
				return None;
			};
			// A direct gateway address gives us only the workload; no service SANs available.
			Some((gw_addr.clone(), vec![gw_wl.identity()]))
		},
		types::discovery::gatewayaddress::Destination::Hostname(hostname) => {
			let resolved = discovery
				.services
				.get_by_namespaced_host(&NamespacedHostname {
					namespace: hostname.namespace.clone(),
					hostname: hostname.hostname.clone(),
				})
				.and_then(|gw_svc| {
					let (addr, identities, gw_wl) =
						resolve_service_endpoint(discovery, &gw_svc, gw_addr.hbone_mtls_port)?;
					Some((
						GatewayAddress {
							destination: types::discovery::gatewayaddress::Destination::Address(NetworkAddress {
								network: gw_wl.network.clone(),
								address: addr.ip(),
							}),
							hbone_mtls_port: addr.port(),
						},
						identities,
					))
				});
			if resolved.is_none() {
				tracing::warn!(
					gateway_hostname = ?hostname,
					"no service / endpoint / IP for hostname-based network gateway"
				);
			}
			resolved
		},
	};
	if let Some((resolved_gw_addr, _)) = &resolved {
		tracing::debug!(
			source_network = %inputs.cfg.network,
			dest_network = %remote_wl.network,
			gateway = ?resolved_gw_addr,
			reason,
			"picked workload on remote network, using double hbone"
		);
	}
	resolved
}

fn resolved_workload_target_hostname<'a>(
	workload_hostname: &'a str,
	request_host: Option<&'a str>,
) -> Option<&'a str> {
	if workload_hostname.is_empty() {
		return None;
	}

	if let Some(wildcard_suffix) = workload_hostname.strip_prefix("*.") {
		let suffix = format!(".{wildcard_suffix}");
		request_host.filter(|host| host.ends_with(&suffix))
	} else {
		Some(workload_hostname)
	}
}

// Resolve both the initial request and any response-policy replacement without consuming
// response extensions. Final response fields must be captured once, after all policies run.
pub(crate) fn resolve_response(
	result: Result<Response, ProxyError>,
	log: &mut RequestLog,
	is_grpc_request: bool,
) -> (Response, ProxyResponseReason) {
	let reason = match &result {
		Ok(_) => ProxyResponseReason::Upstream,
		Err(failure) => failure.as_reason(),
	};
	let error = match &result {
		Err(error) if !matches!(error, ProxyError::DirectResponse { .. }) => Some(cel::ErrorContext {
			reason: reason.to_string(),
			message: match log.error.as_ref() {
				Some(original) => {
					format!("response policy failed: {error}; original request failed: {original}")
				},
				None => error.to_string(),
			},
		}),
		_ => log.error.as_ref().map(|message| cel::ErrorContext {
			reason: log.reason.unwrap_or(reason).to_string(),
			message: message.clone(),
		}),
	};
	log.reason = Some(reason);
	log.error = error.as_ref().map(|error| error.message.clone());
	let mut response = result.unwrap_or_else(|error| error.into_response_with_grpc(is_grpc_request));
	if let Some(error) = error {
		if let Some(context) = response.extensions_mut().get_mut::<cel::ProxyContext>() {
			context.error = Some(error);
		} else {
			response.extensions_mut().insert(cel::ProxyContext {
				error: Some(error),
				..Default::default()
			});
		}
	}
	(response, reason)
}

pub(crate) fn set_final_response_fields(
	log: &mut RequestLog,
	reason: &ProxyResponseReason,
	resp: &mut Response,
) {
	log.status = Some(resp.status());
	log.reason = Some(*reason);
	log.grpc_status.store(parse_grpc_status(resp.headers()));
	log.retry_after = http::outlierdetection::retry_after(resp.status(), resp.headers());
	log.response_snapshot = log.cel.cel_context.maybe_snapshot_response(resp);
}

fn finalize_attempt_for_retry(
	log: &mut RequestLog,
	res: &mut Result<Response, SnapshottedProxyError>,
) {
	let (status, retry_after, response_snapshot) = match res {
		Ok(resp) => (
			Some(resp.status()),
			http::outlierdetection::retry_after(resp.status(), resp.headers()),
			log.cel.cel_context.maybe_snapshot_response(resp),
		),
		Err(SnapshottedProxyError(ProxyError::SeatPoolExhausted)) => (
			Some(ProxyError::SeatPoolExhausted.http_status()),
			None,
			None,
		),
		Err(SnapshottedProxyError(_)) => (None, None, None),
	};
	let end_time = agent_core::Timestamp::now();
	// This is an intermediate retry snapshot, so a best-effort clone is fine here.
	let mut llm_response: Option<crate::cel::LLMContext> = log
		.llm_response
		.load_clone()
		.map(|llm_info| {
			crate::cel::LLMContext::from_llm_info(llm_info, Some(log.model_catalog.as_ref()))
		})
		.or_else(|| log.llm_request.clone().map(crate::cel::LLMContext::from));
	if let Some(llm_response) = llm_response.as_mut() {
		llm_response.set_token_timing(log.start.as_instant(), end_time.as_instant());
		llm_response.credential_mode = Some(log.credential_mode);
		llm_response.seat_id = log.seat_id.clone();
		llm_response.spilled_over = log.spilled_over;
		llm_response.seat_skipped = log.seat_skipped;
	}
	let mcp = log.mcp_status.load_clone();
	log.finalize_request_handle_for_attempt(
		end_time,
		status,
		retry_after,
		response_snapshot.as_ref(),
		llm_response.as_ref(),
		mcp.as_ref(),
	);
	log.upstream_dispatched = false;
}

fn should_retry(
	res: &Result<Response, SnapshottedProxyError>,
	pol: &retry::Policy,
	req_snapshot: Option<&cel::RequestSnapshot>,
) -> bool {
	match res {
		Ok(resp) => pol.matches_response(req_snapshot, resp),
		Err(SnapshottedProxyError(e)) => e.is_retryable(),
	}
}

fn is_stale_assignment(res: &Result<Response, SnapshottedProxyError>) -> bool {
	match res {
		Ok(response) => http::substrate::is_stale_assignment(response),
		Err(SnapshottedProxyError(ProxyError::StaleAssignment)) => true,
		Err(SnapshottedProxyError(_)) => false,
	}
}

#[cfg(test)]
mod tests {
	use std::collections::{HashMap, HashSet};
	use std::net::SocketAddr;
	use std::sync::Arc;

	use ::http::{HeaderName, HeaderValue, Method, StatusCode};
	use serde_json::json;
	use wiremock::{Mock, ResponseTemplate};

	use super::{
		SpiffeBackendTLS, apply_auto_hostname, apply_llm_request_policies,
		evaluate_dynamic_backend_target, hop_by_hop_headers, resolved_workload_target_hostname,
		select_service_target_port, spiffe_backend_alpns,
	};
	use crate::strng;

	#[test]
	fn dynamic_backend_target_expression_rejects_unix_socket() {
		let request = ::http::Request::builder()
			.uri("http://example.com")
			.body(http::Body::empty())
			.unwrap();
		let executor = crate::cel::Executor::new_request(&request);
		let expression = crate::cel::Expression::new_strict("'unix:/run/admin.sock'").unwrap();

		let error = evaluate_dynamic_backend_target(&executor, &expression).unwrap_err();

		assert_eq!(
			error.to_string(),
			"processing failed: dynamic backend target \"unix:/run/admin.sock\" must be a host:port"
		);
	}

	#[test]
	fn spiffe_backend_alpns_explicit_alpn_is_fixed() {
		// An explicit ALPN list is used verbatim and is NOT narrowed by a per-request version hint.
		let spiffe_tls = SpiffeBackendTLS {
			alpn: Some(vec!["h2".to_string()]),
			verify_sans: vec![],
			trust_domains: vec![],
		};
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, Some(::http::Version::HTTP_11)),
			vec![b"h2".to_vec()]
		);
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, None),
			vec![b"h2".to_vec()]
		);
	}

	#[test]
	fn spiffe_backend_alpns_default_offers_both() {
		// No explicit ALPN and no version hint: offer the default h2,http/1.1 set.
		let spiffe_tls = SpiffeBackendTLS {
			alpn: None,
			verify_sans: vec![],
			trust_domains: vec![],
		};
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, None),
			vec![b"h2".to_vec(), b"http/1.1".to_vec()]
		);
	}

	#[test]
	fn spiffe_backend_alpns_version_override_narrows_when_allowed() {
		let spiffe_tls = SpiffeBackendTLS {
			alpn: None,
			verify_sans: vec![],
			trust_domains: vec![],
		};
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, Some(::http::Version::HTTP_11)),
			vec![b"http/1.1".to_vec()]
		);
		assert_eq!(
			spiffe_backend_alpns(&spiffe_tls, Some(::http::Version::HTTP_2)),
			vec![b"h2".to_vec()]
		);
	}

	use crate::http::filters::AutoHostname;
	use crate::llm::policy::{
		PromptGuard, PromptGuardStreamingMode, RegexRule, RegexRules, RequestRejection, ResponseGuard,
		ResponseGuardKind,
	};
	use crate::proxy::request_builder::RequestBuilder;
	use crate::store::LLMRequestPolicies;
	use crate::test_helpers::proxymock;
	use crate::types::agent::{Backend, ResourceName, Target};
	use crate::types::discovery::{AppProtocol, Endpoint, HealthStatus, Service};
	use crate::types::local::LocalAIBackend;
	use crate::{http, llm};

	#[test]
	fn configured_request_headers_are_marked_sensitive_at_ingress() {
		let mut request = ::http::Request::builder()
			.uri("https://example.com")
			.header("authorization", "Bearer built-in-secret")
			.header("my-mcp-token", "configured-secret")
			.header("x-visible", "visible-value")
			.body(http::Body::empty())
			.unwrap();

		crate::http::mark_sensitive_headers(
			&mut request,
			&[::http::HeaderName::from_static("my-mcp-token")],
		);

		assert!(request.headers()["authorization"].is_sensitive());
		assert!(request.headers()["my-mcp-token"].is_sensitive());
		assert!(!request.headers()["x-visible"].is_sensitive());
	}

	fn retry_policy(codes: &[u16], condition: Option<&str>) -> crate::http::retry::Policy {
		crate::http::retry::Policy {
			attempts: 2,
			backoff: None,
			codes: codes
				.iter()
				.map(|c| ::http::StatusCode::from_u16(*c).unwrap())
				.collect(),
			precondition: None,
			condition: condition
				.map(|e| std::sync::Arc::new(crate::cel::Expression::new_strict(e).unwrap())),
		}
	}

	fn response_regex_guard() -> ResponseGuard {
		ResponseGuard {
			rejection: RequestRejection::default(),
			scope: crate::llm::policy::default_response_scope(),
			kind: ResponseGuardKind::Regex(RegexRules {
				action: Default::default(),
				rules: vec![RegexRule::Regex {
					pattern: regex::Regex::new("secret").unwrap(),
				}],
			}),
		}
	}

	fn llm_request() -> llm::LLMRequest {
		llm::LLMRequest {
			input_format: llm::InputFormat::Completions,
			cache_convention: llm::CacheTokenConvention::pending(),
			request_model: "test-model".into(),
			provider: "test-provider".into(),
			streaming: true,
			..Default::default()
		}
	}

	async fn response_prompt_guards_for_streaming_mode(
		streaming: PromptGuardStreamingMode,
	) -> crate::store::LLMResponsePolicies {
		let policy = llm::Policy {
			prompt_guard: Some(PromptGuard {
				streaming,
				request: vec![],
				response: vec![response_regex_guard()],
			}),
			..Default::default()
		};
		let policies = LLMRequestPolicies {
			llm: Some(Arc::new(policy)),
			..Default::default()
		};
		let mut req = ::http::Request::builder()
			.body(http::Body::empty())
			.unwrap();
		let mut response_headers = ::http::HeaderMap::new();

		apply_llm_request_policies(
			&policies,
			crate::test_helpers::policy_client(),
			&mut req,
			&llm_request(),
			&mut response_headers,
		)
		.await
		.expect("LLM request policies should apply")
	}

	#[tokio::test]
	async fn apply_llm_request_policies_skips_streaming_guardrails_when_disabled() {
		let policies =
			response_prompt_guards_for_streaming_mode(PromptGuardStreamingMode::Disabled).await;

		assert_eq!(policies.prompt_guard.len(), 1);
		assert!(!policies.streaming_prompt_guard_enabled);
	}

	#[tokio::test]
	async fn apply_llm_request_policies_includes_streaming_guardrails_when_enabled() {
		let policies =
			response_prompt_guards_for_streaming_mode(PromptGuardStreamingMode::Enabled).await;

		assert_eq!(policies.prompt_guard.len(), 1);
		assert!(policies.streaming_prompt_guard_enabled);
	}

	#[test]
	fn should_retry_matches_status_codes() {
		let pol = retry_policy(&[503], None);
		let resp = ::http::Response::builder()
			.status(503)
			.body(http::Body::empty())
			.unwrap();
		assert!(super::should_retry(&Ok(resp), &pol, None));

		let pol = retry_policy(&[503], None);
		let resp = ::http::Response::builder()
			.status(200)
			.body(http::Body::empty())
			.unwrap();
		assert!(!super::should_retry(&Ok(resp), &pol, None));
	}

	#[test]
	fn stale_assignment_error_is_detected() {
		let result = Err(super::SnapshottedProxyError(
			crate::proxy::ProxyError::StaleAssignment,
		));
		assert!(super::is_stale_assignment(&result));
	}

	#[test]
	fn should_retry_condition_matches_on_200() {
		// Simulate an API that returns 200 but signals failure via a header.
		let pol = retry_policy(&[], Some(r#"response.headers["x-req-failed"] == "true""#));
		let failed = ::http::Response::builder()
			.status(200)
			.header("x-req-failed", "true")
			.body(http::Body::empty())
			.unwrap();
		assert!(super::should_retry(&Ok(failed), &pol, None));

		let pol = retry_policy(&[], Some(r#"response.headers["x-req-failed"] == "true""#));
		let ok = ::http::Response::builder()
			.status(200)
			.body(http::Body::empty())
			.unwrap();
		assert!(!super::should_retry(&Ok(ok), &pol, None));
	}

	#[test]
	fn apply_auto_hostname_rewrites_authority_when_enabled() {
		let mut req = ::http::Request::builder()
			.uri("http://original.example.com/")
			.body(http::Body::empty())
			.unwrap();
		req.extensions_mut().insert(AutoHostname {
			explicit: false,
			target: None,
		});

		apply_auto_hostname(
			&mut req,
			&Target::Hostname("backend.example.com".into(), 80),
		)
		.expect("auto hostname rewrite should succeed");

		assert_eq!(
			req.uri().authority().map(|a| a.as_str()),
			Some("backend.example.com")
		);
	}

	#[test]
	fn apply_auto_hostname_preserves_authority_when_disabled() {
		let mut req = ::http::Request::builder()
			.uri("http://original.example.com/")
			.body(http::Body::empty())
			.unwrap();

		apply_auto_hostname(
			&mut req,
			&Target::Hostname("backend.example.com".into(), 80),
		)
		.expect("disabled auto hostname rewrite should succeed");

		assert_eq!(
			req.uri().authority().map(|a| a.as_str()),
			Some("original.example.com")
		);
	}

	#[test]
	fn resolved_workload_target_hostname_uses_explicit_workload_hostname() {
		assert_eq!(
			resolved_workload_target_hostname("api.example.com", Some("caller.example.com")),
			Some("api.example.com")
		);
		assert_eq!(
			resolved_workload_target_hostname("api.example.com", None),
			Some("api.example.com")
		);
	}

	#[test]
	fn resolved_workload_target_hostname_uses_request_host_for_matching_wildcard() {
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", Some("api.example.com")),
			Some("api.example.com")
		);
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", Some("deep.api.example.com")),
			Some("deep.api.example.com")
		);
	}

	#[test]
	fn resolved_workload_target_hostname_rejects_non_matching_wildcard() {
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", Some("example.com")),
			None
		);
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", Some("api.other.com")),
			None
		);
		assert_eq!(
			resolved_workload_target_hostname("*.example.com", None),
			None
		);
	}

	fn multi_port_inference_service() -> Service {
		Service {
			name: "gateway-pool".into(),
			namespace: "default".into(),
			hostname: "gateway-pool.default.inference.cluster.local".into(),
			vips: Vec::new(),
			ports: HashMap::from([(8000, 8000), (8001, 8001)]),
			app_protocols: HashMap::from([(8000, AppProtocol::Http2), (8001, AppProtocol::Http2)]),
			endpoints: Default::default(),
			subject_alt_names: Vec::new(),
			waypoint: None,
			weighted_waypoints: Vec::new(),
			load_balancer: None,
			ip_families: None,
			ingress_use_waypoint: false,
		}
	}

	#[tokio::test]
	async fn select_service_target_port_uses_override_destination_when_present() {
		let endpoint = Endpoint {
			workload_uid: "wl-1".into(),
			port: HashMap::from([(8000, 8000), (8001, 8001)]),
			status: HealthStatus::Healthy,
		};
		let service = multi_port_inference_service();
		let override_dest = SocketAddr::from(([10, 0, 0, 1], 8001));

		assert_eq!(
			select_service_target_port(&endpoint, &service, 8000, Some(override_dest), true),
			Some(8001)
		);
	}

	#[tokio::test]
	async fn select_service_target_port_uses_canonical_port_without_inference_fail_open() {
		let endpoint = Endpoint {
			workload_uid: "wl-1".into(),
			port: HashMap::from([(8000, 8000), (8001, 8001)]),
			status: HealthStatus::Healthy,
		};
		let service = multi_port_inference_service();

		assert_eq!(
			select_service_target_port(&endpoint, &service, 8000, None, false),
			Some(8000)
		);
	}

	#[tokio::test]
	async fn select_service_target_port_can_reach_all_ports_after_inference_fail_open() {
		let endpoint = Endpoint {
			workload_uid: "wl-1".into(),
			port: HashMap::from([(8000, 8000), (8001, 8001)]),
			status: HealthStatus::Healthy,
		};
		let service = multi_port_inference_service();
		let mut seen = HashSet::new();

		for _ in 0..64 {
			let target_port = select_service_target_port(&endpoint, &service, 8000, None, true)
				.expect("expected a target port");
			seen.insert(target_port);
			if seen.len() == 2 {
				break;
			}
		}

		assert_eq!(seen, HashSet::from([8000, 8001]));
	}

	#[test]
	fn hop_by_hop_headers_removes_connection_nominated_headers() {
		let mut req = ::http::Request::builder()
			.uri("http://app/")
			.header("connection", "x-internal-auth, x-original-url")
			.header("x-internal-auth", "1")
			.header("x-original-url", "/admin")
			.body(http::Body::empty())
			.expect("request should build");

		assert!(hop_by_hop_headers(&mut req).is_none());
		assert!(!req.headers().contains_key("connection"));
		assert!(!req.headers().contains_key("x-internal-auth"));
		assert!(!req.headers().contains_key("x-original-url"));
	}

	#[test]
	fn hop_by_hop_headers_preserves_upgrade_and_trailers_after_stripping() {
		let mut req = ::http::Request::builder()
			.uri("http://app/")
			.header("connection", "keep-alive, upgrade, x-original-url")
			.header("upgrade", "websocket")
			.header("te", "trailers")
			.header("x-original-url", "/admin")
			.body(http::Body::empty())
			.expect("request should build");

		assert!(hop_by_hop_headers(&mut req).is_none());
		assert_eq!(
			req
				.headers()
				.get("connection")
				.and_then(|v| v.to_str().ok()),
			Some("upgrade")
		);
		assert_eq!(
			req.headers().get("upgrade").and_then(|v| v.to_str().ok()),
			Some("websocket")
		);
		assert_eq!(
			req.headers().get("te").and_then(|v| v.to_str().ok()),
			Some("trailers")
		);
		assert!(!req.headers().contains_key("x-original-url"));
	}

	#[test]
	fn hop_by_hop_headers_strips_http2_upgrades() {
		let mut req = ::http::Request::builder()
			.uri("http://app/")
			.header("connection", "upgrade")
			.header("upgrade", "H2C, HTTP/2.0")
			.header("http2-settings", "AAMAAABkAAQAAP__")
			.body(http::Body::empty())
			.expect("request should build");
		assert!(hop_by_hop_headers(&mut req).is_none());
		assert!(!req.headers().contains_key("connection"));
		assert!(!req.headers().contains_key("upgrade"));
		assert!(!req.headers().contains_key("http2-settings"));

		let mut req = ::http::Request::builder()
			.uri("http://app/")
			.header("connection", "upgrade")
			.header("upgrade", "websocket")
			.header("upgrade", "h2c")
			.body(http::Body::empty())
			.expect("request should build");
		hop_by_hop_headers(&mut req);
		assert_eq!(
			req
				.headers()
				.get_all("upgrade")
				.iter()
				.map(|v| v.to_str().unwrap())
				.collect::<Vec<_>>(),
			vec!["websocket"]
		);
	}

	#[tokio::test]
	async fn llm_session_affinity_pins_provider() {
		let first = wiremock::MockServer::start().await;
		let second = wiremock::MockServer::start().await;
		for mock in [&first, &second] {
			Mock::given(wiremock::matchers::any())
				.respond_with(ResponseTemplate::new(200).set_body_raw(
					include_bytes!("../../../llm/src/tests/response/completions/basic.json").to_vec(),
					"application/json",
				))
				.mount(mock)
				.await;
		}

		let mut bind = proxymock::setup_proxy_test("{}").expect("proxy test harness");
		bind
			.attach_route(json!({
				"name": "route",
				"backends": [{
					"ai": {
						"groups": [{
							"providers": [
								{
									"name": "first",
									"hostOverride": first.address().to_string(),
									"provider": { "openAI": {} }
								},
								{
									"name": "second",
									"hostOverride": second.address().to_string(),
									"provider": { "openAI": {} }
								}
							]
						}]
					},
					"policies": {
						"sessionAffinity": {
							"source": "request.headers['codex-session-id']"
						},
						"ai": {
							"routes": { "/v1/chat/completions": "completions" }
						}
					}
				}]
			}))
			.await;
		bind = bind.with_bind(proxymock::simple_bind());
		let io = bind.serve_http(proxymock::BIND_KEY);

		for _ in 0..8 {
			let response = RequestBuilder::new(Method::POST, "http://lo/v1/chat/completions")
				.header("codex-session-id", "session-a")
				.body(http::Body::from(
					include_bytes!("../../../llm/src/tests/requests/completions/basic.json").to_vec(),
				))
				.send(io.clone())
				.await
				.expect("request succeeds");
			assert_eq!(response.status(), 200);
			proxymock::read_body_raw(response.into_body()).await;
		}

		let first_requests = first
			.received_requests()
			.await
			.expect("first provider request recording")
			.len();
		let second_requests = second
			.received_requests()
			.await
			.expect("second provider request recording")
			.len();
		assert!(
			matches!((first_requests, second_requests), (8, 0) | (0, 8)),
			"expected one provider to receive every request, got {first_requests} and {second_requests}"
		);
	}

	#[rstest::rstest]
	#[case::default_health(503, json!({}))]
	#[case::custom_condition(429, json!({"health": {"unhealthyExpression": "response.code == 429"}}))]
	#[case::explicit_eviction(429, json!({"health": {
		"unhealthyExpression": "response.code == 429",
		"eviction": {"duration": "1s"}
	}}))]
	#[tokio::test]
	async fn llm_retry_records_failed_attempt_for_eviction(
		#[case] status: u16,
		#[case] policies: serde_json::Value,
	) {
		let primary = wiremock::MockServer::start().await;
		// Supply an eviction duration for the custom condition without adding a retry delay.
		Mock::given(wiremock::matchers::any())
			.respond_with(ResponseTemplate::new(status).insert_header("retry-after", "60"))
			.up_to_n_times(1)
			.with_priority(1)
			.expect(1)
			.mount(&primary)
			.await;

		let fallback = wiremock::MockServer::start().await;
		// The retry may reach either provider before the eviction worker processes the failure.
		// Both succeed, so only the failed first attempt can trigger eviction.
		for mock in [&primary, &fallback] {
			Mock::given(wiremock::matchers::any())
				.respond_with(ResponseTemplate::new(200).set_body_raw(
					include_bytes!("../../../llm/src/tests/response/completions/basic.json").to_vec(),
					"application/json",
				))
				.with_priority(2)
				.mount(mock)
				.await;
		}

		let mut bind = proxymock::setup_proxy_test("{}").expect("proxy test harness");
		let local_backend: LocalAIBackend = serde_json::from_value(json!({
			"groups": [
				{
					"providers": [{
						"name": "primary",
						"hostOverride": primary.address().to_string(),
						"provider": {
							"openAI": {
								"model": null
							}
						},
						"policies": policies
					}]
				},
				{
					"providers": [{
						"name": "fallback",
						"hostOverride": fallback.address().to_string(),
						"provider": {
							"openAI": {
								"model": null
							}
						}
					}]
				}
			]
		}))
		.expect("local AI backend");
		let ai = local_backend
			.translate(&crate::resource_manager::ResourceFetcher::direct(
				bind.pi.upstream.clone(),
			))
			.await
			.expect("translated backend");
		let providers = ai.providers.clone();
		let backend = Backend::AI(ResourceName::new("llm".into(), "".into()), ai);
		bind
			.pi
			.stores
			.binds
			.write()
			.insert_backend(backend.name(), backend.into());
		bind = bind
			.with_bind(proxymock::simple_bind())
			.with_route(proxymock::basic_named_route("/llm".into()));
		bind
			.attach_route_policy(json!({
				"retry": {
					"attempts": 1,
					"codes": [status]
				},
				"ai": {
					"routes": {
						"/v1/chat/completions": "completions"
					}
				}
			}))
			.await;
		let io = bind.serve_http(proxymock::BIND_KEY);

		let res = proxymock::send_request_body(
			io,
			Method::POST,
			"http://lo/v1/chat/completions",
			include_bytes!("../../../llm/src/tests/requests/completions/basic.json"),
		)
		.await;

		assert_eq!(res.status(), 200);
		proxymock::read_body_raw(res.into_body()).await;

		tokio::time::timeout(std::time::Duration::from_secs(1), async {
			while !providers.iter().index().contains_key("fallback") {
				tokio::task::yield_now().await;
			}
		})
		.await
		.expect("failed attempt should eventually evict the primary provider");

		let primary_requests = primary
			.received_requests()
			.await
			.expect("primary request recording");

		let fallback_requests = fallback
			.received_requests()
			.await
			.expect("fallback request recording");
		assert_eq!(primary_requests.len() + fallback_requests.len(), 2);
		assert_eq!(
			primary_requests
				.iter()
				.chain(&fallback_requests)
				.filter(|r| r.headers.get("x-retry-attempt").is_some_and(|v| v == "1"))
				.count(),
			1
		);
	}

	fn ok_responses_payload(id: &str) -> serde_json::Value {
		json!({
			"id": id,
			"object": "response",
			"model": "gpt-5",
			"status": "completed",
			"output": [{
				"type": "message",
				"id": "msg_1",
				"role": "assistant",
				"status": "completed",
				"content": [{"type": "output_text", "text": "ok", "annotations": []}]
			}],
			"usage": {
				"input_tokens": 10,
				"input_tokens_details": {"cached_tokens": 0},
				"output_tokens": 5,
				"output_tokens_details": {"reasoning_tokens": 0},
				"total_tokens": 15
			}
		})
	}

	fn build_http_ext_authz(
		addr: SocketAddr,
		include_response_headers: &[&str],
	) -> crate::http::ext_authz::ExtAuthz {
		let mut ext_authz: crate::http::ext_authz::ExtAuthz = serde_json::from_value(json!({
			"host": format!("127.0.0.1:{}", addr.port()),
			"protocol": {
				"http": {
					"path": "\"/authorize\"",
					"includeResponseHeaders": include_response_headers
				}
			}
		}))
		.unwrap();
		ext_authz.target = crate::types::agent::SimpleBackendReferenceWithPolicies {
			target: Arc::new(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{addr}"),
			)),
			policies: Default::default(),
		}
		.into();
		ext_authz
	}

	fn telemetry_header_transformation() -> crate::http::transformation_cel::Transformation {
		serde_json::from_value(json!({
			"response": {
				"set": {
					"x-llm-credential-mode": "llm.credentialMode",
					"x-llm-seat-skipped": "string(llm.seatSkipped)",
					"x-llm-spilled-over": "string(llm.spilledOver)",
				}
			}
		}))
		.unwrap()
	}

	fn ws_upgrade_request(uri: &str) -> ::http::Request<crate::http::Body> {
		::http::Request::builder()
			.method(Method::GET)
			.uri(uri)
			.header(::http::header::CONNECTION, "Upgrade")
			.header(::http::header::UPGRADE, "websocket")
			.header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
			.header("sec-websocket-version", "13")
			.header("x-gateway-key", "gw-secret")
			.body(crate::http::Body::empty())
			.unwrap()
	}

	#[tokio::test]
	async fn guarded_realtime_websocket_enforces_streaming_guard_and_blocking_budget() {
		use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
		use websocket_sans_io::{FrameInfo, Opcode, WebsocketFrameEncoder};

		use crate::http::apikey::LocalAPIKeys;
		use crate::http::auth::{AuthorizationLocation, BackendAuth, BackendAuthKind};
		use crate::store::RequestPolicy;
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy};
		use crate::types::loadbalancer::EndpointSet;

		let pool =
			crate::database::DatabasePool::connect_with_max_connections("sqlite::memory:", Some(1))
				.await
				.unwrap();

		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		tokio::spawn(async move {
			let (stream, _) = listener.accept().await.unwrap();
			let mut reader = BufReader::new(stream);
			loop {
				let mut line = String::new();
				reader.read_line(&mut line).await.unwrap();
				if line == "\r\n" || line.is_empty() {
					break;
				}
			}
			let mut inner = reader.into_inner();
			let handshake = concat!(
				"HTTP/1.1 101 Switching Protocols\r\n",
				"Upgrade: websocket\r\n",
				"Connection: Upgrade\r\n",
				"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
			);
			inner.write_all(handshake.as_bytes()).await.unwrap();

			async fn send_server_text(inner: &mut tokio::net::TcpStream, payload: &[u8]) {
				let mut encoder = WebsocketFrameEncoder::new();
				let header = encoder.start_frame(&FrameInfo {
					opcode: Opcode::Text,
					payload_length: payload.len() as u64,
					mask: None,
					fin: true,
					reserved: 0,
				});
				let mut frame = header.to_vec();
				frame.extend_from_slice(payload);
				inner.write_all(&frame).await.unwrap();
				inner.flush().await.unwrap();
			}

			let mut buf = [0u8; 256];
			let _ = inner.read(&mut buf).await.unwrap();
			send_server_text(
				&mut inner,
				br#"{"type":"response.done","event_id":"evt_1","response":{"id":"rt_1","object":"realtime.response","status":"completed","output":[],"usage":{"input_tokens":40,"output_tokens":20,"total_tokens":60}}}"#,
			)
			.await;

			let _ = inner.read(&mut buf).await;
			send_server_text(
				&mut inner,
				br#"{"type":"response.done","event_id":"evt_2","response":{"id":"rt_2","object":"realtime.response","status":"completed","output":[],"usage":{"input_tokens":30,"output_tokens":25,"total_tokens":55}}}"#,
			)
			.await;
			let _ = inner.shutdown().await;
		});

		let keys: LocalAPIKeys = serde_json::from_value(json!({
			"keys": [{
				"key": "gw-secret",
				"metadata": {"name": "rt-tenant"},
				"budgets": [{
					"name": "rt-paid-tokens",
					"billingMode": "Paid",
					"limit": {"unit": "Tokens", "amount": 100},
					"window": {"rolling": "1h"},
					"onBudgetExceeded": "Block"
				}]
			}],
			"mode": "strict"
		}))
		.unwrap();
		let mut api_auth = keys.compile().unwrap();
		api_auth.location = AuthorizationLocation::Header {
			name: HeaderName::from_static("x-gateway-key"),
			prefix: None,
		};

		let config = crate::config::parse_config("{}".to_string(), None).unwrap();
		config.budget_policy.initialize(pool).await.unwrap();
		config.budget_policy.register(&api_auth, false).unwrap();

		let provider = llm::NamedAIProvider {
			name: "openai-rt".into(),
			provider: llm::AIProvider::OpenAI(llm::openai::Provider {
				model_override: None,
				moderation: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{addr}"),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(
				crate::http::auth::BackendAuth::new(BackendAuthKind::Key {
					value: secrecy::SecretString::from("sk-vault-rt".to_owned()).into(),
					location: None,
				}),
			)],
		};
		let providers =
			crate::types::loadbalancer::EndpointSet::new(vec![vec![("openai-rt".into(), provider)]]);
		let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
		route.inline_policies = vec![
			TrafficPolicy::APIKey(RequestPolicy::single(api_auth)),
			TrafficPolicy::Budget(RequestPolicy::single(config.budget_policy.as_ref().clone())),
			TrafficPolicy::AI(Arc::new(
				serde_json::from_value(json!({
					"routes": { "/v1/realtime": "realtime" },
					"promptGuard": {
						"streaming": "Enabled",
						"request": [{
							"regex": { "action": "reject", "rules": [{ "pattern": "forbidden" }] }
						}]
					}
				}))
				.unwrap(),
			)),
		];

		let _ = BackendAuth::default();
		let _ = EndpointSet::<llm::NamedAIProvider>::default();

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(addr)
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(
				Backend::AI(
					ResourceName::new("llm".into(), "".into()),
					llm::AIBackend::new(providers),
				)
				.into(),
			)
			.with_route(route);

		let client = t.serve_http(proxymock::BIND_KEY);
		let mut res = client
			.request(ws_upgrade_request(
				"http://lo/v1/realtime?model=gpt-realtime",
			))
			.await
			.unwrap();
		assert_eq!(res.status(), StatusCode::SWITCHING_PROTOCOLS);

		let upgraded = hyper::upgrade::on(&mut res).await.unwrap();
		let mut io = hyper_util::rt::TokioIo::new(upgraded);
		async fn write_client_frame(
			io: &mut hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>,
			payload: &[u8],
		) {
			let mut encoder = WebsocketFrameEncoder::new();
			let header = encoder.start_frame(&FrameInfo {
				opcode: Opcode::Text,
				payload_length: payload.len() as u64,
				mask: Some([1, 2, 3, 4]),
				fin: true,
				reserved: 0,
			});
			let mut masked = payload.to_vec();
			encoder.transform_frame_payload(&mut masked);
			let mut frame = header.to_vec();
			frame.extend_from_slice(&masked);
			io.write_all(&frame).await.unwrap();
			io.flush().await.unwrap();
		}

		write_client_frame(&mut io, br#"{"type":"response.create","turn":1}"#).await;
		let mut buf = [0u8; 512];
		let n = io.read(&mut buf).await.unwrap();
		assert!(String::from_utf8_lossy(&buf[..n]).contains("rt_1"));

		write_client_frame(&mut io, br#"{"type":"response.create","turn":2}"#).await;
		let mut rest = Vec::new();
		let _ = io.read_to_end(&mut rest).await;
		let close_pos = rest
			.windows(4)
			.position(|w| w[0] == 0x88 && w[2..4] == 1008u16.to_be_bytes())
			.expect("expected 1008 close frame after exceeding budget");
		let payload_len = (rest[close_pos + 1] & 0x7f) as usize;
		assert_eq!(
			std::str::from_utf8(&rest[close_pos + 4..close_pos + 2 + payload_len]).unwrap(),
			"budget exceeded"
		);

		tokio::time::sleep(std::time::Duration::from_millis(20)).await;
		let status = config.budget_policy.status(Some("rt-tenant")).unwrap();
		assert_eq!(status.budgets[0].usage.used, "115");
		assert!(status.budgets[0].usage.exceeded);
	}

	#[tokio::test]
	async fn backend_ext_authz_429_spillover_strips_pooled_headers_before_vault() {
		use secrecy::SecretString;

		use crate::http::auth::{
			BackendAuth, BackendAuthKind, DEFAULT_CREDENTIAL_MODE_HEADER_STR, DEFAULT_SEAT_ID_HEADER_STR,
			DEFAULT_UPSTREAM_AUTH_HEADER_STR,
		};
		use crate::proxy::request_builder::RequestBuilder;
		use crate::store::RequestPolicy;
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy};
		use crate::types::loadbalancer::EndpointSet;

		let seat_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/backend-api/codex/responses"))
			.respond_with(ResponseTemplate::new(429).set_body_string("seat busy"))
			.mount(&seat_upstream)
			.await;

		let vault_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/v1/responses"))
			.respond_with(ResponseTemplate::new(200).set_body_json(ok_responses_payload("resp_vault")))
			.mount(&vault_upstream)
			.await;

		let ext_authz_server = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::any())
			.respond_with(
				ResponseTemplate::new(200)
					.insert_header(DEFAULT_UPSTREAM_AUTH_HEADER_STR, "Bearer eyJ-backend-pool")
					.insert_header(DEFAULT_CREDENTIAL_MODE_HEADER_STR, "seat_pool")
					.insert_header(DEFAULT_SEAT_ID_HEADER_STR, "seat-backend-7")
					.insert_header(llm::codex::ACCOUNT_ID_HEADER_STR, "acct-backend-ext"),
			)
			.mount(&ext_authz_server)
			.await;

		let ext_authz = build_http_ext_authz(
			*ext_authz_server.address(),
			&[
				DEFAULT_UPSTREAM_AUTH_HEADER_STR,
				DEFAULT_CREDENTIAL_MODE_HEADER_STR,
				DEFAULT_SEAT_ID_HEADER_STR,
				llm::codex::ACCOUNT_ID_HEADER_STR,
			],
		);

		let seat_provider = llm::NamedAIProvider {
			name: "codex-seat".into(),
			provider: llm::AIProvider::Codex(llm::codex::Provider {
				model_override: None,
				account_id_override: None,
				default_account_id: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{}", seat_upstream.address()),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![
				BackendTrafficPolicy::ExtAuthz(Arc::new(ext_authz.clone())),
				BackendTrafficPolicy::BackendAuth(BackendAuth::new(
					BackendAuthKind::SubscriptionPassthrough(Box::default()),
				)),
			],
		};
		let vault_provider = llm::NamedAIProvider {
			name: "openai-vault".into(),
			provider: llm::AIProvider::OpenAI(llm::openai::Provider {
				model_override: None,
				moderation: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{}", vault_upstream.address()),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![
				BackendTrafficPolicy::ExtAuthz(Arc::new(ext_authz)),
				BackendTrafficPolicy::BackendAuth(BackendAuth::new(BackendAuthKind::Key {
					value: SecretString::from("sk-vault-openai".to_owned()).into(),
					location: None,
				})),
			],
		};
		let providers = EndpointSet::new(vec![
			vec![("codex-seat".into(), seat_provider)],
			vec![("openai-vault".into(), vault_provider)],
		]);
		let seat_info = providers
			.find_endpoint(|p, info| (p.name.as_str() == "codex-seat").then(|| info.clone()))
			.unwrap();

		let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
		route.inline_policies = vec![
			TrafficPolicy::Retry(crate::http::retry::Policy {
				attempts: 1,
				backoff: None,
				codes: Box::new([StatusCode::TOO_MANY_REQUESTS]),
				precondition: None,
				condition: None,
			}),
			TrafficPolicy::Transformation(RequestPolicy::single(telemetry_header_transformation())),
			TrafficPolicy::AI(Arc::new(
				serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
			)),
		];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*seat_upstream.address())
			.with_backend(*vault_upstream.address())
			.with_backend(*ext_authz_server.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(
				Backend::AI(
					ResourceName::new("llm".into(), "".into()),
					llm::AIBackend::new(providers),
				)
				.into(),
			)
			.with_route(route);

		let res = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::CONTENT_TYPE,
					HeaderValue::from_static("application/json"),
				),
				(
					HeaderName::from_static("x-gateway-key"),
					HeaderValue::from_static("gw-secret"),
				),
			]))
			.body(crate::http::Body::from(
				br#"{"model":"gpt-5","input":"spillover","stream":false}"#.to_vec(),
			))
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();

		assert_eq!(res.status(), 200);
		assert_eq!(
			res
				.headers()
				.get("x-llm-spilled-over")
				.and_then(|v| v.to_str().ok()),
			Some("true")
		);
		assert_eq!(seat_info.times_ejected(), 0);
		assert_eq!(seat_upstream.received_requests().await.unwrap().len(), 1);

		let vault_reqs = vault_upstream.received_requests().await.unwrap();
		assert_eq!(vault_reqs.len(), 1);
		assert_eq!(
			vault_reqs[0]
				.headers
				.get("authorization")
				.and_then(|v| v.to_str().ok()),
			Some("Bearer sk-vault-openai")
		);
		for stripped in [
			DEFAULT_UPSTREAM_AUTH_HEADER_STR,
			"x-gateway-key",
			llm::codex::ACCOUNT_ID_HEADER_STR,
			DEFAULT_CREDENTIAL_MODE_HEADER_STR,
			DEFAULT_SEAT_ID_HEADER_STR,
		] {
			assert!(
				vault_reqs[0].headers.get(stripped).is_none(),
				"vault upstream unexpectedly received {stripped}"
			);
		}
	}

	#[tokio::test]
	async fn backend_ext_authz_pool_exhausted_retries_to_vault_without_evicting_seat() {
		use secrecy::SecretString;

		use crate::http::auth::{BackendAuth, BackendAuthKind, DEFAULT_CREDENTIAL_MODE_HEADER_STR};
		use crate::http::health;
		use crate::proxy::request_builder::RequestBuilder;
		use crate::store::RequestPolicy;
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy};
		use crate::types::loadbalancer::EndpointSet;

		let seat_upstream = wiremock::MockServer::start().await;
		let vault_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/v1/responses"))
			.respond_with(ResponseTemplate::new(200).set_body_json(ok_responses_payload("resp_vault")))
			.mount(&vault_upstream)
			.await;

		let ext_authz_server = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::any())
			.respond_with(
				ResponseTemplate::new(200)
					.insert_header(DEFAULT_CREDENTIAL_MODE_HEADER_STR, "pool_exhausted"),
			)
			.mount(&ext_authz_server)
			.await;
		let ext_authz = build_http_ext_authz(
			*ext_authz_server.address(),
			&[DEFAULT_CREDENTIAL_MODE_HEADER_STR],
		);

		let seat_provider = llm::NamedAIProvider {
			name: "codex-seat".into(),
			provider: llm::AIProvider::Codex(llm::codex::Provider {
				model_override: None,
				account_id_override: None,
				default_account_id: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{}", seat_upstream.address()),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![
				BackendTrafficPolicy::ExtAuthz(Arc::new(ext_authz)),
				BackendTrafficPolicy::BackendAuth(BackendAuth::new(
					BackendAuthKind::SubscriptionPassthrough(Box::default()),
				)),
			],
		};
		let vault_provider = llm::NamedAIProvider {
			name: "openai-vault".into(),
			provider: llm::AIProvider::OpenAI(llm::openai::Provider {
				model_override: None,
				moderation: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{}", vault_upstream.address()),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::Key {
					value: SecretString::from("sk-vault-openai".to_owned()).into(),
					location: None,
				},
			))],
		};
		let providers = EndpointSet::new(vec![
			vec![("codex-seat".into(), seat_provider)],
			vec![("openai-vault".into(), vault_provider)],
		]);
		let seat_info = providers
			.find_endpoint(|p, info| (p.name.as_str() == "codex-seat").then(|| info.clone()))
			.unwrap();
		let mut ai_backend = llm::AIBackend::new(providers);
		ai_backend.default_health = Some(health::Policy {
			unhealthy_expression: None,
			eviction: Some(health::Eviction {
				consecutive_failures: Some(1),
				..Default::default()
			}),
		});

		let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
		route.inline_policies = vec![
			TrafficPolicy::Retry(crate::http::retry::Policy {
				attempts: 1,
				backoff: None,
				codes: Box::new([StatusCode::TOO_MANY_REQUESTS]),
				precondition: None,
				condition: None,
			}),
			TrafficPolicy::Transformation(RequestPolicy::single(telemetry_header_transformation())),
			TrafficPolicy::AI(Arc::new(
				serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
			)),
		];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*seat_upstream.address())
			.with_backend(*vault_upstream.address())
			.with_backend(*ext_authz_server.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(Backend::AI(ResourceName::new("llm".into(), "".into()), ai_backend).into())
			.with_route(route);

		let req_body = br#"{"model":"gpt-5","input":"replayed body","stream":false}"#;
		let res = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([(
				::http::header::CONTENT_TYPE,
				HeaderValue::from_static("application/json"),
			)]))
			.body(crate::http::Body::from(req_body.to_vec()))
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();

		assert_eq!(res.status(), 200);
		assert_eq!(
			res
				.headers()
				.get("x-llm-spilled-over")
				.and_then(|v| v.to_str().ok()),
			Some("true")
		);
		assert_eq!(seat_upstream.received_requests().await.unwrap().len(), 0);
		assert_eq!(seat_info.times_ejected(), 0);
		assert_eq!(seat_info.consecutive_failures(), 0);

		let vault_reqs = vault_upstream.received_requests().await.unwrap();
		assert_eq!(vault_reqs.len(), 1);
		let parsed: serde_json::Value = serde_json::from_slice(&vault_reqs[0].body).unwrap();
		assert_eq!(parsed["input"], "replayed body");
		assert_eq!(
			vault_reqs[0]
				.headers
				.get("authorization")
				.and_then(|v| v.to_str().ok()),
			Some("Bearer sk-vault-openai")
		);
	}

	#[tokio::test]
	async fn backend_ext_authz_429_does_not_evict_seat_provider() {
		use crate::http::auth::{BackendAuth, BackendAuthKind};
		use crate::http::health;
		use crate::proxy::request_builder::RequestBuilder;
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy};
		use crate::types::loadbalancer::EndpointSet;

		let seat_upstream = wiremock::MockServer::start().await;
		let ext_authz_server = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::any())
			.respond_with(ResponseTemplate::new(429).set_body_string("authz rate limited"))
			.mount(&ext_authz_server)
			.await;
		let ext_authz = build_http_ext_authz(*ext_authz_server.address(), &[]);

		let seat_provider = llm::NamedAIProvider {
			name: "codex-seat".into(),
			provider: llm::AIProvider::Codex(llm::codex::Provider {
				model_override: None,
				account_id_override: None,
				default_account_id: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{}", seat_upstream.address()),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![
				BackendTrafficPolicy::ExtAuthz(Arc::new(ext_authz)),
				BackendTrafficPolicy::BackendAuth(BackendAuth::new(
					BackendAuthKind::SubscriptionPassthrough(Box::default()),
				)),
			],
		};
		let providers = EndpointSet::new(vec![vec![("codex-seat".into(), seat_provider)]]);
		let seat_info = providers
			.find_endpoint(|p, info| (p.name.as_str() == "codex-seat").then(|| info.clone()))
			.unwrap();
		let mut ai_backend = llm::AIBackend::new(providers);
		ai_backend.default_health = Some(health::Policy {
			unhealthy_expression: Some(Arc::new(
				crate::cel::Expression::new_strict("response.code == 429").unwrap(),
			)),
			eviction: Some(health::Eviction {
				consecutive_failures: Some(1),
				..Default::default()
			}),
		});

		let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
		route.inline_policies = vec![TrafficPolicy::AI(Arc::new(
			serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
		))];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*seat_upstream.address())
			.with_backend(*ext_authz_server.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(Backend::AI(ResourceName::new("llm".into(), "".into()), ai_backend).into())
			.with_route(route);

		let res = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([(
				::http::header::CONTENT_TYPE,
				HeaderValue::from_static("application/json"),
			)]))
			.body(crate::http::Body::from(
				br#"{"model":"gpt-5","input":"hi","stream":false}"#.to_vec(),
			))
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();

		assert_eq!(res.status(), 429);
		assert_eq!(seat_upstream.received_requests().await.unwrap().len(), 0);
		assert_eq!(seat_info.times_ejected(), 0);
		assert_eq!(seat_info.consecutive_failures(), 0);
	}

	#[tokio::test]
	async fn codex_disallowed_passthrough_path_returns_400_without_evicting() {
		use crate::http::auth::{BackendAuth, BackendAuthKind, DEFAULT_UPSTREAM_AUTH_HEADER_STR};
		use crate::http::health;
		use crate::proxy::request_builder::RequestBuilder;
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy};
		use crate::types::loadbalancer::EndpointSet;

		let upstream = wiremock::MockServer::start().await;
		let seat_provider = llm::NamedAIProvider {
			name: "codex-seat".into(),
			provider: llm::AIProvider::Codex(llm::codex::Provider {
				model_override: None,
				account_id_override: None,
				default_account_id: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{}", upstream.address()),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::SubscriptionPassthrough(Box::default()),
			))],
		};
		let providers = EndpointSet::new(vec![vec![("codex-seat".into(), seat_provider)]]);
		let seat_info = providers
			.find_endpoint(|p, info| (p.name.as_str() == "codex-seat").then(|| info.clone()))
			.unwrap();
		let mut ai_backend = llm::AIBackend::new(providers);
		ai_backend.default_health = Some(health::Policy {
			unhealthy_expression: Some(Arc::new(
				crate::cel::Expression::new_strict("response.code >= 400").unwrap(),
			)),
			eviction: Some(health::Eviction {
				consecutive_failures: Some(1),
				..Default::default()
			}),
		});

		let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
		route.inline_policies = vec![TrafficPolicy::AI(Arc::new(
			serde_json::from_value(json!({ "routes": { "/v1/audio/speech": "passthrough" } })).unwrap(),
		))];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*upstream.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(Backend::AI(ResourceName::new("llm".into(), "".into()), ai_backend).into())
			.with_route(route);

		let res = RequestBuilder::new(Method::POST, "http://lo/v1/audio/speech")
			.headers(::http::HeaderMap::from_iter([(
				HeaderName::from_static(DEFAULT_UPSTREAM_AUTH_HEADER_STR),
				HeaderValue::from_static("Bearer eyJ-seat"),
			)]))
			.body(crate::http::Body::from(b"{}".to_vec()))
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();

		assert_eq!(res.status(), StatusCode::BAD_REQUEST);
		assert_eq!(upstream.received_requests().await.unwrap().len(), 0);
		assert_eq!(seat_info.times_ejected(), 0);
		assert_eq!(seat_info.consecutive_failures(), 0);
	}

	#[tokio::test]
	async fn codex_realtime_websocket_rejected_with_400_before_upstream() {
		use crate::http::auth::{BackendAuth, BackendAuthKind, DEFAULT_UPSTREAM_AUTH_HEADER_STR};
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy};
		use crate::types::loadbalancer::EndpointSet;

		let upstream = wiremock::MockServer::start().await;
		let seat_provider = llm::NamedAIProvider {
			name: "codex-seat".into(),
			provider: llm::AIProvider::Codex(llm::codex::Provider {
				model_override: None,
				account_id_override: None,
				default_account_id: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{}", upstream.address()),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::SubscriptionPassthrough(Box::default()),
			))],
		};
		let providers = EndpointSet::new(vec![vec![("codex-seat".into(), seat_provider)]]);
		let seat_info = providers
			.find_endpoint(|p, info| (p.name.as_str() == "codex-seat").then(|| info.clone()))
			.unwrap();

		let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
		route.inline_policies = vec![TrafficPolicy::AI(Arc::new(
			serde_json::from_value(json!({ "routes": { "/v1/realtime": "realtime" } })).unwrap(),
		))];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*upstream.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(
				Backend::AI(
					ResourceName::new("llm".into(), "".into()),
					llm::AIBackend::new(providers),
				)
				.into(),
			)
			.with_route(route);

		let mut req = ws_upgrade_request("http://lo/v1/realtime?model=gpt-realtime");
		req.headers_mut().insert(
			HeaderName::from_static(DEFAULT_UPSTREAM_AUTH_HEADER_STR),
			HeaderValue::from_static("Bearer eyJ-seat"),
		);
		let res = t
			.serve_http(proxymock::BIND_KEY)
			.request(req)
			.await
			.unwrap();

		assert_eq!(res.status(), StatusCode::BAD_REQUEST);
		assert_eq!(upstream.received_requests().await.unwrap().len(), 0);
		assert_eq!(seat_info.times_ejected(), 0);
	}

	#[tokio::test]
	async fn backend_level_custom_subscription_headers_strip_on_spill_mark_sensitive_and_record_seat_skipped()
	 {
		use secrecy::SecretString;

		use crate::http::auth::{BackendAuth, BackendAuthKind, SubscriptionPassthroughAuth};
		use crate::proxy::request_builder::RequestBuilder;
		use crate::store::RequestPolicy;
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy};
		use crate::types::loadbalancer::EndpointSet;

		let custom_source = HeaderName::from_static("x-custom-pool-token");
		let custom_gw = HeaderName::from_static("x-custom-gw-key");
		let custom_mode = HeaderName::from_static("x-custom-mode");
		let custom_seat = HeaderName::from_static("x-custom-seat");

		let sub_cfg = SubscriptionPassthroughAuth {
			source_header: custom_source.clone(),
			strip_gateway_headers: vec![custom_gw.clone()],
			pool_mode_header: Some(custom_mode.clone()),
			seat_id_header: Some(custom_seat.clone()),
			..Default::default()
		};

		// Verify mark_subscription_sensitive_headers marks custom headers sensitive.
		let mut probe_req = ::http::Request::builder()
			.uri("http://lo/v1/responses")
			.header(custom_source.clone(), "Bearer secret-tok")
			.header(custom_gw.clone(), "gw-secret")
			.header(custom_mode.clone(), "seat_pool")
			.header(custom_seat.clone(), "seat-9")
			.body(crate::http::Body::empty())
			.unwrap();
		super::mark_subscription_sensitive_headers(&mut probe_req, &[], std::slice::from_ref(&sub_cfg));
		assert!(probe_req.headers()[&custom_source].is_sensitive());
		assert!(probe_req.headers()[&custom_gw].is_sensitive());
		assert!(probe_req.headers()[&custom_mode].is_sensitive());
		assert!(probe_req.headers()[&custom_seat].is_sensitive());

		// Case A: 429 from seat upstream spills to vault and strips custom headers.
		let seat_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/backend-api/codex/responses"))
			.respond_with(ResponseTemplate::new(429).set_body_string("busy"))
			.mount(&seat_upstream)
			.await;
		let vault_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/v1/responses"))
			.respond_with(ResponseTemplate::new(200).set_body_json(ok_responses_payload("resp_vault")))
			.mount(&vault_upstream)
			.await;

		let build_backend = || {
			let seat_provider = llm::NamedAIProvider {
				name: "codex-seat".into(),
				provider: llm::AIProvider::Codex(llm::codex::Provider {
					model_override: None,
					account_id_override: None,
					default_account_id: None,
				}),
				provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
					strng::format!("/{}", seat_upstream.address()),
				)),
				host_override: None,
				path_override: None,
				path_prefix: None,
				tokenize: false,
				inline_policies: vec![],
			};
			let vault_provider = llm::NamedAIProvider {
				name: "openai-vault".into(),
				provider: llm::AIProvider::OpenAI(llm::openai::Provider {
					model_override: None,
					moderation: None,
				}),
				provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
					strng::format!("/{}", vault_upstream.address()),
				)),
				host_override: None,
				path_override: None,
				path_prefix: None,
				tokenize: false,
				inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
					BackendAuthKind::Key {
						value: SecretString::from("sk-vault-openai".to_owned()).into(),
						location: None,
					},
				))],
			};
			let providers = EndpointSet::new(vec![
				vec![("codex-seat".into(), seat_provider)],
				vec![("openai-vault".into(), vault_provider)],
			]);
			crate::types::agent::BackendWithPolicies {
				backend: Backend::AI(
					ResourceName::new("llm".into(), "".into()),
					llm::AIBackend::new(providers),
				),
				inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
					BackendAuthKind::SubscriptionPassthrough(Box::new(sub_cfg.clone())),
				))],
			}
		};

		let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
		route.inline_policies = vec![
			TrafficPolicy::Retry(crate::http::retry::Policy {
				attempts: 1,
				backoff: None,
				codes: Box::new([StatusCode::TOO_MANY_REQUESTS]),
				precondition: None,
				condition: None,
			}),
			TrafficPolicy::Transformation(RequestPolicy::single(telemetry_header_transformation())),
			TrafficPolicy::AI(Arc::new(
				serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
			)),
		];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*seat_upstream.address())
			.with_backend(*vault_upstream.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(build_backend())
			.with_route(route);

		let res = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::CONTENT_TYPE,
					HeaderValue::from_static("application/json"),
				),
				(
					custom_source.clone(),
					HeaderValue::from_static("Bearer eyJ-custom"),
				),
				(custom_gw.clone(), HeaderValue::from_static("gw-secret")),
			]))
			.body(crate::http::Body::from(
				br#"{"model":"gpt-5","input":"spill custom","stream":false}"#.to_vec(),
			))
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();
		assert_eq!(res.status(), 200);
		assert_eq!(
			res
				.headers()
				.get("x-llm-spilled-over")
				.and_then(|v| v.to_str().ok()),
			Some("true")
		);
		let vault_reqs = vault_upstream.received_requests().await.unwrap();
		assert_eq!(vault_reqs.len(), 1);
		assert!(vault_reqs[0].headers.get(&custom_source).is_none());
		assert!(vault_reqs[0].headers.get(&custom_gw).is_none());

		// Case B: route ext_authz injects pool_exhausted on custom_mode -> skips seat and sets seat_skipped.
		let ext_authz_server = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::any())
			.respond_with(ResponseTemplate::new(200).insert_header(&custom_mode, "pool_exhausted"))
			.mount(&ext_authz_server)
			.await;
		let ext_authz = build_http_ext_authz(*ext_authz_server.address(), &[custom_mode.as_str()]);

		let mut skip_route = proxymock::basic_named_route(strng::literal!("/llm"));
		skip_route.inline_policies = vec![
			TrafficPolicy::ExtAuthz(RequestPolicy::single(ext_authz)),
			TrafficPolicy::Transformation(RequestPolicy::single(telemetry_header_transformation())),
			TrafficPolicy::AI(Arc::new(
				serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
			)),
		];
		let t_skip = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*seat_upstream.address())
			.with_backend(*vault_upstream.address())
			.with_backend(*ext_authz_server.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(build_backend())
			.with_route(skip_route);

		let res_skip = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::CONTENT_TYPE,
					HeaderValue::from_static("application/json"),
				),
				(
					custom_source.clone(),
					HeaderValue::from_static("Bearer eyJ-custom"),
				),
				(custom_gw.clone(), HeaderValue::from_static("gw-secret")),
			]))
			.body(crate::http::Body::from(
				br#"{"model":"gpt-5","input":"skip custom","stream":false}"#.to_vec(),
			))
			.send(t_skip.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();
		assert_eq!(res_skip.status(), 200);
		assert_eq!(
			res_skip
				.headers()
				.get("x-llm-seat-skipped")
				.and_then(|v| v.to_str().ok()),
			Some("true")
		);
		assert_eq!(
			res_skip
				.headers()
				.get("x-llm-spilled-over")
				.and_then(|v| v.to_str().ok()),
			Some("true")
		);
	}

	#[tokio::test]
	async fn store_wide_custom_source_header_stripped_on_vault_backend_while_unrelated_preserves_gateway_key()
	 {
		use secrecy::SecretString;

		use crate::http::auth::{BackendAuth, BackendAuthKind, SubscriptionPassthroughAuth};
		use crate::proxy::request_builder::RequestBuilder;
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy};
		use crate::types::loadbalancer::EndpointSet;

		let custom_source = HeaderName::from_static("x-acme-pool-token");
		let vault_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/v1/responses"))
			.respond_with(ResponseTemplate::new(200).set_body_json(ok_responses_payload("resp_vault")))
			.mount(&vault_upstream)
			.await;

		let make_vault_backend = |name: &str| {
			let provider = llm::NamedAIProvider {
				name: "openai-vault".into(),
				provider: llm::AIProvider::OpenAI(llm::openai::Provider {
					model_override: None,
					moderation: None,
				}),
				provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
					strng::format!("/{}", vault_upstream.address()),
				)),
				host_override: None,
				path_override: None,
				path_prefix: None,
				tokenize: false,
				inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
					BackendAuthKind::Key {
						value: SecretString::from("sk-vault-openai".to_owned()).into(),
						location: None,
					},
				))],
			};
			Backend::AI(
				ResourceName::new(name.into(), "".into()),
				llm::AIBackend::new(EndpointSet::new(vec![vec![(
					"openai-vault".into(),
					provider,
				)]])),
			)
		};

		// Store A: has another AIBackend with custom sourceHeader; vault backend strips it.
		let other_seat_provider = llm::NamedAIProvider {
			name: "other-seat".into(),
			provider: llm::AIProvider::Codex(llm::codex::Provider::default()),
			provider_backend: None,
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::SubscriptionPassthrough(Box::new(SubscriptionPassthroughAuth {
					source_header: custom_source.clone(),
					..Default::default()
				})),
			))],
		};
		let other_seat_backend = Backend::AI(
			ResourceName::new("other-seat".into(), "".into()),
			llm::AIBackend::new(EndpointSet::new(vec![vec![(
				"other-seat".into(),
				other_seat_provider,
			)]])),
		);
		let mut route_a = proxymock::basic_named_route(strng::literal!("/vault-a"));
		route_a.inline_policies = vec![TrafficPolicy::AI(Arc::new(
			serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
		))];
		let t_a = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*vault_upstream.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(other_seat_backend.into())
			.with_raw_backend(make_vault_backend("vault-a").into())
			.with_route(route_a);

		let res_a = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::CONTENT_TYPE,
					HeaderValue::from_static("application/json"),
				),
				(
					custom_source.clone(),
					HeaderValue::from_static("Bearer leaked"),
				),
			]))
			.body(crate::http::Body::from(
				br#"{"model":"gpt-5","input":"store strip","stream":false}"#.to_vec(),
			))
			.send(t_a.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();
		assert_eq!(res_a.status(), 200);
		let reqs_a = vault_upstream.received_requests().await.unwrap();
		assert_eq!(reqs_a.len(), 1);
		assert!(reqs_a[0].headers.get(&custom_source).is_none());

		// Store B: zero subscriptionPassthrough anywhere in store; x-gateway-key is preserved.
		let mut route_b = proxymock::basic_named_route(strng::literal!("/vault-b"));
		route_b.inline_policies = vec![TrafficPolicy::AI(Arc::new(
			serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
		))];
		let t_b = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*vault_upstream.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(make_vault_backend("vault-b").into())
			.with_route(route_b);

		let res_b = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::CONTENT_TYPE,
					HeaderValue::from_static("application/json"),
				),
				(
					HeaderName::from_static("x-gateway-key"),
					HeaderValue::from_static("unrelated-caller-key"),
				),
			]))
			.body(crate::http::Body::from(
				br#"{"model":"gpt-5","input":"preserve gw key","stream":false}"#.to_vec(),
			))
			.send(t_b.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();
		assert_eq!(res_b.status(), 200);
		let reqs_b = vault_upstream.received_requests().await.unwrap();
		assert_eq!(reqs_b.len(), 2);
		assert_eq!(
			reqs_b[1]
				.headers
				.get("x-gateway-key")
				.and_then(|v| v.to_str().ok()),
			Some("unrelated-caller-key")
		);
	}

	#[tokio::test]
	async fn vault_only_model_router_rejects_exhausted_paid_budget_before_route_ext_authz() {
		use secrecy::SecretString;

		use crate::http::apikey::LocalAPIKeys;
		use crate::http::auth::{AuthorizationLocation, BackendAuth, BackendAuthKind};
		use crate::llm::model_router::{ModelRoute, ModelRoutePolicies, ModelRouter, ModelVisibility};
		use crate::proxy::request_builder::RequestBuilder;
		use crate::store::RequestPolicy;
		use crate::types::agent::{
			Backend, BackendReference, BackendTrafficPolicy, ResourceName, RouteBackendReference,
			TrafficPolicy,
		};
		use crate::types::loadbalancer::EndpointSet;

		let pool =
			crate::database::DatabasePool::connect_with_max_connections("sqlite::memory:", Some(1))
				.await
				.unwrap();
		let upstream = wiremock::MockServer::start().await;
		let ext_authz_server = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::any())
			.respond_with(ResponseTemplate::new(200))
			.mount(&ext_authz_server)
			.await;
		let ext_authz = build_http_ext_authz(*ext_authz_server.address(), &[]);

		let keys: LocalAPIKeys = serde_json::from_value(json!({
			"keys": [{
				"key": "gw-secret",
				"metadata": {"name": "router-tenant"},
				"budgets": [{
					"name": "paid-tokens",
					"billingMode": "Paid",
					"limit": {"unit": "Tokens", "amount": 10},
					"window": {"rolling": "1h"},
					"onBudgetExceeded": "Block"
				}]
			}],
			"mode": "strict"
		}))
		.unwrap();
		let mut api_auth = keys.compile().unwrap();
		api_auth.location = AuthorizationLocation::Header {
			name: HeaderName::from_static("x-gateway-key"),
			prefix: None,
		};

		let config = crate::config::parse_config("{}".to_string(), None).unwrap();
		config.budget_policy.initialize(pool).await.unwrap();
		config.budget_policy.register(&api_auth, false).unwrap();

		// Exhaust the Paid budget upfront.
		let matched = api_auth
			.users
			.values()
			.find_map(|p| p.budgets.clone())
			.expect("matched budgets");
		let mut paid_exhaust = crate::cel::LLMContext::from_llm_info(
			llm::LLMInfo::new(
				llm::LLMRequest::default(),
				llm::LLMResponse {
					total_tokens: Some(10),
					..Default::default()
				},
			),
			None,
		);
		paid_exhaust.credential_mode = Some(llm::CredentialBillingMode::VaultedApiKey);
		config.budget_policy.settle(&matched, &paid_exhaust);

		let vault_provider = llm::NamedAIProvider {
			name: "openai-vault".into(),
			provider: llm::AIProvider::OpenAI(llm::openai::Provider {
				model_override: Some("gpt-5".into()),
				moderation: None,
			}),
			provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
				strng::format!("/{}", upstream.address()),
			)),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::Key {
					value: SecretString::from("sk-vault-openai".to_owned()).into(),
					location: None,
				},
			))],
		};
		let vault_backend = Backend::AI(
			ResourceName::new("vault-be".into(), "".into()),
			llm::AIBackend::new(EndpointSet::new(vec![vec![(
				"openai-vault".into(),
				vault_provider,
			)]])),
		);
		let router = ModelRouter::new(
			vec![ModelRoute {
				discovery: None,
				id: None,
				route_key: None,
				name: "gpt-5".to_string(),
				created: 0,
				visibility: ModelVisibility::Public,
				header_matches: vec![],
				backend: RouteBackendReference {
					weight: 1,
					target: BackendReference::Backend(strng::literal!("/vault-be")).into(),
					inline_policies: vec![],
				},
				policies: ModelRoutePolicies {
					passthrough: None,
					llm: Arc::default(),
					authorization: None,
				},
				backend_policies: vec![],
			}],
			vec![],
		);
		let router_backend = Backend::LLMRouter(
			ResourceName::new("llm-router".into(), "".into()),
			Arc::new(router),
		);

		let mut route = proxymock::basic_named_route(strng::literal!("/llm-router"));
		route.inline_policies = vec![
			TrafficPolicy::APIKey(RequestPolicy::single(api_auth)),
			TrafficPolicy::Budget(RequestPolicy::single(config.budget_policy.as_ref().clone())),
			TrafficPolicy::ExtAuthz(RequestPolicy::single(ext_authz)),
		];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*upstream.address())
			.with_backend(*ext_authz_server.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(vault_backend.into())
			.with_raw_backend(router_backend.into())
			.with_route(route);

		let res = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::CONTENT_TYPE,
					HeaderValue::from_static("application/json"),
				),
				(
					HeaderName::from_static("x-gateway-key"),
					HeaderValue::from_static("gw-secret"),
				),
			]))
			.body(crate::http::Body::from(
				br#"{"model":"gpt-5","input":"blocked","stream":false}"#.to_vec(),
			))
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();

		assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
		assert_eq!(ext_authz_server.received_requests().await.unwrap().len(), 0);
		assert_eq!(upstream.received_requests().await.unwrap().len(), 0);
	}

	#[tokio::test]
	async fn responses_websocket_gate_respects_route_override_model_pin_ext_proc_and_llm_authz() {
		use secrecy::SecretString;

		use crate::http::auth::{BackendAuth, BackendAuthKind};
		use crate::http::authorization::RuleSet;
		use crate::store::RequestPolicy;
		use crate::types::agent::{
			Authorization, Backend, BackendTrafficPolicy, ResourceName, TrafficPolicy,
		};
		use crate::types::loadbalancer::EndpointSet;

		let upstream = wiremock::MockServer::start().await;
		let build_test = |model_override: Option<&str>,
		                  backend_authz: Option<Authorization>,
		                  extra_route_policies: Vec<TrafficPolicy>| {
			let mut inline_policies = vec![
				BackendTrafficPolicy::BackendAuth(BackendAuth::new(BackendAuthKind::Key {
					value: SecretString::from("sk-vault".to_owned()).into(),
					location: None,
				})),
				BackendTrafficPolicy::AI(Arc::new(
					serde_json::from_value(json!({
						"routes": { "/v1/responses": "responses" },
						"allowResponsesWebsocket": true
					}))
					.unwrap(),
				)),
			];
			if let Some(authz) = backend_authz {
				inline_policies.push(BackendTrafficPolicy::Authorization(authz));
			}
			let provider = llm::NamedAIProvider {
				name: "openai-ws".into(),
				provider: llm::AIProvider::OpenAI(llm::openai::Provider {
					model_override: model_override.map(strng::new),
					moderation: None,
				}),
				provider_backend: Some(crate::types::agent::SimpleBackendReference::Backend(
					strng::format!("/{}", upstream.address()),
				)),
				host_override: None,
				path_override: None,
				path_prefix: None,
				tokenize: false,
				inline_policies,
			};
			let providers = EndpointSet::new(vec![vec![("openai-ws".into(), provider)]]);
			let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
			route.inline_policies = extra_route_policies;
			proxymock::setup_proxy_test("{}")
				.unwrap()
				.with_backend(*upstream.address())
				.with_bind(proxymock::simple_bind())
				.with_raw_backend(
					Backend::AI(
						ResourceName::new("llm".into(), "".into()),
						llm::AIBackend::new(providers),
					)
					.into(),
				)
				.with_route(route)
		};

		// 1. Route allowResponsesWebsocket: false overrides backend allowResponsesWebsocket: true.
		let t_route_false = build_test(
			None,
			None,
			vec![TrafficPolicy::AI(Arc::new(
				serde_json::from_value(json!({ "allowResponsesWebsocket": false })).unwrap(),
			))],
		);
		let res = t_route_false
			.serve_http(proxymock::BIND_KEY)
			.request(ws_upgrade_request("http://lo/v1/responses?model=gpt-5"))
			.await
			.unwrap();
		assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);

		// 2. Provider pins a model -> refused with 405.
		let t_model_pin = build_test(Some("gpt-5"), None, vec![]);
		let res = t_model_pin
			.serve_http(proxymock::BIND_KEY)
			.request(ws_upgrade_request("http://lo/v1/responses?model=gpt-5"))
			.await
			.unwrap();
		assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);

		// 3. Active ext_proc on route -> refused with 405.
		let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let unused_addr = closed_listener.local_addr().unwrap();
		drop(closed_listener);
		let ext_proc: crate::http::ext_proc::ExtProc = serde_json::from_value(json!({
			"host": format!("127.0.0.1:{}", unused_addr.port()),
			"failureMode": "failOpen"
		}))
		.unwrap();
		let t_ext_proc = build_test(
			None,
			None,
			vec![TrafficPolicy::ExtProc(RequestPolicy::single(ext_proc))],
		);
		let res = t_ext_proc
			.serve_http(proxymock::BIND_KEY)
			.request(ws_upgrade_request("http://lo/v1/responses?model=gpt-5"))
			.await
			.unwrap();
		assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);

		// 4. Route CEL authorization referencing llm.* -> refused with 405.
		let route_llm_authz: Authorization = {
			let rs: RuleSet = serde_json::from_value(json!({
				"rules": [{"allow": "true || llm.requestModel == 'gpt-5'"}]
			}))
			.unwrap();
			Authorization(Arc::new(rs))
		};
		let t_route_authz = build_test(
			None,
			None,
			vec![TrafficPolicy::Authorization(route_llm_authz)],
		);
		let res = t_route_authz
			.serve_http(proxymock::BIND_KEY)
			.request(ws_upgrade_request("http://lo/v1/responses?model=gpt-5"))
			.await
			.unwrap();
		assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);

		// 5. Backend CEL authorization referencing llm.* -> refused with 405.
		let backend_llm_authz: Authorization = {
			let rs: RuleSet = serde_json::from_value(json!({
				"rules": [{"allow": "true || llm.provider == 'openai'"}]
			}))
			.unwrap();
			Authorization(Arc::new(rs))
		};
		let t_backend_authz = build_test(None, Some(backend_llm_authz), vec![]);
		let res = t_backend_authz
			.serve_http(proxymock::BIND_KEY)
			.request(ws_upgrade_request("http://lo/v1/responses?model=gpt-5"))
			.await
			.unwrap();
		assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);

		assert_eq!(upstream.received_requests().await.unwrap().len(), 0);
	}

	fn register_direct_service(
		t: &proxymock::TestBind,
		hostname: &str,
		addr: SocketAddr,
	) -> Arc<crate::types::loadbalancer::EndpointInfo> {
		use std::collections::HashMap;

		use crate::store::LocalWorkload;
		use crate::types::discovery::{NamespacedHostname, NetworkAddress, Service, Workload};

		let port_map = HashMap::from([(80, addr.port())]);
		let svc = Service {
			name: strng::literal!("svc"),
			namespace: strng::literal!("default"),
			hostname: strng::new(hostname),
			vips: vec![NetworkAddress {
				network: strng::EMPTY,
				address: "10.99.0.1".parse().unwrap(),
			}],
			ports: port_map.clone(),
			..Default::default()
		};
		let wl = LocalWorkload {
			workload: Workload {
				uid: strng::literal!("direct-svc-wl-uid"),
				name: strng::literal!("direct-svc-wl"),
				namespace: strng::literal!("default"),
				workload_ips: vec![addr.ip()],
				..Default::default()
			},
			services: HashMap::from([(format!("default/{hostname}"), port_map)]),
		};
		t.pi
			.stores
			.discovery
			.sync_local(vec![svc], vec![wl], Default::default())
			.unwrap();
		let svc = t
			.pi
			.stores
			.read_discovery()
			.services
			.get_by_namespaced_host(&NamespacedHostname {
				namespace: strng::literal!("default"),
				hostname: strng::new(hostname),
			})
			.expect("registered service must exist");
		svc
			.endpoints
			.iter()
			.index()
			.values()
			.next()
			.expect("service endpoint must exist")
			.info
			.clone()
	}

	fn service_route(hostname: &str) -> crate::types::agent::Route {
		use crate::types::agent::{
			PathMatch, Route, RouteBackendReference, RouteBackendTarget, RouteMatch, RouteName,
		};
		use crate::types::discovery::NamespacedHostname;

		Route {
			key: "svc-route".into(),
			service_key: None,
			service_port: 0,
			name: RouteName {
				name: "svc-route".into(),
				namespace: Default::default(),
				rule_name: None,
				kind: None,
			},
			hostnames: Default::default(),
			matches: vec![RouteMatch {
				headers: vec![],
				path: PathMatch::PathPrefix("/".into()),
				method: None,
				query: vec![],
			}],
			llm_router: None,
			inline_policies: Default::default(),
			backends: vec![RouteBackendReference {
				weight: 1,
				target: RouteBackendTarget::Service {
					name: NamespacedHostname {
						namespace: strng::literal!("default"),
						hostname: strng::new(hostname),
					},
					port: 80,
				},
				inline_policies: Default::default(),
			}],
		}
	}

	#[tokio::test]
	async fn route_request_timeout_against_hanging_upstream_records_failure_and_evicts() {
		use std::time::Duration;

		use crate::http::{health, timeout};
		use crate::types::agent::{
			BackendTarget, BackendTrafficPolicy, PolicyTarget, TargetedPolicy, TrafficPolicy,
		};

		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let hanging_addr = listener.local_addr().unwrap();
		tokio::spawn(async move {
			while let Ok((stream, _)) = listener.accept().await {
				tokio::spawn(async move {
					tokio::time::sleep(Duration::from_secs(5)).await;
					drop(stream);
				});
			}
		});

		let hostname = "hanging.default.svc.cluster.local";
		let mut route = service_route(hostname);
		route.inline_policies = vec![TrafficPolicy::Timeout(timeout::Policy {
			request_timeout: Some(Duration::from_millis(50)),
			backend_request_timeout: None,
			response_idle_timeout: None,
		})];

		let mut t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_bind(proxymock::simple_bind())
			.with_route(route);
		let endpoint_info = register_direct_service(&t, hostname, hanging_addr);
		t.with_policy(TargetedPolicy {
			key: strng::literal!("pol/svc-health"),
			name: None,
			creation_timestamp: 0,
			target: PolicyTarget::Backend(BackendTarget::Service {
				hostname: strng::new(hostname),
				namespace: strng::literal!("default"),
				port: None,
			}),
			inheritance: Default::default(),
			policy: BackendTrafficPolicy::Health(health::Policy {
				unhealthy_expression: None,
				eviction: Some(health::Eviction {
					consecutive_failures: Some(1),
					duration: Some(Duration::from_secs(30)),
					..Default::default()
				}),
			})
			.into(),
		});

		let res = RequestBuilder::new(Method::GET, "http://lo/slow")
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();
		assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);
		proxymock::read_body_raw(res.into_body()).await;

		assert_eq!(endpoint_info.consecutive_failures(), 1);
		assert_eq!(endpoint_info.times_ejected(), 1);
	}

	#[tokio::test]
	async fn connect_tunnel_to_service_records_failure_on_connect_error_and_success_on_200() {
		use std::time::Duration;

		use http_body_util::BodyExt as _;
		use tokio::io::{AsyncReadExt, AsyncWriteExt};

		use crate::http::health;
		use crate::types::agent::{BackendTarget, BackendTrafficPolicy, PolicyTarget, TargetedPolicy};
		use crate::types::discovery::NamespacedHostname;

		// Part A: failed connect_raw records a failure and evicts the endpoint.
		let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let closed_addr = closed_listener.local_addr().unwrap();
		drop(closed_listener);

		let fail_hostname = "connect-fail.default.svc.cluster.local";
		let mut t_fail = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_bind(proxymock::simple_bind())
			.with_connect_enabled()
			.with_route(service_route(fail_hostname));
		let fail_info = register_direct_service(&t_fail, fail_hostname, closed_addr);
		t_fail.with_policy(TargetedPolicy {
			key: strng::literal!("pol/connect-fail-health"),
			name: None,
			creation_timestamp: 0,
			target: PolicyTarget::Backend(BackendTarget::Service {
				hostname: strng::new(fail_hostname),
				namespace: strng::literal!("default"),
				port: None,
			}),
			inheritance: Default::default(),
			policy: BackendTrafficPolicy::Health(health::Policy {
				unhealthy_expression: None,
				eviction: Some(health::Eviction {
					consecutive_failures: Some(1),
					duration: Some(Duration::from_secs(30)),
					..Default::default()
				}),
			})
			.into(),
		});

		let connect_req = ::http::Request::builder()
			.method(Method::CONNECT)
			.uri(format!("{fail_hostname}:80"))
			.body(http::Body::empty())
			.unwrap();
		let fail_res = t_fail
			.serve_http(proxymock::BIND_KEY)
			.request(connect_req)
			.await
			.unwrap();
		assert_eq!(fail_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
		let _ = fail_res.into_body().collect().await.unwrap();
		assert_eq!(fail_info.consecutive_failures(), 1);
		assert_eq!(fail_info.times_ejected(), 1);

		// Part B: successful 200 OK CONNECT tunnel records a success and clears prior failures.
		let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let live_addr = live_listener.local_addr().unwrap();
		tokio::spawn(async move {
			let (mut stream, _) = live_listener.accept().await.unwrap();
			let mut buf = [0u8; 4];
			stream.read_exact(&mut buf).await.unwrap();
			assert_eq!(&buf, b"ping");
			stream.write_all(b"pong").await.unwrap();
			let _ = stream.shutdown().await;
		});

		let ok_hostname = "connect-ok.default.svc.cluster.local";
		let mut t_ok = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_bind(proxymock::simple_bind())
			.with_connect_enabled()
			.with_route(service_route(ok_hostname));
		let ok_info = register_direct_service(&t_ok, ok_hostname, live_addr);
		t_ok.with_policy(TargetedPolicy {
			key: strng::literal!("pol/connect-ok-health"),
			name: None,
			creation_timestamp: 0,
			target: PolicyTarget::Backend(BackendTarget::Service {
				hostname: strng::new(ok_hostname),
				namespace: strng::literal!("default"),
				port: None,
			}),
			inheritance: Default::default(),
			policy: BackendTrafficPolicy::Health(health::Policy {
				unhealthy_expression: None,
				eviction: Some(health::Eviction {
					consecutive_failures: Some(2),
					duration: Some(Duration::from_secs(30)),
					..Default::default()
				}),
			})
			.into(),
		});

		let ok_svc = t_ok
			.pi
			.stores
			.read_discovery()
			.services
			.get_by_namespaced_host(&NamespacedHostname {
				namespace: strng::literal!("default"),
				hostname: strng::new(ok_hostname),
			})
			.unwrap();
		let ok_endpoints = ok_svc.endpoints.iter();
		let (ep_key, _) = ok_endpoints.index().iter().next().unwrap();
		ok_svc
			.endpoints
			.start_request(ep_key.clone(), &ok_info)
			.finish_request(false, Some(Duration::ZERO), None, None);
		assert_eq!(ok_info.consecutive_failures(), 1);

		let ok_connect_req = ::http::Request::builder()
			.method(Method::CONNECT)
			.uri(format!("{ok_hostname}:80"))
			.body(http::Body::empty())
			.unwrap();
		let mut ok_res = t_ok
			.serve_http(proxymock::BIND_KEY)
			.request(ok_connect_req)
			.await
			.unwrap();
		assert_eq!(ok_res.status(), StatusCode::OK);
		let upgraded = hyper::upgrade::on(&mut ok_res).await.unwrap();
		let mut io = hyper_util::rt::TokioIo::new(upgraded);
		io.write_all(b"ping").await.unwrap();
		io.flush().await.unwrap();
		let mut reply = [0u8; 4];
		io.read_exact(&mut reply).await.unwrap();
		assert_eq!(&reply, b"pong");
		let _ = io.shutdown().await;
		drop(io);

		tokio::time::timeout(Duration::from_secs(1), async {
			while ok_info.consecutive_failures() != 0 {
				tokio::task::yield_now().await;
			}
		})
		.await
		.expect("successful 200 CONNECT tunnel must reset consecutive failures to 0");
	}

	#[tokio::test]
	async fn plain_http_backend_preserves_caller_auth_and_anthropic_passthrough_headers() {
		use crate::http::auth::{BackendAuth, BackendAuthKind, SubscriptionPassthroughAuth};
		use crate::types::agent::{Backend, BackendTrafficPolicy, ResourceName};
		use crate::types::loadbalancer::EndpointSet;

		let http_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/proxy-echo"))
			.respond_with(ResponseTemplate::new(200).set_body_string("ok"))
			.mount(&http_upstream)
			.await;

		let anthropic_seat_provider = llm::NamedAIProvider {
			name: "anthropic-seat".into(),
			provider: llm::AIProvider::Anthropic(llm::anthropic::Provider {
				model_override: None,
			}),
			provider_backend: None,
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::SubscriptionPassthrough(Box::new(SubscriptionPassthroughAuth {
					passthrough_headers: vec![
						HeaderName::from_static("anthropic-beta"),
						HeaderName::from_static("anthropic-version"),
					],
					..Default::default()
				})),
			))],
		};
		let auth_source_seat_provider = llm::NamedAIProvider {
			name: "auth-source-seat".into(),
			provider: llm::AIProvider::Codex(llm::codex::Provider::default()),
			provider_backend: None,
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::SubscriptionPassthrough(Box::new(SubscriptionPassthroughAuth {
					source_header: ::http::header::AUTHORIZATION,
					..Default::default()
				})),
			))],
		};
		let unused_seat_backend = Backend::AI(
			ResourceName::new("unused-seats".into(), "".into()),
			llm::AIBackend::new(EndpointSet::new(vec![
				vec![("anthropic-seat".into(), anthropic_seat_provider)],
				vec![("auth-source-seat".into(), auth_source_seat_provider)],
			])),
		);

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*http_upstream.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(unused_seat_backend.into())
			.with_route(proxymock::basic_route(*http_upstream.address()));

		let res = RequestBuilder::new(Method::POST, "http://lo/proxy-echo")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::AUTHORIZATION,
					HeaderValue::from_static("Bearer caller-api-token"),
				),
				(
					HeaderName::from_static("anthropic-beta"),
					HeaderValue::from_static("interleaved-thinking-2025-05-14"),
				),
				(
					HeaderName::from_static("anthropic-version"),
					HeaderValue::from_static("2023-06-01"),
				),
				(
					HeaderName::from_static("x-gateway-key"),
					HeaderValue::from_static("caller-gateway-key"),
				),
				(
					HeaderName::from_static("chatgpt-account-id"),
					HeaderValue::from_static("acct-caller-123"),
				),
			]))
			.body(http::Body::empty())
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();
		assert_eq!(res.status(), 200);

		let received = http_upstream.received_requests().await.unwrap();
		assert_eq!(received.len(), 1);
		let headers = &received[0].headers;
		assert_eq!(
			headers
				.get(::http::header::AUTHORIZATION)
				.and_then(|v| v.to_str().ok()),
			Some("Bearer caller-api-token")
		);
		assert_eq!(
			headers.get("anthropic-beta").and_then(|v| v.to_str().ok()),
			Some("interleaved-thinking-2025-05-14")
		);
		assert_eq!(
			headers
				.get("anthropic-version")
				.and_then(|v| v.to_str().ok()),
			Some("2023-06-01")
		);
		assert_eq!(
			headers.get("x-gateway-key").and_then(|v| v.to_str().ok()),
			Some("caller-gateway-key")
		);
		assert_eq!(
			headers
				.get("chatgpt-account-id")
				.and_then(|v| v.to_str().ok()),
			Some("acct-caller-123")
		);
	}

	#[tokio::test]
	async fn vault_only_anthropic_backend_preserves_passthrough_headers_configured_elsewhere() {
		use secrecy::SecretString;

		use crate::http::auth::{
			AuthorizationLocation, BackendAuth, BackendAuthKind, SubscriptionPassthroughAuth,
		};
		use crate::types::agent::{
			Backend, BackendTrafficPolicy, ResourceName, SimpleBackendReference, TrafficPolicy,
		};
		use crate::types::loadbalancer::EndpointSet;

		let vault_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/v1/messages"))
			.respond_with(ResponseTemplate::new(200).set_body_json(json!({
				"id": "msg_vault_1",
				"type": "message",
				"role": "assistant",
				"model": "claude-sonnet-4-5",
				"content": [{"type": "text", "text": "ok"}],
				"stop_reason": "end_turn",
				"usage": {"input_tokens": 5, "output_tokens": 3}
			})))
			.mount(&vault_upstream)
			.await;

		let other_anthropic_seat = llm::NamedAIProvider {
			name: "other-anthropic-seat".into(),
			provider: llm::AIProvider::Anthropic(llm::anthropic::Provider {
				model_override: None,
			}),
			provider_backend: None,
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::SubscriptionPassthrough(Box::new(SubscriptionPassthroughAuth {
					passthrough_headers: vec![
						HeaderName::from_static("anthropic-beta"),
						HeaderName::from_static("anthropic-version"),
					],
					..Default::default()
				})),
			))],
		};
		let other_seat_backend = Backend::AI(
			ResourceName::new("other-anthropic-seat".into(), "".into()),
			llm::AIBackend::new(EndpointSet::new(vec![vec![(
				"other-anthropic-seat".into(),
				other_anthropic_seat,
			)]])),
		);

		let vault_provider = llm::NamedAIProvider {
			name: "anthropic-vault".into(),
			provider: llm::AIProvider::Anthropic(llm::anthropic::Provider {
				model_override: None,
			}),
			provider_backend: Some(SimpleBackendReference::Backend(strng::format!(
				"/{}",
				vault_upstream.address()
			))),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::Key {
					value: SecretString::from("sk-ant-vault-key".to_owned()).into(),
					location: Some(AuthorizationLocation::Header {
						name: HeaderName::from_static("x-api-key"),
						prefix: None,
					}),
				},
			))],
		};
		let vault_backend = Backend::AI(
			ResourceName::new("anthropic-vault".into(), "".into()),
			llm::AIBackend::new(EndpointSet::new(vec![vec![(
				"anthropic-vault".into(),
				vault_provider,
			)]])),
		);

		let mut route = proxymock::basic_named_route(strng::literal!("/anthropic-vault"));
		route.inline_policies = vec![TrafficPolicy::AI(Arc::new(
			serde_json::from_value(json!({ "routes": { "/v1/messages": "messages" } })).unwrap(),
		))];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*vault_upstream.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(other_seat_backend.into())
			.with_raw_backend(vault_backend.into())
			.with_route(route);

		let res = RequestBuilder::new(Method::POST, "http://lo/v1/messages")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::CONTENT_TYPE,
					HeaderValue::from_static("application/json"),
				),
				(
					HeaderName::from_static("anthropic-beta"),
					HeaderValue::from_static("interleaved-thinking-2025-05-14"),
				),
				(
					HeaderName::from_static("x-upstream-authorization"),
					HeaderValue::from_static("Bearer leaked-seat-token"),
				),
			]))
			.body(http::Body::from(
				br#"{"model":"claude-sonnet-4-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#
					.to_vec(),
			))
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();
		assert_eq!(res.status(), 200);

		let reqs = vault_upstream.received_requests().await.unwrap();
		assert_eq!(reqs.len(), 1);
		assert_eq!(
			reqs[0]
				.headers
				.get("anthropic-beta")
				.and_then(|v| v.to_str().ok()),
			Some("interleaved-thinking-2025-05-14")
		);
		assert!(reqs[0].headers.get("x-upstream-authorization").is_none());
	}

	#[tokio::test]
	async fn backend_ref_subscription_passthrough_strips_cross_backend_credentials_on_vault_route() {
		use secrecy::SecretString;

		use crate::http::auth::{BackendAuth, BackendAuthKind, SubscriptionPassthroughAuth};
		use crate::types::agent::{
			Backend, BackendTrafficPolicy, PathMatch, ResourceName, RouteMatch, SimpleBackendReference,
			TrafficPolicy,
		};
		use crate::types::loadbalancer::EndpointSet;

		let vault_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/v1/responses"))
			.respond_with(ResponseTemplate::new(200).set_body_json(ok_responses_payload("resp_route_b")))
			.mount(&vault_upstream)
			.await;

		let seat_addr: SocketAddr = "127.0.0.1:19999".parse().unwrap();
		let mut route_a = proxymock::basic_named_route(strng::format!("/{seat_addr}"));
		route_a.key = strng::literal!("route-a");
		route_a.name.name = strng::literal!("route-a");
		route_a.matches = vec![RouteMatch {
			headers: vec![],
			path: PathMatch::PathPrefix("/route-a".into()),
			method: None,
			query: vec![],
		}];
		route_a.backends[0].inline_policies =
			vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::SubscriptionPassthrough(Box::new(SubscriptionPassthroughAuth {
					source_header: HeaderName::from_static("x-route-a-pool-token"),
					strip_gateway_headers: vec![HeaderName::from_static("x-route-a-gateway-key")],
					..Default::default()
				})),
			))];

		let vault_provider = llm::NamedAIProvider {
			name: "openai-vault".into(),
			provider: llm::AIProvider::OpenAI(llm::openai::Provider {
				model_override: None,
				moderation: None,
			}),
			provider_backend: Some(SimpleBackendReference::Backend(strng::format!(
				"/{}",
				vault_upstream.address()
			))),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::Key {
					value: SecretString::from("sk-vault-route-b".to_owned()).into(),
					location: None,
				},
			))],
		};
		let vault_backend = Backend::AI(
			ResourceName::new("vault-route-b".into(), "".into()),
			llm::AIBackend::new(EndpointSet::new(vec![vec![(
				"openai-vault".into(),
				vault_provider,
			)]])),
		);

		let mut route_b = proxymock::basic_named_route(strng::literal!("/vault-route-b"));
		route_b.key = strng::literal!("route-b");
		route_b.name.name = strng::literal!("route-b");
		route_b.matches = vec![RouteMatch {
			headers: vec![],
			path: PathMatch::PathPrefix("/v1/responses".into()),
			method: None,
			query: vec![],
		}];
		route_b.inline_policies = vec![TrafficPolicy::AI(Arc::new(
			serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
		))];

		let t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(seat_addr)
			.with_backend(*vault_upstream.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(vault_backend.into())
			.with_route(route_a)
			.with_route(route_b);

		let res = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
			.headers(::http::HeaderMap::from_iter([
				(
					::http::header::CONTENT_TYPE,
					HeaderValue::from_static("application/json"),
				),
				(
					HeaderName::from_static("x-upstream-authorization"),
					HeaderValue::from_static("Bearer default-pool-token"),
				),
				(
					HeaderName::from_static("x-route-a-pool-token"),
					HeaderValue::from_static("Bearer custom-pool-token"),
				),
				(
					HeaderName::from_static("x-route-a-gateway-key"),
					HeaderValue::from_static("gw-secret"),
				),
			]))
			.body(http::Body::from(
				br#"{"model":"gpt-5","input":"vault route b","stream":false}"#.to_vec(),
			))
			.send(t.serve_http(proxymock::BIND_KEY))
			.await
			.unwrap();
		assert_eq!(res.status(), 200);

		let reqs = vault_upstream.received_requests().await.unwrap();
		assert_eq!(reqs.len(), 1);
		assert!(reqs[0].headers.get("x-upstream-authorization").is_none());
		assert!(reqs[0].headers.get("x-route-a-pool-token").is_none());
		assert!(reqs[0].headers.get("x-route-a-gateway-key").is_none());
	}

	#[tokio::test]
	async fn gateway_cached_ext_authz_never_caches_custom_source_header() {
		use std::sync::atomic::{AtomicUsize, Ordering};

		use crate::http::auth::{BackendAuth, BackendAuthKind, SubscriptionPassthroughAuth};
		use crate::types::agent::{
			Backend, BackendTrafficPolicy, ResourceName, SimpleBackendReference, TrafficPolicy,
		};
		use crate::types::loadbalancer::EndpointSet;

		let custom_source = HeaderName::from_static("x-gateway-pool-token");
		let allocator_calls = Arc::new(AtomicUsize::new(0));
		let allocator_calls_handler = allocator_calls.clone();
		let source_name_handler = custom_source.clone();

		let ext_authz_server = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::any())
			.respond_with(move |_req: &wiremock::Request| {
				let n = allocator_calls_handler.fetch_add(1, Ordering::SeqCst) + 1;
				ResponseTemplate::new(200).insert_header(
					source_name_handler.as_str(),
					format!("Bearer seat-token-{n}"),
				)
			})
			.mount(&ext_authz_server)
			.await;

		let seat_upstream = wiremock::MockServer::start().await;
		Mock::given(wiremock::matchers::method("POST"))
			.and(wiremock::matchers::path("/backend-api/codex/responses"))
			.respond_with(ResponseTemplate::new(200).set_body_json(ok_responses_payload("resp_gw_cache")))
			.mount(&seat_upstream)
			.await;

		let seat_provider = llm::NamedAIProvider {
			name: "codex-seat".into(),
			provider: llm::AIProvider::Codex(llm::codex::Provider::default()),
			provider_backend: Some(SimpleBackendReference::Backend(strng::format!(
				"/{}",
				seat_upstream.address()
			))),
			host_override: None,
			path_override: None,
			path_prefix: None,
			tokenize: false,
			inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
				BackendAuthKind::SubscriptionPassthrough(Box::new(SubscriptionPassthroughAuth {
					source_header: custom_source.clone(),
					..Default::default()
				})),
			))],
		};
		let seat_backend = Backend::AI(
			ResourceName::new("codex-seat".into(), "".into()),
			llm::AIBackend::new(EndpointSet::new(vec![vec![(
				"codex-seat".into(),
				seat_provider,
			)]])),
		);

		let mut route = proxymock::basic_named_route(strng::literal!("/codex-seat"));
		route.inline_policies = vec![TrafficPolicy::AI(Arc::new(
			serde_json::from_value(json!({ "routes": { "/v1/responses": "responses" } })).unwrap(),
		))];

		let mut t = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(*seat_upstream.address())
			.with_backend(*ext_authz_server.address())
			.with_bind(proxymock::simple_bind())
			.with_raw_backend(seat_backend.into())
			.with_route(route);
		t.attach_gateway_policy(json!({
			"extAuthz": {
				"host": ext_authz_server.address().to_string(),
				"protocol": {
					"http": {
						"path": "\"/authorize\"",
						"includeResponseHeaders": [custom_source.as_str()]
					}
				},
				"cache": {
					"key": ["'shared-gateway-cache-key'"],
					"ttl": "60s"
				}
			}
		}))
		.await;

		let client = t.serve_http(proxymock::BIND_KEY);
		for caller in ["caller-1", "caller-2"] {
			let res = RequestBuilder::new(Method::POST, "http://lo/v1/responses")
				.headers(::http::HeaderMap::from_iter([
					(
						::http::header::CONTENT_TYPE,
						HeaderValue::from_static("application/json"),
					),
					(
						HeaderName::from_static("x-caller"),
						HeaderValue::from_str(caller).unwrap(),
					),
				]))
				.body(http::Body::from(
					br#"{"model":"gpt-5","input":"gw cache test","stream":false}"#.to_vec(),
				))
				.send(client.clone())
				.await
				.unwrap();
			assert_eq!(res.status(), 200);
		}

		assert_eq!(allocator_calls.load(Ordering::SeqCst), 2);
		assert_eq!(ext_authz_server.received_requests().await.unwrap().len(), 2);
		let seat_reqs = seat_upstream.received_requests().await.unwrap();
		assert_eq!(seat_reqs.len(), 2);
		assert_eq!(
			seat_reqs[0]
				.headers
				.get(::http::header::AUTHORIZATION)
				.and_then(|v| v.to_str().ok()),
			Some("Bearer seat-token-1")
		);
		assert_eq!(
			seat_reqs[1]
				.headers
				.get(::http::header::AUTHORIZATION)
				.and_then(|v| v.to_str().ok()),
			Some("Bearer seat-token-2")
		);
	}

	#[tokio::test]
	async fn unguarded_metered_websocket_closes_both_directions_with_complete_terminal_frame() {
		use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
		use websocket_sans_io::{
			FrameInfo, Opcode, WebsocketFrameDecoder, WebsocketFrameEncoder, WebsocketFrameEvent,
		};

		use crate::http::apikey::LocalAPIKeys;
		use crate::http::auth::{AuthorizationLocation, BackendAuth, BackendAuthKind};
		use crate::llm::InputFormat;
		use crate::store::RequestPolicy;
		use crate::types::agent::{
			Backend, BackendTrafficPolicy, ResourceName, SimpleBackendReference, TrafficPolicy,
		};
		use crate::types::loadbalancer::EndpointSet;

		fn encode_client_text_frame(payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
			let mut encoder = WebsocketFrameEncoder::new();
			let header = encoder.start_frame(&FrameInfo {
				opcode: Opcode::Text,
				payload_length: payload.len() as u64,
				mask: Some(mask),
				fin: true,
				reserved: 0,
			});
			let mut masked = payload.to_vec();
			encoder.transform_frame_payload(&mut masked);
			let mut frame = header.to_vec();
			frame.extend_from_slice(&masked);
			frame
		}

		fn encode_server_text_frame(payload: &[u8]) -> Vec<u8> {
			let mut encoder = WebsocketFrameEncoder::new();
			let header = encoder.start_frame(&FrameInfo {
				opcode: Opcode::Text,
				payload_length: payload.len() as u64,
				mask: None,
				fin: true,
				reserved: 0,
			});
			let mut frame = header.to_vec();
			frame.extend_from_slice(payload);
			frame
		}

		for (input_format, uri, route_key) in [
			(
				InputFormat::Realtime,
				"http://lo/v1/realtime?model=gpt-realtime",
				"/v1/realtime",
			),
			(
				InputFormat::Responses,
				"http://lo/v1/responses?model=gpt-5",
				"/v1/responses",
			),
		] {
			let pool =
				crate::database::DatabasePool::connect_with_max_connections("sqlite::memory:", Some(1))
					.await
					.unwrap();

			let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
			let addr = listener.local_addr().unwrap();
			let (upstream_tx, upstream_rx) = tokio::sync::oneshot::channel::<(Vec<u8>, bool)>();

			let large_padding = "x".repeat(4200);
			let turn1_payload = match input_format {
				InputFormat::Realtime => serde_json::json!({
					"type": "response.done",
					"event_id": "evt_1",
					"response": {
						"id": "rt_1",
						"object": "realtime.response",
						"status": "completed",
						"output": [],
						"usage": {"input_tokens": 40, "output_tokens": 20, "total_tokens": 60}
					}
				}),
				InputFormat::Responses => serde_json::json!({
					"type": "response.completed",
					"response": {
						"id": "resp_1",
						"model": "gpt-5",
						"usage": {"input_tokens": 40, "output_tokens": 20, "total_tokens": 60}
					}
				}),
				_ => unreachable!(),
			};
			let terminal_payload = match input_format {
				InputFormat::Realtime => serde_json::json!({
					"type": "response.done",
					"event_id": "evt_2",
					"padding": large_padding,
					"response": {
						"id": "rt_2",
						"object": "realtime.response",
						"status": "completed",
						"output": [],
						"usage": {"input_tokens": 30, "output_tokens": 25, "total_tokens": 55}
					}
				}),
				InputFormat::Responses => serde_json::json!({
					"type": "response.completed",
					"padding": large_padding,
					"response": {
						"id": "resp_2",
						"model": "gpt-5",
						"usage": {"input_tokens": 30, "output_tokens": 25, "total_tokens": 55}
					}
				}),
				_ => unreachable!(),
			};
			let terminal_bytes = terminal_payload.to_string().into_bytes();
			assert!(terminal_bytes.len() > 4096);
			let turn1_bytes = turn1_payload.to_string().into_bytes();

			tokio::spawn(async move {
				let (stream, _) = listener.accept().await.unwrap();
				let mut reader = BufReader::new(stream);
				loop {
					let mut line = String::new();
					reader.read_line(&mut line).await.unwrap();
					if line == "\r\n" || line.is_empty() {
						break;
					}
				}
				let mut inner = reader.into_inner();
				let handshake = concat!(
					"HTTP/1.1 101 Switching Protocols\r\n",
					"Upgrade: websocket\r\n",
					"Connection: Upgrade\r\n",
					"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
				);
				inner.write_all(handshake.as_bytes()).await.unwrap();

				let mut buf = [0u8; 512];
				let _ = inner.read(&mut buf).await.unwrap();
				inner
					.write_all(&encode_server_text_frame(&turn1_bytes))
					.await
					.unwrap();
				inner.flush().await.unwrap();

				let _ = inner.read(&mut buf).await.unwrap();
				inner
					.write_all(&encode_server_text_frame(&terminal_bytes))
					.await
					.unwrap();
				inner.flush().await.unwrap();

				let mut extra = Vec::new();
				let n = inner.read_to_end(&mut extra).await.unwrap();
				let _ = upstream_tx.send((extra[..n].to_vec(), n == 0));
			});

			let keys: LocalAPIKeys = serde_json::from_value(json!({
				"keys": [{
					"key": "gw-secret",
					"metadata": {"name": "ws-tenant"},
					"budgets": [{
						"name": "ws-paid-tokens",
						"billingMode": "Paid",
						"limit": {"unit": "Tokens", "amount": 100},
						"window": {"rolling": "1h"},
						"onBudgetExceeded": "Block"
					}]
				}],
				"mode": "strict"
			}))
			.unwrap();
			let mut api_auth = keys.compile().unwrap();
			api_auth.location = AuthorizationLocation::Header {
				name: HeaderName::from_static("x-gateway-key"),
				prefix: None,
			};

			let config = crate::config::parse_config("{}".to_string(), None).unwrap();
			config.budget_policy.initialize(pool).await.unwrap();
			config.budget_policy.register(&api_auth, false).unwrap();

			let provider = llm::NamedAIProvider {
				name: "openai-ws".into(),
				provider: llm::AIProvider::OpenAI(llm::openai::Provider {
					model_override: None,
					moderation: None,
				}),
				provider_backend: Some(SimpleBackendReference::Backend(strng::format!("/{addr}"))),
				host_override: None,
				path_override: None,
				path_prefix: None,
				tokenize: false,
				inline_policies: vec![BackendTrafficPolicy::BackendAuth(BackendAuth::new(
					BackendAuthKind::Key {
						value: secrecy::SecretString::from("sk-vault-ws".to_owned()).into(),
						location: None,
					},
				))],
			};
			let providers = EndpointSet::new(vec![vec![("openai-ws".into(), provider)]]);

			let mut route = proxymock::basic_named_route(strng::literal!("/llm"));
			route.inline_policies = vec![
				TrafficPolicy::APIKey(RequestPolicy::single(api_auth)),
				TrafficPolicy::Budget(RequestPolicy::single(config.budget_policy.as_ref().clone())),
				TrafficPolicy::AI(Arc::new(
					serde_json::from_value(json!({
						"routes": { route_key: match input_format {
							InputFormat::Realtime => "realtime",
							InputFormat::Responses => "responses",
							_ => unreachable!(),
						}},
						"allowResponsesWebsocket": true
					}))
					.unwrap(),
				)),
			];

			let t = proxymock::setup_proxy_test("{}")
				.unwrap()
				.with_backend(addr)
				.with_bind(proxymock::simple_bind())
				.with_raw_backend(
					Backend::AI(
						ResourceName::new("llm".into(), "".into()),
						llm::AIBackend::new(providers),
					)
					.into(),
				)
				.with_route(route);

			let client = t.serve_http(proxymock::BIND_KEY);
			let mut res = client.request(ws_upgrade_request(uri)).await.unwrap();
			assert_eq!(res.status(), StatusCode::SWITCHING_PROTOCOLS);

			let upgraded = hyper::upgrade::on(&mut res).await.unwrap();
			let mut io = hyper_util::rt::TokioIo::new(upgraded);

			io.write_all(&encode_client_text_frame(
				br#"{"type":"turn1"}"#,
				[1, 2, 3, 4],
			))
			.await
			.unwrap();
			io.flush().await.unwrap();

			let mut first_buf = [0u8; 512];
			let first_n = io.read(&mut first_buf).await.unwrap();
			assert!(first_n > 0);

			io.write_all(&encode_client_text_frame(
				br#"{"type":"turn2"}"#,
				[5, 6, 7, 8],
			))
			.await
			.unwrap();
			io.flush().await.unwrap();

			let mut rest = Vec::new();
			io.read_to_end(&mut rest).await.unwrap();

			let mut decoder = WebsocketFrameDecoder::new();
			let mut remaining = rest.as_mut_slice();
			let mut decoded_text = Vec::new();
			let mut decoded_close = None;
			let mut active_opcode = None;
			let mut active_close = Vec::new();
			loop {
				let res = decoder
					.add_data(remaining)
					.expect("complete valid frames before EOF");
				if res.consumed_bytes == 0 && res.event.is_none() {
					break;
				}
				let chunk = &remaining[..res.consumed_bytes];
				match res.event {
					Some(WebsocketFrameEvent::Start { frame_info, .. }) => {
						active_opcode = Some(frame_info.opcode);
						if frame_info.opcode == Opcode::ConnectionClose {
							active_close.clear();
						}
					},
					Some(WebsocketFrameEvent::PayloadChunk { .. }) => match active_opcode {
						Some(Opcode::Text) => decoded_text.extend_from_slice(chunk),
						Some(Opcode::ConnectionClose) => active_close.extend_from_slice(chunk),
						_ => {},
					},
					Some(WebsocketFrameEvent::End { .. }) => {
						if active_opcode == Some(Opcode::ConnectionClose) {
							assert!(active_close.len() >= 2);
							let code = u16::from_be_bytes([active_close[0], active_close[1]]);
							let reason = std::str::from_utf8(&active_close[2..]).unwrap().to_string();
							decoded_close = Some((code, reason));
						}
						active_opcode = None;
					},
					None => {},
				}
				remaining = &mut remaining[res.consumed_bytes..];
			}
			assert!(remaining.is_empty());
			assert!(decoded_text.len() > 4096);
			let decoded_json: serde_json::Value = serde_json::from_slice(&decoded_text).unwrap();
			assert_eq!(decoded_json["padding"], large_padding);
			assert_eq!(decoded_close, Some((1008, "budget exceeded".to_string())));

			let write_res = io
				.write_all(&encode_client_text_frame(
					br#"{"type":"after_close"}"#,
					[9, 8, 7, 6],
				))
				.await;
			let flush_res = io.flush().await;
			assert!(
				write_res.is_err() || flush_res.is_err(),
				"subsequent client write must fail after bidirectional shutdown"
			);

			let (extra_upstream_bytes, saw_eof) =
				tokio::time::timeout(std::time::Duration::from_secs(1), upstream_rx)
					.await
					.expect("upstream must observe close promptly")
					.unwrap();
			assert!(extra_upstream_bytes.is_empty());
			assert!(saw_eof);
		}
	}

	mod upstream_http_version {
		use std::convert::Infallible;
		use std::net::SocketAddr;
		use std::sync::Arc;
		use std::time::Duration;

		use ::http::{HeaderValue, StatusCode, Version, header};
		use tokio::io::{AsyncReadExt, AsyncWriteExt};
		use tokio::sync::mpsc;

		use super::ws_upgrade_request;
		use crate::http::backendtls::{BackendTLS, ResolvedBackendTLS};
		use crate::test_helpers::proxymock::{
			BIND_KEY, TestBind, basic_route, setup_proxy_test, simple_bind,
		};
		use crate::types::agent::BackendTrafficPolicy;

		const WAIT: Duration = Duration::from_secs(10);

		/// One request as a TLS upstream saw it: the ALPN protocol negotiated on the connection it
		/// arrived on, plus the request line and upgrade headers as parsed.
		#[derive(Debug)]
		struct ObservedRequest {
			alpn: Option<Vec<u8>>,
			version: Version,
			connection: Option<HeaderValue>,
			upgrade: Option<HeaderValue>,
		}

		/// Starts a TLS upstream that offers both `h2` and `http/1.1` in ALPN. It answers upgrade
		/// requests with `101` and then echoes the upgraded stream, answers everything else with
		/// `200`, and reports every request it receives.
		async fn spawn_dual_alpn_tls_upstream() -> (SocketAddr, mpsc::UnboundedReceiver<ObservedRequest>)
		{
			let key = rcgen::KeyPair::generate().unwrap();
			let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
				.unwrap()
				.self_signed(&key)
				.unwrap();
			let private_key = rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
			let mut server_config =
				rustls::ServerConfig::builder_with_provider(crate::transport::tls::provider())
					.with_protocol_versions(crate::transport::tls::ALL_TLS_VERSIONS)
					.unwrap()
					.with_no_client_auth()
					.with_single_cert(vec![cert.der().clone()], private_key)
					.unwrap();
			server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
			let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

			let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
			let addr = listener.local_addr().unwrap();
			let (observed_tx, observed_rx) = mpsc::unbounded_channel();
			tokio::spawn(async move {
				while let Ok((stream, _)) = listener.accept().await {
					let acceptor = acceptor.clone();
					let observed_tx = observed_tx.clone();
					tokio::spawn(async move {
						let Ok(tls) = acceptor.accept(stream).await else {
							return;
						};
						let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
						let negotiated_h2 = alpn.as_deref() == Some(b"h2".as_slice());
						let service =
							hyper::service::service_fn(move |mut req: ::http::Request<hyper::body::Incoming>| {
								let _ = observed_tx.send(ObservedRequest {
									alpn: alpn.clone(),
									version: req.version(),
									connection: req.headers().get(header::CONNECTION).cloned(),
									upgrade: req.headers().get(header::UPGRADE).cloned(),
								});
								let upgrade = req.headers().get(header::UPGRADE).cloned();
								if upgrade.is_some() {
									let on_upgrade = hyper::upgrade::on(&mut req);
									tokio::spawn(async move {
										let Ok(upgraded) = on_upgrade.await else {
											return;
										};
										let mut io = hyper_util::rt::TokioIo::new(upgraded);
										let mut buf = [0u8; 64];
										while let Ok(n) = io.read(&mut buf).await {
											if n == 0 || io.write_all(&buf[..n]).await.is_err() {
												break;
											}
										}
									});
								}
								async move {
									let resp = match upgrade {
										Some(upgrade) => ::http::Response::builder()
											.status(StatusCode::SWITCHING_PROTOCOLS)
											.header(header::CONNECTION, "Upgrade")
											.header(header::UPGRADE, upgrade)
											.header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
										None => ::http::Response::builder().status(StatusCode::OK),
									};
									Ok::<_, Infallible>(
										resp
											.body(http_body_util::Empty::<bytes::Bytes>::new())
											.unwrap(),
									)
								}
							});
						let io = hyper_util::rt::TokioIo::new(tls);
						if negotiated_h2 {
							let _ =
								hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
									.serve_connection(io, service)
									.await;
						} else {
							let _ = hyper::server::conn::http1::Builder::new()
								.serve_connection(io, service)
								.with_upgrades()
								.await;
						}
					});
				}
			});
			(addr, observed_rx)
		}

		/// A plaintext HTTP/1.1 listener routing to `upstream` over backend TLS, with no HTTP version
		/// configured for the backend.
		fn gateway_to_tls_backend(upstream: SocketAddr) -> TestBind {
			gateway_to_tls_backend_with_version(upstream, None)
		}

		/// As [`gateway_to_tls_backend`], with the backend's HTTP version pinned when `version` is set.
		fn gateway_to_tls_backend_with_version(
			upstream: SocketAddr,
			version: Option<Version>,
		) -> TestBind {
			let backend_tls: BackendTLS = ResolvedBackendTLS {
				insecure: true,
				..Default::default()
			}
			.try_into()
			.unwrap();
			let mut route = basic_route(upstream);
			route.backends[0].inline_policies = vec![BackendTrafficPolicy::BackendTLS(backend_tls)];
			if version.is_some() {
				route.backends[0]
					.inline_policies
					.push(BackendTrafficPolicy::HTTP(crate::types::backend::HTTP {
						version,
						..Default::default()
					}));
			}
			setup_proxy_test("{}")
				.unwrap()
				.with_backend(upstream)
				.with_bind(simple_bind())
				.with_route(route)
		}

		async fn next_observed(rx: &mut mpsc::UnboundedReceiver<ObservedRequest>) -> ObservedRequest {
			tokio::time::timeout(WAIT, rx.recv())
				.await
				.expect("upstream should receive the request")
				.expect("upstream is running")
		}

		async fn send_plain_request(t: &TestBind) -> StatusCode {
			let req = ::http::Request::builder()
				.uri("http://lo/plain")
				.body(crate::http::Body::empty())
				.unwrap();
			tokio::time::timeout(WAIT, t.serve_http(BIND_KEY).request(req))
				.await
				.expect("plain request should complete")
				.unwrap()
				.status()
		}

		fn assert_negotiated_h2(observed: &ObservedRequest) {
			assert_eq!(
				observed.alpn.as_deref(),
				Some(b"h2".as_slice()),
				"{observed:?}"
			);
			assert_eq!(observed.version, Version::HTTP_2, "{observed:?}");
		}

		#[tokio::test]
		async fn websocket_upgrade_uses_http1_to_tls_backend_that_offers_h2() {
			let (upstream, mut observed) = spawn_dual_alpn_tls_upstream().await;
			let t = gateway_to_tls_backend(upstream);

			// An ordinary request first, so a pooled HTTP/2 connection to the backend already exists.
			assert_eq!(send_plain_request(&t).await, StatusCode::OK);
			assert_negotiated_h2(&next_observed(&mut observed).await);

			let mut res = tokio::time::timeout(
				WAIT,
				t.serve_http(BIND_KEY)
					.request(ws_upgrade_request("http://lo/socket")),
			)
			.await
			.expect("upgrade request should complete")
			.unwrap();
			let upgrade_seen = next_observed(&mut observed).await;
			assert_eq!(
				upgrade_seen.alpn.as_deref(),
				Some(b"http/1.1".as_slice()),
				"{upgrade_seen:?}"
			);
			assert_eq!(upgrade_seen.version, Version::HTTP_11);
			assert_eq!(
				upgrade_seen.upgrade.as_ref().map(HeaderValue::as_bytes),
				Some(b"websocket".as_slice())
			);
			assert!(
				upgrade_seen
					.connection
					.as_ref()
					.and_then(|v| v.to_str().ok())
					.is_some_and(|v| v.eq_ignore_ascii_case("upgrade")),
				"{upgrade_seen:?}"
			);
			assert_eq!(res.status(), StatusCode::SWITCHING_PROTOCOLS);

			// The tunnel carries bytes end to end once switched.
			let upgraded = tokio::time::timeout(WAIT, hyper::upgrade::on(&mut res))
				.await
				.expect("client upgrade should complete")
				.unwrap();
			let mut io = hyper_util::rt::TokioIo::new(upgraded);
			io.write_all(b"ping").await.unwrap();
			let mut echoed = [0u8; 4];
			tokio::time::timeout(WAIT, io.read_exact(&mut echoed))
				.await
				.expect("upstream should echo through the tunnel")
				.unwrap();
			assert_eq!(&echoed, b"ping");

			// Ordinary requests to the same backend keep negotiating HTTP/2 after the upgrade.
			assert_eq!(send_plain_request(&t).await, StatusCode::OK);
			assert_negotiated_h2(&next_observed(&mut observed).await);
		}

		#[tokio::test]
		async fn websocket_upgrade_to_backend_pinned_to_http2_is_refused_without_contacting_upstream() {
			let (upstream, mut observed) = spawn_dual_alpn_tls_upstream().await;
			let t = gateway_to_tls_backend_with_version(upstream, Some(Version::HTTP_2));

			let res = tokio::time::timeout(
				WAIT,
				t.serve_http(BIND_KEY)
					.request(ws_upgrade_request("http://lo/socket")),
			)
			.await
			.expect("upgrade request should complete")
			.unwrap();
			assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
			let body = tokio::time::timeout(WAIT, http_body_util::BodyExt::collect(res.into_body()))
				.await
				.expect("error body should arrive")
				.unwrap()
				.to_bytes();
			assert!(
				String::from_utf8_lossy(&body).contains("HTTP/2"),
				"the refusal should name the cause: {:?}",
				String::from_utf8_lossy(&body)
			);

			// The pin still applies to ordinary requests, and the refused upgrade never reached the
			// upstream: the first request it sees is the ordinary one.
			assert_eq!(send_plain_request(&t).await, StatusCode::OK);
			let first_seen = next_observed(&mut observed).await;
			assert_negotiated_h2(&first_seen);
			assert!(first_seen.upgrade.is_none(), "{first_seen:?}");
		}
	}
}

pub fn maybe_set_grpc_status(status: &AsyncLog<u8>, headers: &HeaderMap) {
	if let Some(parsed) = parse_grpc_status(headers) {
		status.store(Some(parsed));
	}
}

pub fn parse_grpc_status(headers: &HeaderMap) -> Option<u8> {
	headers
		.get("grpc-status")
		.and_then(|status| std::str::from_utf8(status.as_bytes()).ok())
		.and_then(|status| status.parse().ok())
}

fn spawn_mirrors(
	inputs: &Arc<ProxyInputs>,
	client: &PolicyClient,
	mirrors: &[filters::RequestMirror],
	req: &Request,
) {
	for mirror in mirrors {
		if !rand::rng().random_bool(mirror.percentage) {
			trace!(
				"skipping mirror, percentage {} not triggered",
				mirror.percentage
			);
			continue;
		}
		// TODO: mirror the body. For now, we just ignore the body
		let mut mirror_req = Request::new(http::Body::empty());
		*mirror_req.method_mut() = req.method().clone();
		*mirror_req.uri_mut() = req.uri().clone();
		*mirror_req.version_mut() = req.version();
		*mirror_req.headers_mut() = req.headers().clone();
		*mirror_req.extensions_mut() = req.extensions().clone();
		let inputs = inputs.clone();
		let client = client.clone();
		let mirror = mirror.clone();
		tokio::task::spawn(async move {
			if let Err(e) = send_mirror(inputs, client, mirror, mirror_req).await {
				warn!("error sending mirror request: {}", e);
			}
		});
	}
}

async fn send_mirror(
	inputs: Arc<ProxyInputs>,
	upstream: PolicyClient,
	mirror: filters::RequestMirror,
	mut req: Request,
) -> Result<(), ProxyError> {
	req.headers_mut().remove(http::header::CONTENT_LENGTH);
	let backend = super::resolve_simple_backend(&mirror.backend, inputs.as_ref())?;
	let _ = upstream
		.with_outbound(OutboundCallKind::Mirror, OutboundCallSubtype::Http)
		.call(req, backend)
		.await?;
	Ok(())
}

// Hop-by-hop headers. These are removed when sent to the backend.
// As of RFC 7230, hop-by-hop headers are required to appear in the
// Connection header field. These are the headers defined by the
// obsoleted RFC 2616 (section 13.5.1) and are used for backward
// compatibility.
//
// NOTE: `Proxy-Authorization` is considered hop-by-hop according to
// RFC 2616, but is deliberately absent here. It is not stripped so
// that request policies such as `basicAuth` can read it when the
// gateway acts as an authenticated forward proxy.
// Preserve Trailer so Hyper's HTTP/1 encoder can forward the declared trailer fields.
static HOP_HEADERS: [HeaderName; 8] = [
	header::CONNECTION,
	// non-standard but still sent by libcurl and rejected by e.g. google
	HeaderName::from_static("proxy-connection"),
	HeaderName::from_static("keep-alive"),
	header::PROXY_AUTHENTICATE,
	header::TE,
	header::TRANSFER_ENCODING,
	header::UPGRADE,
	HeaderName::from_static("http2-settings"),
];

fn connection_header_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
	headers
		.get_all(header::CONNECTION)
		.into_iter()
		.filter_map(|value| value.to_str().ok())
		.flat_map(|value| value.split(','))
		.map(str::trim)
		.filter(|token| !token.is_empty())
		.filter_map(|token| HeaderName::from_bytes(token.as_bytes()).ok())
		.collect()
}

#[derive(Clone)]
struct RequestUpgrade {
	upgrade_type: HeaderValue,
	upgrade: OnUpgrade,
}

#[derive(Clone)]
struct ConnectTunnel {
	upgrade: OnUpgrade,
	upstream: Arc<Mutex<Option<Socket>>>,
}

#[derive(Clone)]
struct RealtimeGuardContext {
	prompt_guard: crate::llm::policy::PromptGuard,
	policy_client: PolicyClient,
	req_headers: ::http::HeaderMap,
	request_snapshot: Option<Arc<cel::RequestSnapshot>>,
}

fn hop_by_hop_headers(req: &mut Request) -> Option<RequestUpgrade> {
	let trailers = req
		.headers()
		.get(header::TE)
		.and_then(|h| h.to_str().ok())
		.map(|s| s.contains("trailers"))
		.unwrap_or(false);
	let connection_headers = connection_header_tokens(req.headers());
	let upgrade_type = get_request_upgrade_type(req.headers());
	for h in connection_headers {
		req.headers_mut().remove(h);
	}
	for h in HOP_HEADERS.iter() {
		req.headers_mut().remove(h);
	}
	// If the incoming request supports trailers, the downstream one will as well
	if trailers {
		req.headers_mut().typed_insert(headers::Te::trailers());
	}
	// After stripping all the hop-by-hop connection headers above, add back any
	// necessary for protocol upgrades, such as for websockets.
	if let Some(upgrade_type) = upgrade_type.clone() {
		req
			.headers_mut()
			.typed_insert(headers::Connection::upgrade());
		req.headers_mut().insert(header::UPGRADE, upgrade_type);
	}
	let on_upgrade = req.extensions_mut().remove::<OnUpgrade>();
	if let Some(t) = upgrade_type
		&& let Some(u) = on_upgrade
	{
		Some(RequestUpgrade {
			upgrade_type: t,
			upgrade: u,
		})
	} else {
		None
	}
}

// Collects the requested upgrade protocols across all Upgrade headers, dropping HTTP/2 upgrades.
// Once a backend accepts an upgrade the connection becomes an opaque tunnel; for HTTP/2 that would
// let the client send arbitrary requests to the backend that bypass routing and policies.
// Ignoring the upgrade is always safe: the client continues with HTTP/1.1.
fn get_request_upgrade_type(headers: &HeaderMap) -> Option<HeaderValue> {
	if !headers
		.typed_get::<headers::Connection>()
		.is_some_and(|con| con.contains(http::header::UPGRADE))
	{
		return None;
	}
	let protocols = headers
		.get_all(http::header::UPGRADE)
		.into_iter()
		.filter_map(|value| value.to_str().ok())
		.flat_map(|value| value.split(','))
		.map(str::trim)
		.filter(|p| {
			!p.is_empty()
				&& !p.eq_ignore_ascii_case("h2c")
				&& !p.eq_ignore_ascii_case("h2")
				&& !p.get(..6).is_some_and(|v| v.eq_ignore_ascii_case("http/2"))
		})
		.collect::<Vec<_>>();
	if protocols.is_empty() {
		return None;
	}
	HeaderValue::from_str(&protocols.join(", ")).ok()
}

fn is_websocket_upgrade_req(req: &Request) -> bool {
	req.method() == ::http::Method::GET
		&& get_upgrade_type(req.headers())
			.and_then(|v| {
				v.to_str().ok().map(|s| {
					s.split(',')
						.any(|p| p.trim().eq_ignore_ascii_case("websocket"))
				})
			})
			.unwrap_or(false)
}

fn get_upgrade_type(headers: &HeaderMap) -> Option<HeaderValue> {
	if let Some(con) = headers.typed_get::<headers::Connection>() {
		if con.contains(http::header::UPGRADE) {
			headers.get(http::header::UPGRADE).cloned()
		} else {
			None
		}
	} else {
		None
	}
}

// Normalize the Host header into the URI authority so the rest of the code doesn't need to care
// whether the client supplied Host or :authority.
fn normalize_uri(is_https: bool, req: &mut Request) -> Result<(), ProxyError> {
	debug!("request before normalization: {req:?}");
	let host = match req.headers_mut().entry(http::header::HOST) {
		http::header::Entry::Occupied(e) => {
			let (_, mut values) = e.remove_entry_mult();
			let host = values.next();
			// RFC 9112 §3.2: more than one Host field line is a 400.
			if values.next().is_some() {
				return Err(ProxyError::InvalidRequest);
			}
			host
		},
		http::header::Entry::Vacant(_) => None,
	};
	if req.uri().authority().is_none()
		&& let Some(host) = host
	{
		let mut parts = std::mem::take(req.uri_mut()).into_parts();
		// TODO(https://github.com/hyperium/http/pull/811) actually make this shared
		let host = Authority::try_from(host.as_bytes()).map_err(|_| ProxyError::InvalidRequest)?;

		parts.authority = Some(host);
		if parts.path_and_query.is_some() && parts.scheme.is_none() {
			// TODO: or always do this?
			if is_https {
				parts.scheme = Some(Scheme::HTTPS);
			} else {
				parts.scheme = Some(Scheme::HTTP);
			}
		}
		*req.uri_mut() = Uri::from_parts(parts).map_err(|e| ProxyError::Processing(e.into()))?
	}
	debug!("request after normalization: {req:?}");
	Ok(())
}

/// Record the normalized HTTP request hostname in the destination CEL context.
fn set_destination_hostname(req: &mut Request) {
	let hostname = req
		.uri()
		.authority()
		.map(|authority| authority.host())
		.and_then(normalize_hostname);
	if let Some(destination) = req.extensions_mut().get_mut::<cel::DestinationContext>() {
		destination.hostname = hostname;
	}
}

fn normalize_hostname(hostname: &str) -> Option<Strng> {
	let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
	if hostname.is_empty() {
		None
	} else if hostname.bytes().any(|b| b.is_ascii_uppercase()) {
		Some(strng::new(hostname.to_ascii_lowercase()))
	} else {
		Some(strng::new(hostname))
	}
}

#[cfg(test)]
mod destination_context_tests {
	use super::*;

	#[test]
	fn http_host_populates_normalized_destination_hostname() {
		let mut req = ::http::Request::builder()
			.version(::http::Version::HTTP_11)
			.uri("/v1/models")
			.header(::http::header::HOST, "API.Example.com.:8443")
			.body(http::Body::empty())
			.unwrap();
		req.extensions_mut().insert(cel::DestinationContext {
			address: "192.0.2.1".parse().unwrap(),
			port: 443,
			hostname: None,
		});

		normalize_uri(false, &mut req).unwrap();
		set_destination_hostname(&mut req);

		assert_eq!(
			req.uri().authority().map(|authority| authority.as_str()),
			Some("API.Example.com.:8443")
		);
		assert_eq!(
			req
				.extensions()
				.get::<cel::DestinationContext>()
				.and_then(|destination| destination.hostname.as_deref()),
			Some("api.example.com")
		);
	}

	#[test]
	fn normalize_uri_scheme_controls_default_dynamic_port() {
		for (is_https, expected_scheme, expected_port) in
			[(false, Scheme::HTTP, 80), (true, Scheme::HTTPS, 443)]
		{
			let mut req = ::http::Request::builder()
				.version(::http::Version::HTTP_11)
				.uri("/plain")
				.header(::http::header::HOST, "example.internal")
				.body(http::Body::empty())
				.unwrap();
			normalize_uri(is_https, &mut req).unwrap();
			assert_eq!(req.uri().scheme(), Some(&expected_scheme));
			assert_eq!(
				target_from_request(&req).unwrap(),
				Target::from(("example.internal", expected_port))
			);
		}
	}
}

fn apply_auto_hostname(req: &mut Request, target: &Target) -> Result<(), ProxyError> {
	let Some(auto) = req.extensions().get::<filters::AutoHostname>() else {
		return Ok(());
	};
	let ext_host = auto.target.as_ref().cloned();
	let backend_host = if let Target::Hostname(h, _) = target {
		Some(h)
	} else {
		None
	};
	let Some(host) = ext_host.as_ref().or(backend_host) else {
		return Ok(());
	};

	http::modify_req_uri(req, |uri| {
		uri.authority = Some(Authority::from_str(host)?);
		Ok(())
	})
	.map_err(ProxyError::Processing)
}

fn apply_internal_path(req: &mut Request, internal: &InternalBackend) -> Result<(), anyhow::Error> {
	let InternalBackend::Path(target) = internal else {
		return Ok(());
	};
	let target = if target.starts_with('/') {
		target.to_string()
	} else {
		format!("/{target}")
	};

	let query = req.uri().query().map(str::to_string);
	http::modify_req_uri(req, |uri| {
		uri.path_and_query = Some(match query.as_deref() {
			Some(query) => format!("{target}?{query}").parse()?,
			None => target.parse()?,
		});
		Ok(())
	})
}

pub struct BackendCall {
	static_target: bool,
	pub target: Target,
	pub span_target: Option<Target>,
	pub http_version_override: Option<::http::Version>,
	pub transport_override: Option<(InboundProtocol, Vec<Identity>)>,
	pub hbone_port: u16,
	connect_headers: Vec<(HeaderName, HeaderValue)>,
	advanced_routing: Option<Box<BackendCallAdvancedRouting>>,
	pub backend_policies: Arc<BackendPolicies>,
	tunnel_proxy: Option<Box<BackendCall>>,
}

impl BackendCall {
	pub fn new(target: Target, backend_policies: BackendPolicies) -> Self {
		Self::from_shared(target, Arc::new(backend_policies))
	}

	pub fn from_shared(target: Target, backend_policies: Arc<BackendPolicies>) -> Self {
		let span_target = match &target {
			Target::Hostname(..) => Some(target.clone()),
			Target::Address(_) | Target::UnixSocket(_) => None,
		};
		Self {
			static_target: true,
			target,
			span_target,
			http_version_override: None,
			transport_override: None,
			hbone_port: agent_hbone::DEFAULT_HBONE_PORT,
			connect_headers: vec![],
			advanced_routing: None,
			backend_policies,
			tunnel_proxy: None,
		}
	}

	pub(super) fn set_tunnel_proxy(&mut self, call: BackendCall) {
		self.tunnel_proxy = Some(Box::new(call));
	}

	pub(crate) fn network_gateway(&self) -> Option<&(GatewayAddress, Vec<Identity>)> {
		self
			.advanced_routing
			.as_ref()
			.and_then(|routing| routing.network_gateway.as_ref())
	}

	pub(crate) fn waypoint(&self) -> Option<&WaypointTarget> {
		self
			.advanced_routing
			.as_ref()
			.and_then(|routing| routing.waypoint.as_ref())
	}
}

struct BackendCallAdvancedRouting {
	/// For double hbone: (gateway_address, gateway_identities)
	network_gateway: Option<(GatewayAddress, Vec<Identity>)>,
	/// For ingress waypoint routing.
	waypoint: Option<WaypointTarget>,
}

impl BackendCallAdvancedRouting {
	fn new(
		network_gateway: Option<(GatewayAddress, Vec<Identity>)>,
		waypoint: Option<WaypointTarget>,
	) -> Option<Box<Self>> {
		if network_gateway.is_none() && waypoint.is_none() {
			None
		} else {
			Some(Box::new(Self {
				network_gateway,
				waypoint,
			}))
		}
	}
}

/// Information needed to route through a waypoint proxy.
pub struct WaypointTarget {
	/// The socket address of the waypoint (IP:hbone_port).
	pub address: SocketAddr,
	/// Destination service hostname used as the inner HBONE CONNECT authority.
	pub service_hostname: Strng,
	/// Identities for mTLS verification (service SANs).
	pub identities: Vec<Identity>,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceCallOverride {
	pub destination: Option<Target>,
	pub destination_passthrough: bool,
	pub inference_failed_open: bool,
	pub affinity_key: Option<u64>,
}

#[derive(Debug, Default)]
struct ResponsePolicies {
	timeout: Option<http::timeout::Policy>,
	route_response_header: ResponsePolicy<filters::HeaderModifier>,
	backend_response_header: ResponsePolicy<filters::HeaderModifier>,
	buffer: ResponsePolicy<Buffer>,
	transformation: ResponsePolicy<Transformation>,
	backend_transformation: ResponsePolicy<Transformation>,
	gateway_transformation: ResponsePolicy<Transformation>,
	response_headers: HeaderMap,
	// Headers from allowed rate-limit checks, skipped when a later check denies.
	rate_limit_headers: HeaderMap,
	ext_proc: Option<ExtProcRequest>,
	gateway_ext_proc: Option<ExtProcRequest>,
	// Applied after every response policy, see `ResponseCompressor::apply`.
	response_compressor: Option<http::compression::ResponseCompressor>,
	// Populated by the standard request-policy flow after conditional rate-limit policies are
	// evaluated. The later LLM path uses these selected policies and does not re-evaluate conditions.
	llm_request_policies: LLMRequestPolicies,
	a2a_type: a2a::RequestType,
}

impl ResponsePolicies {
	pub fn headers(&mut self) -> &mut HeaderMap {
		&mut self.response_headers
	}

	fn take_ext_proc_body_immediate_response(&self) -> Option<http::Response> {
		for ep in [&self.ext_proc, &self.gateway_ext_proc]
			.into_iter()
			.flatten()
		{
			if let Some(resp) = ep.take_body_immediate_response() {
				return Some(resp);
			}
		}
		None
	}

	#[allow(clippy::result_large_err)]
	pub async fn apply(
		&mut self,
		resp: &mut Response,
		l: &mut RequestLog,
		is_upstream_response: bool,
	) -> Result<(), ProxyError> {
		// A denying policy already supplied its own rate-limit headers. Otherwise,
		// include the allowed checks' headers even on direct responses. Apply these
		// before response policies so explicit header modifiers can still override them.
		if resp.extensions().get::<super::RateLimitDenied>().is_none() {
			merge_in_headers(Some(self.rate_limit_headers.clone()), resp.headers_mut());
		}

		let rh = &mut self.response_headers;

		self
			.route_response_header
			.apply("response header modifier", l, resp, rh)
			.await?;
		self
			.backend_response_header
			.apply("backend response header modifier", l, resp, rh)
			.await?;
		self.buffer.apply("buffer", l, resp, rh).await?;
		self
			.transformation
			.apply("transformation", l, resp, rh)
			.await?;
		self
			.backend_transformation
			.apply("backend transformation", l, resp, rh)
			.await?;
		self
			.gateway_transformation
			.apply("gateway transformation", l, resp, rh)
			.await?;

		// ext_proc is only intended to run on responses from upstream
		if is_upstream_response {
			if let Some(x) = self.ext_proc.as_mut() {
				x.mutate_response(resp, l.request_snapshot.as_deref())
					.assert_size::<{ EXT_PROC_RESPONSE_FUTURE_SIZE }>()
					.boxed()
					.await?;
				dtrace::snapshot!(Response, "ext proc", l, &resp);
			};
			if let Some(x) = self.gateway_ext_proc.as_mut() {
				x.mutate_response(resp, l.request_snapshot.as_deref())
					.assert_size::<{ EXT_PROC_RESPONSE_FUTURE_SIZE }>()
					.boxed()
					.await?;
				dtrace::snapshot!(Response, "gateway ext proc", l, &resp);
			}
		}

		if !self.response_headers.is_empty() {
			merge_in_headers(Some(self.response_headers.clone()), resp.headers_mut());
			dtrace::snapshot!(Response, "response headers", l, &resp);
		}

		Ok(())
	}
}

/// Marks a request sent by the gateway on its own behalf, which uses the callout proxy.
#[derive(Clone, Copy)]
struct Callout;

#[derive(Debug, Clone)]
pub struct PolicyClient {
	pub inputs: Arc<ProxyInputs>,
	context: Option<Arc<PolicyClientContext>>,
}

#[derive(Debug)]
struct PolicyClientContext {
	outbound: Option<OutboundCallLabels>,
	span_writer: SpanWriter,
	dtrace_scope: Option<String>,
	buffer_limit: Option<http::BufferLimit>,
}

impl PolicyClient {
	pub fn new(inputs: Arc<ProxyInputs>) -> PolicyClient {
		PolicyClient {
			inputs,
			context: None,
		}
	}

	pub fn with_parent(&self, req: &http::Request) -> PolicyClient {
		self.with_parent_extensions(req.extensions())
	}

	pub(crate) fn with_parent_extensions(&self, extensions: &::http::Extensions) -> PolicyClient {
		let span_writer = extensions.get::<SpanWriter>();
		let buffer_limit = extensions.get::<http::BufferLimit>();
		let context = self.context.as_deref();
		if span_writer.is_none() && buffer_limit.is_none() {
			return self.clone();
		}
		PolicyClient {
			inputs: self.inputs.clone(),
			context: Some(Arc::new(PolicyClientContext {
				outbound: self.outbound(),
				span_writer: span_writer
					.or_else(|| context.map(|c| &c.span_writer))
					.cloned()
					.unwrap_or_default(),
				dtrace_scope: context.and_then(|c| c.dtrace_scope.clone()),
				buffer_limit: buffer_limit.cloned(),
			})),
		}
	}

	pub(crate) fn copy_parent_buffer_limit<B>(&self, req: &mut ::http::Request<B>) {
		if let Some(limit) = self.context.as_ref().and_then(|c| c.buffer_limit.clone()) {
			req.extensions_mut().insert(limit);
		}
	}

	pub fn with_outbound(
		&self,
		kind: OutboundCallKind,
		subtype: OutboundCallSubtype,
	) -> PolicyClient {
		PolicyClient {
			inputs: self.inputs.clone(),
			context: Some(Arc::new(PolicyClientContext {
				outbound: Some(OutboundCallLabels { kind, subtype }),
				span_writer: self
					.context
					.as_ref()
					.map(|context| context.span_writer.clone())
					.unwrap_or_default(),
				dtrace_scope: None,
				buffer_limit: self.context.as_ref().and_then(|c| c.buffer_limit.clone()),
			})),
		}
	}

	pub(crate) fn with_dtrace_scope(&self, scope: impl Into<String>) -> PolicyClient {
		PolicyClient {
			inputs: self.inputs.clone(),
			context: Some(Arc::new(PolicyClientContext {
				outbound: self.outbound(),
				span_writer: self
					.context
					.as_ref()
					.map(|context| context.span_writer.clone())
					.unwrap_or_default(),
				dtrace_scope: Some(scope.into()),
				buffer_limit: self.context.as_ref().and_then(|c| c.buffer_limit.clone()),
			})),
		}
	}

	fn outbound(&self) -> Option<OutboundCallLabels> {
		self.context.as_ref().and_then(|context| context.outbound)
	}

	fn dtrace_scope(&self) -> Option<&str> {
		let labels = self.outbound()?;
		if let Some(scope) = self
			.context
			.as_ref()
			.and_then(|context| context.dtrace_scope.as_deref())
		{
			return Some(scope);
		}
		Some(match labels.kind {
			OutboundCallKind::Mirror => "mirror",
			OutboundCallKind::Primary => match labels.subtype {
				OutboundCallSubtype::Http => "http",
				OutboundCallSubtype::Llm => "llm",
				OutboundCallSubtype::Mcp => "mcp",
				_ => labels.subtype.as_str(),
			},
			OutboundCallKind::Policy => match labels.subtype {
				OutboundCallSubtype::ExtAuthz => "ext_authz",
				OutboundCallSubtype::ExtProc => "ext_proc",
				OutboundCallSubtype::Guardrail => "guardrail",
				OutboundCallSubtype::RateLimit => "rate_limit",
				OutboundCallSubtype::Oidc => "oidc",
				OutboundCallSubtype::Callout => "callout",
				_ => labels.subtype.as_str(),
			},
		})
	}

	fn record_outbound(&self, req: &mut Request) {
		let Some(labels) = self.outbound() else {
			return;
		};
		let writer = req.extensions().get::<SpanWriter>().cloned().or_else(|| {
			self
				.context
				.as_ref()
				.map(|context| context.span_writer.clone())
		});
		if let Some(writer) = writer {
			writer.record_outbound(req.extensions_mut(), labels);
		}
	}

	fn start_outbound_span(&self, req: &mut Request) -> Option<Box<SpanWriteOnDrop>> {
		let labels = self.outbound()?;
		let writer = req.extensions().get::<SpanWriter>().cloned().or_else(|| {
			self
				.context
				.as_ref()
				.map(|context| context.span_writer.clone())
		})?;
		if !writer.is_enabled() {
			return None;
		}
		let mut span = Box::new(writer.start_outbound(labels));
		span.add_attribute(KeyValue::new(
			"http.method",
			req.method().as_str().to_owned(),
		));
		if let Some(host) = req.uri().host() {
			span.add_attribute(KeyValue::new("http.host", host.to_owned()));
		}
		span.add_attribute(KeyValue::new(
			"http.path",
			http::get_path_and_query(req.uri()).to_owned(),
		));
		span.inject_context(req);
		Some(span)
	}

	pub(crate) fn start_grpc_span<T>(
		&self,
		req: &mut tonic::Request<T>,
		backend_ref: &SimpleBackendReference,
		path: &'static str,
	) -> Option<Box<SpanWriteOnDrop>> {
		let labels = self.outbound()?;
		let writer = req.extensions().get::<SpanWriter>().cloned().or_else(|| {
			self
				.context
				.as_ref()
				.map(|context| context.span_writer.clone())
		})?;
		if !writer.is_enabled() {
			return None;
		}
		let mut span = Box::new(writer.start_outbound(labels));
		span.add_attribute(KeyValue::new("http.method", "POST"));
		if let Ok(backend) = resolve_simple_backend(backend_ref, self.inputs.as_ref()) {
			let hostport = backend.backend.hostport();
			if let Ok(authority) = Authority::try_from(hostport.as_str()) {
				span.add_attribute(KeyValue::new("http.host", authority.host().to_owned()));
			}
		}
		span.add_attribute(KeyValue::new("http.path", path));
		span.inject_grpc_context(req);
		Some(span)
	}

	fn finish_outbound_span(
		span: Option<&mut SpanWriteOnDrop>,
		result: &Result<Response, ProxyError>,
	) {
		let Some(span) = span else {
			return;
		};
		match result {
			Ok(response) => span.record_http_client_status(response.status()),
			Err(error) => span.set_error(error.as_reason().to_string(), error.to_string()),
		}
	}

	fn observe_outbound(&self, start: std::time::Instant) {
		if let Some(labels) = self.outbound() {
			self
				.inputs
				.metrics
				.upstream_call_duration
				.get_or_create(&labels)
				.observe(start.elapsed().as_secs_f64());
		}
	}

	pub(crate) async fn call_reference_with_policies_untraced(
		&self,
		mut req: Request,
		backend_ref: &SimpleBackendReference,
		policies: &[BackendTrafficPolicy],
	) -> Result<Response, ProxyError> {
		let start = std::time::Instant::now();
		let (backend, pols) = self.prepare_reference_call(&mut req, backend_ref, policies)?;
		let res = self.internal_call_with_policies(req, backend, pols).await;
		self.observe_outbound(start);
		res
	}

	fn prepare_reference_call(
		&self,
		req: &mut Request,
		backend_ref: &SimpleBackendReference,
		policies: &[BackendTrafficPolicy],
	) -> Result<(Backend, BackendPolicies), ProxyError> {
		let backend = resolve_simple_backend(backend_ref, self.inputs.as_ref())?;
		trace!("resolved {:?} to {:?}", backend_ref, &backend);

		http::modify_req_uri(req, |uri| {
			if uri.authority.is_none() {
				// If host is not set, set it to the backend
				uri.authority = Some(Authority::try_from(backend.backend.hostport())?);
			}
			if uri.scheme.is_none() {
				// Default to HTTP, if the policy is TLS it will get set correctly later
				uri.scheme = Some(Scheme::HTTP);
			}
			Ok(())
		})
		.map_err(ProxyError::Processing)?;

		let backend = BackendWithPolicies::from(backend);
		let pols = get_backend_policies(&self.inputs, &backend, policies, None);
		Ok((backend.backend, pols))
	}

	pub fn call_reference_with_policies<'a>(
		&'a self,
		mut req: Request,
		backend_ref: &'a SimpleBackendReference,
		policies: &'a [BackendTrafficPolicy],
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + 'a>> {
		Box::pin(async move {
			let start = std::time::Instant::now();
			let (backend, pols) = match self.prepare_reference_call(&mut req, backend_ref, policies) {
				Ok(prepared) => prepared,
				Err(error) => {
					let mut span = self.start_outbound_span(&mut req);
					let result = Err(error);
					Self::finish_outbound_span(span.as_deref_mut(), &result);
					return result;
				},
			};
			let mut span = self.start_outbound_span(&mut req);
			let result = self.internal_call_with_policies(req, backend, pols).await;
			self.observe_outbound(start);
			Self::finish_outbound_span(span.as_deref_mut(), &result);
			result
		})
	}

	pub fn call_reference<'a>(
		&'a self,
		req: Request,
		backend_ref: &'a SimpleBackendReference,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + 'a>> {
		self.call_reference_with_policies(req, backend_ref, &[])
	}

	pub fn call(
		&self,
		mut req: Request,
		backend: SimpleBackendWithPolicies,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + '_>> {
		Box::pin(async move {
			let start = std::time::Instant::now();
			let backend = BackendWithPolicies::from(backend);
			let pols = get_backend_policies(&self.inputs, &backend, &[], None);
			let mut span = self.start_outbound_span(&mut req);
			let result = self
				.internal_call_with_policies(req, backend.backend, pols)
				.await;
			self.observe_outbound(start);
			Self::finish_outbound_span(span.as_deref_mut(), &result);
			result
		})
	}

	pub(crate) async fn call_with_explicit_policies_untraced(
		&self,
		req: Request,
		backend: &SimpleBackend,
		policies: BackendPolicies,
	) -> Result<Response, ProxyError> {
		let start = std::time::Instant::now();
		let backend = Backend::from(backend.clone());
		let res = self
			.internal_call_with_policies(req, backend, policies)
			.await;
		self.observe_outbound(start);
		res
	}

	pub fn call_with_explicit_policies_list(
		&self,
		mut req: Request,
		backend: Backend,
		policies: Vec<BackendTrafficPolicy>,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + '_>> {
		Box::pin(async move {
			let start = std::time::Instant::now();
			let pols = self
				.inputs
				.stores
				.read_binds()
				.inline_backend_policies(&policies);
			let mut span = self.start_outbound_span(&mut req);
			let result = self.internal_call_with_policies(req, backend, pols).await;
			self.observe_outbound(start);
			Self::finish_outbound_span(span.as_deref_mut(), &result);
			result
		})
	}

	fn internal_call_with_policies<'a>(
		&'a self,
		mut req: Request,
		backend: Backend,
		pols: BackendPolicies,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + '_>> {
		// Preserve caller timeouts; backend policies can override this fallback.
		req
			.extensions_mut()
			.get_or_insert(BackendRequestTimeout(Duration::from_secs(10)));
		self.record_outbound(&mut req);
		if !matches!(
			self.outbound(),
			Some(OutboundCallLabels {
				kind: OutboundCallKind::Primary | OutboundCallKind::Mirror,
				..
			})
		) {
			req.extensions_mut().insert(Callout);
		}
		let mut req = Some(req);
		Box::pin(async move {
			let mut response_policies = Default::default();
			let mut substrate_state = None;
			let mut attempted_providers = Vec::new();
			let call = Box::pin(
				make_backend_call(
					self.inputs.clone(),
					Arc::new(LLMRequestPolicies::default()),
					&backend,
					pols.into(),
					None,
					MustSnapshot::new(&mut req),
					// Here we don't have a log to pass. MCP and LLM flows expect there to always be a log.
					// As such, we ensure we ONLY call this with Simple backend type which cannot be MCP/LLM
					None,
					&mut response_policies,
					&mut substrate_state,
					&mut attempted_providers,
					false,
				)
				.assert_size::<{ MAKE_BACKEND_CALL_FUTURE_SIZE }>(),
			);
			dtrace::scope_future(self.dtrace_scope(), call).await
		})
	}

	pub fn simple_call(
		&self,
		mut req: Request,
	) -> Pin<Box<dyn Future<Output = Result<Response, ProxyError>> + Send + '_>> {
		req
			.extensions_mut()
			.get_or_insert(BackendRequestTimeout(Duration::from_secs(10)));
		self.record_outbound(&mut req);
		Box::pin(async move {
			let start = std::time::Instant::now();
			let mut span = self.start_outbound_span(&mut req);
			let call = Box::pin(self.inputs.upstream.simple_call(req));
			let result = dtrace::scope_future(self.dtrace_scope(), call).await;
			self.observe_outbound(start);
			Self::finish_outbound_span(span.as_deref_mut(), &result);
			result
		})
	}
}

impl agent_policy::BackendReferenceClient<SimpleBackendReference, BackendTrafficPolicy>
	for PolicyClient
{
	type Error = ProxyError;

	fn with_policy_call(&self, call: OutboundCallSubtype) -> Self {
		self.with_outbound(OutboundCallKind::Policy, call)
	}

	async fn call_reference_with_policies(
		&self,
		req: Request,
		backend_ref: &SimpleBackendReference,
		policies: &[BackendTrafficPolicy],
	) -> Result<Response, Self::Error> {
		self
			.call_reference_with_policies(req, backend_ref, policies)
			.await
	}
}

trait OptLogger {
	fn add<F>(&mut self, f: F)
	where
		F: FnOnce(&mut RequestLog);
}

impl OptLogger for Option<&mut RequestLog> {
	fn add<F>(&mut self, f: F)
	where
		F: FnOnce(&mut RequestLog),
	{
		if let Some(log) = self.as_mut() {
			f(log)
		}
	}
}

#[cfg(test)]
mod route_chain_tests {
	use agent_core::strng;

	use super::*;
	use crate::test_helpers::proxymock;

	fn route(name: &str, path: &str, target: RouteBackendTarget) -> Route {
		Route {
			key: strng::new(name),
			service_key: None,
			service_port: 0,
			name: RouteName {
				name: strng::new(name),
				namespace: strng::EMPTY,
				rule_name: None,
				kind: Some(strng::literal!("HTTPRoute")),
			},
			hostnames: Vec::new(),
			matches: vec![RouteMatch {
				headers: Vec::new(),
				path: PathMatch::PathPrefix(strng::new(path)),
				method: None,
				query: Vec::new(),
			}],
			backends: vec![RouteBackendReference {
				weight: 1,
				target,
				inline_policies: Vec::new(),
			}],
			llm_router: None,
			inline_policies: Vec::new(),
		}
	}

	fn route_without_backends(name: &str, path: &str) -> Route {
		Route {
			key: strng::new(name),
			service_key: None,
			service_port: 0,
			name: RouteName {
				name: strng::new(name),
				namespace: strng::EMPTY,
				rule_name: None,
				kind: Some(strng::literal!("HTTPRoute")),
			},
			hostnames: Vec::new(),
			matches: vec![RouteMatch {
				headers: Vec::new(),
				path: PathMatch::PathPrefix(strng::new(path)),
				method: None,
				query: Vec::new(),
			}],
			backends: Vec::new(),
			llm_router: None,
			inline_policies: Vec::new(),
		}
	}

	fn request(path: &str) -> Request {
		::http::Request::builder()
			.uri(format!("http://example.com{path}"))
			.header(header::HOST, "example.com")
			.body(http::Body::empty())
			.unwrap()
	}

	fn bind() -> BindSnapshot {
		BindSnapshot {
			bind: Arc::new(Bind {
				key: proxymock::BIND_KEY,
				address: "127.0.0.1:0".parse().unwrap(),
				protocol: BindProtocol::http,
				tunnel_protocol: Default::default(),
				mode: Default::default(),
			}),
			listeners: Arc::new(ListenerSet::from_list([Listener {
				key: proxymock::LISTENER_KEY,
				name: Default::default(),
				hostname: Default::default(),
				protocol: ListenerProtocol::HTTP,
				..Default::default()
			}])),
		}
	}

	#[test]
	fn select_route_chain_follows_delegated_routes() {
		let backend: SocketAddr = "127.0.0.1:8080".parse().unwrap();
		let child = route(
			"child",
			"/",
			BackendReference::Backend(strng::format!("/{}", backend)).into(),
		);
		let parent = route(
			"parent",
			"/foo",
			RouteBackendTarget::RouteGroup(child.key.clone()),
		);
		let bind = bind();
		let listener = bind.listeners.get_exactly_one().unwrap();
		let proxy = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_backend(backend)
			.with_bind(bind)
			.with_route(parent)
			.with_route_group(child.key.clone(), vec![child.clone()]);

		let selected = select_route_chain(
			proxy.inputs().as_ref(),
			listener_address(),
			&listener,
			&request("/foo"),
		)
		.expect("delegated route should resolve");

		assert_eq!(selected.routes.len(), 2);
		assert_eq!(selected.routes[0].name.name.as_str(), "parent");
		assert_eq!(selected.routes[1].name.name.as_str(), "child");
		match &selected.path_match {
			PathMatch::PathPrefix(prefix) => assert_eq!(prefix.as_str(), "/"),
			other => panic!("expected delegated path prefix match, got {other:?}"),
		}
		match selected.backend.unwrap().target {
			RouteBackendTarget::Backend(name) => assert_eq!(name.as_str(), format!("/{}", backend)),
			other => panic!("expected backend target, got {other:?}"),
		}
	}

	#[test]
	fn select_route_chain_rejects_cycles() {
		let parent = route(
			"parent",
			"/",
			RouteBackendTarget::RouteGroup(strng::literal!("child")),
		);
		let child = route(
			"child",
			"/",
			RouteBackendTarget::RouteGroup(strng::literal!("parent")),
		);
		let bind = bind();
		let listener = bind.listeners.get_exactly_one().unwrap();
		let proxy = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_bind(bind)
			.with_route(parent.clone())
			.with_route(child.clone())
			.with_route_group(strng::literal!("child"), vec![child])
			.with_route_group(strng::literal!("parent"), vec![parent]);

		let err = select_route_chain(
			proxy.inputs().as_ref(),
			listener_address(),
			&listener,
			&request("/"),
		)
		.expect_err("cycle should fail");
		assert!(matches!(err, ProxyError::RouteCycleDetected));
	}

	#[test]
	fn select_route_chain_allows_backendless_terminal_route() {
		let bind = bind();
		let listener = bind.listeners.get_exactly_one().unwrap();
		let proxy = proxymock::setup_proxy_test("{}")
			.unwrap()
			.with_bind(bind)
			.with_route(route_without_backends("direct", "/"));

		let selected = select_route_chain(
			proxy.inputs().as_ref(),
			listener_address(),
			&listener,
			&request("/"),
		)
		.expect("backendless route should still resolve");

		assert_eq!(selected.routes.len(), 1);
		assert!(selected.backend.is_none());
		match &selected.path_match {
			PathMatch::PathPrefix(prefix) => assert_eq!(prefix.as_str(), "/"),
			other => panic!("expected path prefix match, got {other:?}"),
		}
	}

	fn listener_address() -> SocketAddr {
		"127.0.0.1:80".parse().unwrap()
	}
}

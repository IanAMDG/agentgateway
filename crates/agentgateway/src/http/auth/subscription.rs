use ::http::{HeaderName, HeaderValue};
use agent_core::strng::{self, Strng};
use agent_llm::CredentialBillingMode;

use super::{
	AppliedBackendAuthLocation, AuthorizationLocation, BackendAuthError,
	DEFAULT_AUTHORIZATION_LOCATION,
};
use crate::http::Request;
use crate::http::ext_authz::ExtAuthzInjectedHeaders;
use crate::proxy::ProxyError;
use crate::*;

pub const DEFAULT_UPSTREAM_AUTH_HEADER_STR: &str = "x-upstream-authorization";
pub const DEFAULT_GATEWAY_KEY_HEADER_STR: &str = "x-gateway-key";
pub const DEFAULT_CREDENTIAL_MODE_HEADER_STR: &str = "x-gateway-credential-mode";
pub const DEFAULT_SEAT_ID_HEADER_STR: &str = "x-gateway-seat-id";

/// Request extension recording which billing mode and optional pool seat served the attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedCredentialMode {
	pub mode: CredentialBillingMode,
	pub seat_id: Option<Strng>,
}

/// Forward a caller-supplied or ext_authz-injected OAuth subscription token upstream while
/// stripping gateway credentials and classifying the attempt as seat-backed usage.
#[apply(schema!)]
pub struct SubscriptionPassthroughAuth {
	/// Inbound header carrying the upstream subscription token (`x-upstream-authorization` by default).
	#[serde(default = "default_source_header", with = "http_serde::header_name")]
	#[cfg_attr(feature = "schema", schemars(with = "String"))]
	pub source_header: HeaderName,
	/// Where to place the extracted subscription token on the upstream request (`Authorization: Bearer` by default).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub target_location: Option<AuthorizationLocation>,
	/// Whether to strip `source_header` before forwarding upstream when distinct from `target_location`.
	#[serde(default = "default_true")]
	pub strip_source_header: bool,
	/// Gateway credential headers stripped before upstream dispatch (`x-gateway-key` by default).
	#[serde(default = "default_strip_gateway_headers")]
	#[serde_as(as = "Vec<crate::serdes::SerAsStr>")]
	#[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
	pub strip_gateway_headers: Vec<HeaderName>,
	/// Optional fail-closed token prefix (e.g. `sk-ant-oat` for Anthropic OAuth subscription tokens).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub required_prefix: Option<String>,
	/// Companion headers preserved across passthrough (for example `chatgpt-account-id`).
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	#[serde_as(as = "Vec<crate::serdes::SerAsStr>")]
	#[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
	pub passthrough_headers: Vec<HeaderName>,
	/// Fail closed with `401` when no valid subscription credential is present (`true` by default).
	#[serde(default = "default_true")]
	pub require_credential: bool,
	/// Internal header optionally set by `ext_authz` to promote billing mode to `seat_pool`.
	#[serde(
		default = "default_pool_mode_header",
		with = "http_serde::option::header_name"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub pool_mode_header: Option<HeaderName>,
	/// Internal header optionally set by `ext_authz` naming the allocated seat identifier.
	#[serde(
		default = "default_seat_id_header",
		with = "http_serde::option::header_name"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub seat_id_header: Option<HeaderName>,
}

impl Default for SubscriptionPassthroughAuth {
	fn default() -> Self {
		Self {
			source_header: default_source_header(),
			target_location: None,
			strip_source_header: true,
			strip_gateway_headers: default_strip_gateway_headers(),
			required_prefix: None,
			passthrough_headers: Vec::new(),
			require_credential: true,
			pool_mode_header: default_pool_mode_header(),
			seat_id_header: default_seat_id_header(),
		}
	}
}

impl SubscriptionPassthroughAuth {
	/// Rejects contradictory or overlapping header/prefix settings at config load.
	pub fn validate(&self) -> anyhow::Result<()> {
		if let Some(prefix) = &self.required_prefix {
			if prefix.trim().is_empty() {
				anyhow::bail!(
					"subscriptionPassthrough.requiredPrefix must not be empty or whitespace-only"
				);
			}
			if !self.require_credential {
				anyhow::bail!(
					"subscriptionPassthrough.requiredPrefix cannot be set when requireCredential is false"
				);
			}
		}
		if self.pool_mode_header.as_ref() == Some(&self.source_header) {
			anyhow::bail!(
				"subscriptionPassthrough.poolModeHeader ({}) must not match sourceHeader",
				self.source_header
			);
		}
		if self.seat_id_header.as_ref() == Some(&self.source_header) {
			anyhow::bail!(
				"subscriptionPassthrough.seatIdHeader ({}) must not match sourceHeader",
				self.source_header
			);
		}
		if let (Some(pool_mode), Some(seat_id)) = (&self.pool_mode_header, &self.seat_id_header)
			&& pool_mode == seat_id
		{
			anyhow::bail!(
				"subscriptionPassthrough.poolModeHeader and seatIdHeader must not be identical ({pool_mode})"
			);
		}
		if self.strip_gateway_headers.contains(&self.source_header) {
			anyhow::bail!(
				"subscriptionPassthrough.stripGatewayHeaders must not include sourceHeader ({})",
				self.source_header
			);
		}
		for header in &self.passthrough_headers {
			if *header == ::http::header::AUTHORIZATION
				|| *header == self.source_header
				|| self.strip_gateway_headers.contains(header)
				|| self.pool_mode_header.as_ref() == Some(header)
				|| self.seat_id_header.as_ref() == Some(header)
			{
				anyhow::bail!(
					"subscriptionPassthrough.passthroughHeaders must not overlap authorization, sourceHeader, stripGatewayHeaders, poolModeHeader, or seatIdHeader ({header})"
				);
			}
		}
		Ok(())
	}
}

/// Returns `true` when `ext_authz` signaled that the seat pool is exhausted for this request.
pub fn is_pool_exhausted(req: &Request, cfg: &SubscriptionPassthroughAuth) -> bool {
	let Some(header_name) = cfg.pool_mode_header.as_ref() else {
		return false;
	};
	let Some(injected) = req.extensions().get::<ExtAuthzInjectedHeaders>() else {
		return false;
	};
	injected
		.get(header_name)
		.and_then(|hv| hv.to_str().ok())
		.is_some_and(|v| v.trim().eq_ignore_ascii_case("pool_exhausted"))
}

fn default_source_header() -> HeaderName {
	HeaderName::from_static(DEFAULT_UPSTREAM_AUTH_HEADER_STR)
}

fn default_true() -> bool {
	true
}

fn default_strip_gateway_headers() -> Vec<HeaderName> {
	vec![HeaderName::from_static(DEFAULT_GATEWAY_KEY_HEADER_STR)]
}

fn default_pool_mode_header() -> Option<HeaderName> {
	Some(HeaderName::from_static(DEFAULT_CREDENTIAL_MODE_HEADER_STR))
}

fn default_seat_id_header() -> Option<HeaderName> {
	Some(HeaderName::from_static(DEFAULT_SEAT_ID_HEADER_STR))
}

pub(super) fn apply_subscription_passthrough(
	cfg: &SubscriptionPassthroughAuth,
	req: &mut Request,
) -> Result<(), ProxyError> {
	let target = cfg
		.target_location
		.as_ref()
		.unwrap_or(&DEFAULT_AUTHORIZATION_LOCATION);

	let injected = req.extensions().get::<ExtAuthzInjectedHeaders>().cloned();
	if let Some(name) = cfg.pool_mode_header.as_ref() {
		req.headers_mut().remove(name);
	}
	if let Some(name) = cfg.seat_id_header.as_ref() {
		req.headers_mut().remove(name);
	}
	let mode_header_value = cfg
		.pool_mode_header
		.as_ref()
		.and_then(|name| injected.as_ref()?.get(name))
		.and_then(|hv| hv.to_str().ok().map(str::to_owned));
	let seat_id = cfg
		.seat_id_header
		.as_ref()
		.and_then(|name| injected.as_ref()?.get(name))
		.and_then(|hv| {
			hv.to_str()
				.ok()
				.map(str::trim)
				.filter(|s| !s.is_empty())
				.map(strng::new)
		});

	let mode = match mode_header_value
		.as_deref()
		.and_then(CredentialBillingMode::from_header_value)
	{
		Some(CredentialBillingMode::SeatPool) => CredentialBillingMode::SeatPool,
		_ => CredentialBillingMode::SeatPassthrough,
	};

	let req_credential = if cfg.strip_source_header {
		req.headers_mut().remove(&cfg.source_header)
	} else {
		req.headers().get(&cfg.source_header).cloned()
	};
	let raw_credential = injected
		.as_ref()
		.and_then(|map| map.get(&cfg.source_header).cloned())
		.or(req_credential);

	for header_name in &cfg.strip_gateway_headers {
		if *header_name != cfg.source_header {
			req.headers_mut().remove(header_name);
		}
	}

	let Some(raw_credential) = raw_credential else {
		if cfg.require_credential {
			return Err(ProxyError::BackendAuthenticationFailed(
				BackendAuthError::subscription_credential(anyhow::anyhow!(
					"missing subscription credential in {}",
					cfg.source_header
				)),
			));
		}
		target.remove(req)?;
		return Ok(());
	};

	let token = parse_bearer_or_raw(&raw_credential, &cfg.source_header).map_err(|e| {
		ProxyError::BackendAuthenticationFailed(BackendAuthError::subscription_credential(e))
	})?;

	if let Some(required_prefix) = cfg.required_prefix.as_deref()
		&& !token.starts_with(required_prefix)
	{
		return Err(ProxyError::BackendAuthenticationFailed(
			BackendAuthError::subscription_credential(anyhow::anyhow!(
				"subscription token does not match required prefix"
			)),
		));
	}

	target.insert(req, &token)?;
	if matches!(
		target,
		AuthorizationLocation::Header { name, .. } if *name == ::http::header::AUTHORIZATION
	) {
		req
			.extensions_mut()
			.insert(AppliedBackendAuthLocation { explicit: true });
	}

	req
		.extensions_mut()
		.insert(AppliedCredentialMode { mode, seat_id });
	Ok(())
}

fn parse_bearer_or_raw(value: &HeaderValue, source_header: &HeaderName) -> anyhow::Result<String> {
	let raw = value
		.to_str()
		.map_err(|_| anyhow::anyhow!("subscription credential in {source_header} is not valid UTF-8"))?
		.trim();
	if raw.is_empty() {
		anyhow::bail!("empty subscription credential in {source_header}");
	}
	let token = if let Some(after_bearer) = super::strip_prefix_ascii_case_insensitive(raw, "bearer")
	{
		if after_bearer.is_empty() {
			anyhow::bail!("malformed bearer subscription credential in {source_header}");
		}
		if let Some(rest) = after_bearer.strip_prefix(' ') {
			let trimmed = rest.trim();
			if trimmed.is_empty() {
				anyhow::bail!("malformed bearer subscription credential in {source_header}");
			}
			trimmed
		} else if after_bearer.starts_with(char::is_whitespace) {
			anyhow::bail!("malformed bearer subscription credential in {source_header}");
		} else {
			raw
		}
	} else {
		raw
	};
	if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
		anyhow::bail!(
			"subscription credential in {source_header} contains invalid whitespace or control characters"
		);
	}
	Ok(token.to_owned())
}

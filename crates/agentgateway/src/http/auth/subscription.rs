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
	let mode_header_value = cfg
		.pool_mode_header
		.as_ref()
		.and_then(|name| {
			let value = req.headers_mut().remove(name);
			let trusted = injected.as_ref().is_some_and(|set| set.contains(name));
			trusted.then_some(value).flatten()
		})
		.and_then(|hv| hv.to_str().ok().map(str::to_owned));
	let seat_id = cfg
		.seat_id_header
		.as_ref()
		.and_then(|name| {
			let value = req.headers_mut().remove(name);
			let trusted = injected.as_ref().is_some_and(|set| set.contains(name));
			trusted.then_some(value).flatten()
		})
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

	let preserved_companions: Vec<(HeaderName, HeaderValue)> = cfg
		.passthrough_headers
		.iter()
		.filter_map(|name| req.headers().get(name).cloned().map(|v| (name.clone(), v)))
		.collect();

	let raw_credential = if cfg.strip_source_header {
		req.headers_mut().remove(&cfg.source_header)
	} else {
		req.headers().get(&cfg.source_header).cloned()
	};

	for header_name in &cfg.strip_gateway_headers {
		if *header_name != cfg.source_header {
			req.headers_mut().remove(header_name);
		}
	}

	let token = extract_bearer_or_raw(raw_credential.as_ref());
	match token {
		Some(token) if !token.is_empty() => {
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
		},
		_ if cfg.require_credential => {
			return Err(ProxyError::BackendAuthenticationFailed(
				BackendAuthError::subscription_credential(anyhow::anyhow!(
					"missing subscription credential in {}",
					cfg.source_header
				)),
			));
		},
		_ => {},
	}

	for (name, mut value) in preserved_companions {
		value.set_sensitive(true);
		req.headers_mut().insert(name, value);
	}

	req
		.extensions_mut()
		.insert(AppliedCredentialMode { mode, seat_id });
	Ok(())
}

fn extract_bearer_or_raw(value: Option<&HeaderValue>) -> Option<String> {
	let raw = value?.to_str().ok()?.trim();
	if raw.is_empty() {
		return None;
	}
	if let Some(rest) = super::strip_prefix_ascii_case_insensitive(raw, "bearer ") {
		let trimmed = rest.trim();
		return (!trimmed.is_empty()).then(|| trimmed.to_owned());
	}
	Some(raw.to_owned())
}

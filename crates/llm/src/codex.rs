use agent_core::strng;
use agent_core::strng::Strng;
use http::{HeaderMap, HeaderValue};

use crate::{ChatFormat, RouteType, apply};

pub const DEFAULT_HOST_STR: &str = "chatgpt.com";
pub const DEFAULT_HOST: Strng = strng::literal!(DEFAULT_HOST_STR);
pub const DEFAULT_BASE_PATH: &str = "/backend-api/codex";
pub const ACCOUNT_ID_HEADER_STR: &str = "chatgpt-account-id";

#[apply(schema!)]
#[derive(Default)]
#[cfg_attr(feature = "schema", schemars(rename = "CodexProvider"))]
pub struct Provider {
	/// Model ID to send to ChatGPT Codex, overriding the model in the client request.
	#[serde(default, rename = "model", skip_serializing_if = "Option::is_none")]
	pub model_override: Option<Strng>,
	/// Optional `chatgpt-account-id` header that always overwrites any caller-supplied value.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub account_id_override: Option<Strng>,
	/// Optional fallback `chatgpt-account-id` header sent when the caller did not supply one.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub default_account_id: Option<Strng>,
}

impl super::Provider for Provider {
	const NAME: Strng = strng::literal!("codex");
}

impl Provider {
	pub fn supported_formats_for_model() -> Vec<ChatFormat> {
		vec![ChatFormat::OpenAIResponses]
	}

	pub fn set_required_headers(
		headers: &mut HeaderMap,
		account_id_override: Option<&str>,
		default_account_id: Option<&str>,
	) {
		headers.remove("x-api-key");
		let insert_account_id = |headers: &mut HeaderMap, account_id: &str| {
			if let Ok(mut value) = HeaderValue::from_str(account_id) {
				value.set_sensitive(true);
				headers.insert(ACCOUNT_ID_HEADER_STR, value);
			}
		};
		if let Some(account_id) = account_id_override.map(str::trim).filter(|s| !s.is_empty()) {
			insert_account_id(headers, account_id);
		} else if !headers.contains_key(ACCOUNT_ID_HEADER_STR)
			&& let Some(account_id) = default_account_id.map(str::trim).filter(|s| !s.is_empty())
		{
			insert_account_id(headers, account_id);
		}
	}
}

pub fn path_suffix(route: RouteType) -> Option<&'static str> {
	match route {
		RouteType::Responses | RouteType::Realtime => Some("/responses"),
		_ => None,
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn account_id_override_overwrites_existing_header_and_keeps_api_key_stripped() {
		let mut headers = HeaderMap::new();
		headers.insert("x-api-key", HeaderValue::from_static("stale-api-key"));
		headers.insert("x-gateway-key", HeaderValue::from_static("gw-secret"));
		headers.insert(
			ACCOUNT_ID_HEADER_STR,
			HeaderValue::from_static("acct-caller"),
		);

		Provider::set_required_headers(&mut headers, Some("acct-override"), Some("acct-default"));

		assert!(!headers.contains_key("x-api-key"));
		assert!(headers.contains_key("x-gateway-key"));
		assert_eq!(headers[ACCOUNT_ID_HEADER_STR], "acct-override");
		assert!(headers[ACCOUNT_ID_HEADER_STR].is_sensitive());
	}

	#[test]
	fn default_account_id_applies_only_when_header_is_absent() {
		let mut absent = HeaderMap::new();
		Provider::set_required_headers(&mut absent, None, Some("acct-default"));
		assert_eq!(absent[ACCOUNT_ID_HEADER_STR], "acct-default");
		assert!(absent[ACCOUNT_ID_HEADER_STR].is_sensitive());

		let mut present = HeaderMap::new();
		present.insert(
			ACCOUNT_ID_HEADER_STR,
			HeaderValue::from_static("acct-caller"),
		);
		Provider::set_required_headers(&mut present, None, Some("acct-default"));
		assert_eq!(present[ACCOUNT_ID_HEADER_STR], "acct-caller");
	}

	#[test]
	fn path_suffix_allows_only_responses_and_realtime() {
		assert_eq!(path_suffix(RouteType::Responses), Some("/responses"));
		assert_eq!(path_suffix(RouteType::Realtime), Some("/responses"));
		assert_eq!(path_suffix(RouteType::Embeddings), None);
		assert_eq!(path_suffix(RouteType::Rerank), None);
		assert_eq!(path_suffix(RouteType::Completions), None);
		assert_eq!(path_suffix(RouteType::Messages), None);
	}
}

use agent_core::strng;
use agent_core::strng::Strng;
use http::{HeaderMap, HeaderValue};

use crate::{ChatFormat, RouteType, apply};

pub const DEFAULT_HOST_STR: &str = "chatgpt.com";
pub const DEFAULT_HOST: Strng = strng::literal!(DEFAULT_HOST_STR);
pub const DEFAULT_BASE_PATH: &str = "/backend-api/codex";
pub const ACCOUNT_ID_HEADER_STR: &str = "chatgpt-account-id";

#[apply(schema!)]
#[cfg_attr(feature = "schema", schemars(rename = "CodexProvider"))]
pub struct Provider {
	/// Model ID to send to ChatGPT Codex, overriding the model in the client request.
	#[serde(default, rename = "model", skip_serializing_if = "Option::is_none")]
	pub model_override: Option<Strng>,
	/// Optional fallback `chatgpt-account-id` header sent when the caller did not supply one.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub account_id_override: Option<Strng>,
}

impl super::Provider for Provider {
	const NAME: Strng = strng::literal!("codex");
}

impl Provider {
	pub fn supported_formats_for_model() -> Vec<ChatFormat> {
		vec![ChatFormat::OpenAIResponses]
	}

	pub fn set_required_headers(headers: &mut HeaderMap, account_id_override: Option<&str>) {
		headers.remove("x-api-key");
		headers.remove("x-gateway-key");
		if !headers.contains_key(ACCOUNT_ID_HEADER_STR)
			&& let Some(account_id) = account_id_override.map(str::trim).filter(|s| !s.is_empty())
			&& let Ok(mut value) = HeaderValue::from_str(account_id)
		{
			value.set_sensitive(true);
			headers.insert(ACCOUNT_ID_HEADER_STR, value);
		}
	}
}

pub fn path_suffix(route: RouteType) -> &'static str {
	match route {
		RouteType::Responses | RouteType::Realtime => "/responses",
		_ => "/responses",
	}
}

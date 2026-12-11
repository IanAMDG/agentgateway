//! Client-format error bodies for upstream error responses whose body is not in the shape the
//! provider's error translator expects (another JSON shape, not JSON, or empty).
//!
//! The upstream status code is the client's answer; the gateway only owes it an error body the
//! client's API can parse, carrying the upstream's message as well as it can be recovered.

use bytes::Bytes;
use serde_json::{Value, json};

use crate::{AIError, InputFormat};

/// Upper bound, in bytes, on an upstream error message copied into a client error body.
pub const MAX_UPSTREAM_ERROR_MESSAGE_BYTES: usize = 2048;

/// The error envelope a client API expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientErrorShape {
	/// `{"type":"error","error":{"type","message"}}`
	Anthropic,
	/// `{"error":{"message","type","param","code"}}`
	OpenAI,
	/// `{"error":{"code","message","status"}}`
	Google,
	/// `{"error":{"type","message","code"}}`
	Decisions,
	/// `{"detail":{"code","message"}}`
	SystemOne,
}

impl ClientErrorShape {
	/// The error shape for a client API, or `None` when the gateway forwards the upstream body as-is
	/// (opaque `Detect` traffic).
	pub fn for_input(input: InputFormat) -> Option<Self> {
		match input {
			InputFormat::Messages | InputFormat::CountTokens => Some(Self::Anthropic),
			InputFormat::Completions
			| InputFormat::Responses
			| InputFormat::Embeddings
			| InputFormat::Rerank
			| InputFormat::Realtime => Some(Self::OpenAI),
			InputFormat::Gemini | InputFormat::GeminiCountTokens => Some(Self::Google),
			InputFormat::Decisions => Some(Self::Decisions),
			InputFormat::SystemOne => Some(Self::SystemOne),
			InputFormat::Detect(_) => None,
		}
	}
}

/// Render an upstream error as the client's error envelope, keeping the upstream's message.
pub fn render(
	shape: ClientErrorShape,
	status: ::http::StatusCode,
	bytes: &[u8],
) -> Result<Bytes, AIError> {
	let message = upstream_error_message(bytes, status);
	let body = match shape {
		ClientErrorShape::Anthropic => json!({
			"type": "error",
			"error": {
				"type": anthropic_error_type(status),
				"message": message,
			},
		}),
		ClientErrorShape::OpenAI => json!({
			"error": {
				"message": message,
				"type": openai_error_type(status),
				"param": Value::Null,
				"code": Value::Null,
			},
		}),
		ClientErrorShape::Google => json!({
			"error": {
				"code": status.as_u16(),
				"message": message,
				"status": google_status(status),
			},
		}),
		ClientErrorShape::Decisions => json!({
			"error": {
				"type": anthropic_error_type(status),
				"message": message,
				"code": Value::Null,
			},
		}),
		ClientErrorShape::SystemOne => json!({
			"detail": {
				"code": Value::Null,
				"message": message,
			},
		}),
	};
	serde_json::to_vec(&body)
		.map(Bytes::from)
		.map_err(AIError::ResponseMarshal)
}

/// The most specific human-readable message in an upstream error body, bounded to
/// [`MAX_UPSTREAM_ERROR_MESSAGE_BYTES`].
///
/// Recognized JSON shapes, first match wins: `error.message`, `error` as a string, a top-level
/// `message`, FastAPI `detail` (a string, an object with `message`, or a list of `{"msg"}`), and
/// any of these as the first element of a JSON array. Any other body is returned as text; an
/// empty body becomes a description of the status.
pub fn upstream_error_message(bytes: &[u8], status: ::http::StatusCode) -> String {
	extract_error_message(bytes).unwrap_or_else(|| format!("upstream returned HTTP {status}"))
}

/// Like [`upstream_error_message`], for callers without the status: `None` for an empty body.
pub fn extract_error_message(bytes: &[u8]) -> Option<String> {
	let message = serde_json::from_slice::<Value>(bytes)
		.ok()
		.and_then(|value| json_error_message(&value))
		.unwrap_or_else(|| String::from_utf8_lossy(bytes).trim().to_string());
	(!message.is_empty()).then(|| truncate_message(message))
}

fn json_error_message(value: &Value) -> Option<String> {
	if let Some(first) = value.as_array().and_then(|items| items.first()) {
		return json_error_message(first);
	}
	let non_empty = |v: Option<&Value>| {
		v.and_then(Value::as_str)
			.map(str::trim)
			.filter(|s| !s.is_empty())
			.map(str::to_string)
	};
	let error = value.get("error");
	non_empty(error.and_then(|e| e.get("message")))
		.or_else(|| non_empty(error))
		.or_else(|| non_empty(value.get("message")))
		.or_else(|| {
			let detail = value.get("detail")?;
			non_empty(Some(detail))
				.or_else(|| non_empty(detail.get("message")))
				.or_else(|| {
					let messages: Vec<&str> = detail
						.as_array()?
						.iter()
						.filter_map(|item| item.get("msg").and_then(Value::as_str))
						.collect();
					(!messages.is_empty()).then(|| messages.join("; "))
				})
		})
}

fn truncate_message(mut message: String) -> String {
	if message.len() <= MAX_UPSTREAM_ERROR_MESSAGE_BYTES {
		return message;
	}
	let mut end = MAX_UPSTREAM_ERROR_MESSAGE_BYTES;
	while !message.is_char_boundary(end) {
		end -= 1;
	}
	message.truncate(end);
	message.push_str("...");
	message
}

fn anthropic_error_type(status: ::http::StatusCode) -> &'static str {
	match status.as_u16() {
		400 | 422 => "invalid_request_error",
		401 => "authentication_error",
		403 => "permission_error",
		404 => "not_found_error",
		413 => "request_too_large",
		429 => "rate_limit_error",
		529 => "overloaded_error",
		_ => "api_error",
	}
}

fn openai_error_type(status: ::http::StatusCode) -> &'static str {
	match status.as_u16() {
		401 | 403 => "authentication_error",
		429 => "rate_limit_error",
		s if s >= 500 => "server_error",
		_ => "invalid_request_error",
	}
}

fn google_status(status: ::http::StatusCode) -> &'static str {
	match status.as_u16() {
		400 | 422 => "INVALID_ARGUMENT",
		401 => "UNAUTHENTICATED",
		403 => "PERMISSION_DENIED",
		404 => "NOT_FOUND",
		409 => "ABORTED",
		429 => "RESOURCE_EXHAUSTED",
		499 => "CANCELLED",
		501 => "UNIMPLEMENTED",
		503 => "UNAVAILABLE",
		504 => "DEADLINE_EXCEEDED",
		s if s >= 500 => "INTERNAL",
		_ => "UNKNOWN",
	}
}

#[cfg(test)]
mod tests {
	use ::http::StatusCode;

	use super::*;

	#[test]
	fn message_is_recovered_from_common_error_shapes() {
		let cases: &[(&str, &str)] = &[
			(
				r#"{"detail":"Stream must be set to true"}"#,
				"Stream must be set to true",
			),
			(
				r#"{"error":{"message":"bad model","type":"x"}}"#,
				"bad model",
			),
			(r#"{"error":"quota exhausted"}"#, "quota exhausted"),
			(
				r#"{"message":"ValidationException: nope"}"#,
				"ValidationException: nope",
			),
			(r#"{"detail":{"message":"nested detail"}}"#, "nested detail"),
			(
				r#"{"detail":[{"loc":["body","x"],"msg":"field required"},{"msg":"too long"}]}"#,
				"field required; too long",
			),
			(
				r#"[{"error":{"code":400,"message":"google array"}}]"#,
				"google array",
			),
			("upstream exploded\n", "upstream exploded"),
			(r#"{"unrelated":true}"#, r#"{"unrelated":true}"#),
		];
		for (body, want) in cases {
			assert_eq!(
				upstream_error_message(body.as_bytes(), StatusCode::BAD_REQUEST),
				*want,
				"body: {body}"
			);
		}
	}

	#[test]
	fn empty_body_message_describes_the_status() {
		assert_eq!(
			upstream_error_message(b"", StatusCode::SERVICE_UNAVAILABLE),
			"upstream returned HTTP 503 Service Unavailable"
		);
		assert_eq!(
			upstream_error_message(b"  \n", StatusCode::BAD_REQUEST),
			"upstream returned HTTP 400 Bad Request"
		);
	}

	#[test]
	fn long_message_is_truncated_on_a_char_boundary() {
		let body = "é".repeat(MAX_UPSTREAM_ERROR_MESSAGE_BYTES);
		let message = upstream_error_message(body.as_bytes(), StatusCode::BAD_GATEWAY);
		assert!(message.ends_with("..."));
		assert!(message.len() <= MAX_UPSTREAM_ERROR_MESSAGE_BYTES + 3);
	}

	#[test]
	fn render_produces_each_client_envelope() {
		let body = br#"{"detail":"Stream must be set to true"}"#;
		let render_json = |shape| {
			serde_json::from_slice::<Value>(&render(shape, StatusCode::BAD_REQUEST, body).unwrap())
				.unwrap()
		};
		assert_eq!(
			render_json(ClientErrorShape::Anthropic),
			json!({"type":"error","error":{"type":"invalid_request_error","message":"Stream must be set to true"}})
		);
		assert_eq!(
			render_json(ClientErrorShape::OpenAI),
			json!({"error":{"message":"Stream must be set to true","type":"invalid_request_error","param":null,"code":null}})
		);
		assert_eq!(
			render_json(ClientErrorShape::Google),
			json!({"error":{"code":400,"message":"Stream must be set to true","status":"INVALID_ARGUMENT"}})
		);
		assert_eq!(
			render_json(ClientErrorShape::Decisions),
			json!({"error":{"type":"invalid_request_error","message":"Stream must be set to true","code":null}})
		);
		assert_eq!(
			render_json(ClientErrorShape::SystemOne),
			json!({"detail":{"code":null,"message":"Stream must be set to true"}})
		);
	}

	#[test]
	fn rendered_anthropic_error_parses_as_a_messages_error() {
		let bytes = render(
			ClientErrorShape::Anthropic,
			StatusCode::TOO_MANY_REQUESTS,
			b"",
		)
		.unwrap();
		let parsed =
			serde_json::from_slice::<crate::types::messages::typed::MessagesErrorResponse>(&bytes)
				.unwrap();
		assert_eq!(parsed.error.r#type, "rate_limit_error");
	}

	#[test]
	fn anthropic_passthrough_wraps_only_the_upstream_message() {
		let bytes = crate::conversion::messages::translate_anthropic_error(
			&Bytes::from_static(br#"{"detail":"Stream must be set to true"}"#),
			StatusCode::BAD_REQUEST,
		)
		.unwrap();
		let body = serde_json::from_slice::<Value>(&bytes).unwrap();
		assert_eq!(body["error"]["message"], "Stream must be set to true");
	}
}

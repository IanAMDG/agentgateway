use crate::http::filters::BackendRequestTimeout;
use crate::proxy::httpproxy::HttpsListener;
use crate::types::agent::SimpleBackendReference;
use crate::{apply, *};

#[apply(schema!)]
#[derive(Default)]
pub struct HTTP {
	/// HTTP version to use when connecting to the backend.
	#[serde(default, with = "http_serde::option::version")]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub version: Option<::http::Version>,
	/// Maximum time allowed for a backend HTTP request.
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		with = "serde_dur_option"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub request_timeout: Option<Duration>,
	/// Maximum time a connection to the backend may stay open. A connection past this duration is
	/// not reused for new requests; a fresh connection is established instead, while in-flight
	/// requests are not interrupted.
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		with = "serde_dur_option"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub max_connection_duration: Option<Duration>,
}

impl HTTP {
	/// The upstream HTTP version this request is pinned to regardless of the listener it arrived on.
	/// Both the request version and the backend TLS ALPN offer are derived from it, so they agree.
	///
	/// The backend policy wins, then the service port's protocol (`version_override`). Without
	/// either, a request carrying an HTTP/1.1 `Upgrade` (e.g. WebSocket) is pinned to HTTP/1.1,
	/// since HTTP/2 cannot carry it. `None` leaves the choice to ALPN.
	pub fn required_version(
		&self,
		req: &http::Request,
		version_override: Option<::http::Version>,
	) -> Option<::http::Version> {
		self
			.version
			.or(version_override)
			.or_else(|| http::is_http1_upgrade_request(req).then_some(::http::Version::HTTP_11))
	}

	pub fn apply(&self, req: &mut http::Request, version_override: Option<::http::Version>) {
		if let Some(timeout) = self.request_timeout {
			req.extensions_mut().insert(BackendRequestTimeout(timeout));
		};
		// Version override comes from a Service having a version specified. A policy is more specific
		// so we use the policy first.
		let set_version = match self.required_version(req, version_override) {
			Some(v) => Some(v),
			None => {
				// There are a few cases here...
				// In general, we cannot be assured that the downstream and the upstream protocol have anything
				// to do with each other. Typically, the downstream will ALPN negotiate up to HTTP/2, even
				// if the backend shouldn't do HTTP/2. So, if the listener terminated HTTPS, we never want to trust the downstream
				// protocol.
				// If they are plaintext, however, that means the client very intentionally sent HTTP/2, and we respect that.
				// Additionally, since gRPC is known to only work over HTTP/2, we special case that.
				if req.extensions().get::<HttpsListener>().is_some() {
					// Do not trust the downstream, use HTTP/1.1
					if http::is_grpc_content_type(req.headers()) {
						Some(::http::Version::HTTP_2)
					} else {
						Some(::http::Version::HTTP_11)
					}
				} else {
					None
				}
			},
		};
		match set_version {
			Some(::http::Version::HTTP_2) => {
				req.headers_mut().remove(http::header::TRANSFER_ENCODING);
				*req.version_mut() = ::http::Version::HTTP_2;
			},
			Some(::http::Version::HTTP_11) => {
				*req.version_mut() = ::http::Version::HTTP_11;
			},
			_ => {},
		};
	}
}

#[apply(schema_enum!)]
#[derive(Default)]
pub enum TunnelMode {
	/// Use CONNECT for TLS and non-HTTP transports, and absolute-form requests for plaintext HTTP.
	#[default]
	Auto,
	/// Use CONNECT for all transports, including plaintext HTTP.
	Connect,
}

#[apply(schema!)]
pub struct Tunnel {
	/// Proxy backend used to tunnel the connection.
	pub proxy: Arc<SimpleBackendReference>,
	/// How requests are sent through the proxy.
	#[serde(default)]
	pub mode: TunnelMode,
	/// Policies to connect to the proxy backend
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	#[serde(deserialize_with = "crate::types::local::de_from_local_backend_policy")]
	#[cfg_attr(
		feature = "schema",
		schemars(with = "Option<crate::types::local::SimpleLocalBackendPolicies>")
	)]
	pub policies: Vec<super::agent::BackendTrafficPolicy>,
}

#[apply(schema!)]
#[derive(Default, Hash, PartialEq, Eq)]
pub struct TCP {
	/// TCP keepalive settings for backend connections.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub keepalives: Option<super::agent::KeepaliveConfig>,
	/// Maximum time allowed to establish a backend TCP connection.
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		with = "crate::serdes::serde_dur_option"
	)]
	#[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
	pub connect_timeout: Option<Duration>,
}

#[cfg(test)]
mod tests {
	use ::http::{Method, Version, header};

	use super::HTTP;

	fn request(method: Method, upgrade: bool) -> crate::http::Request {
		let mut builder = ::http::Request::builder()
			.method(method)
			.uri("http://example.com/");
		if upgrade {
			builder = builder
				.header(header::CONNECTION, "Upgrade")
				.header(header::UPGRADE, "websocket");
		}
		builder.body(crate::http::Body::empty()).unwrap()
	}

	fn pinned(version: Option<Version>) -> HTTP {
		HTTP {
			version,
			..Default::default()
		}
	}

	#[test]
	fn upgrade_request_is_pinned_to_http1_when_nothing_is_configured() {
		let req = request(Method::GET, true);
		assert_eq!(
			HTTP::default().required_version(&req, None),
			Some(Version::HTTP_11)
		);
	}

	#[test]
	fn ordinary_request_leaves_version_to_alpn_when_nothing_is_configured() {
		let req = request(Method::GET, false);
		assert_eq!(HTTP::default().required_version(&req, None), None);
	}

	#[test]
	fn configured_version_wins_over_upgrade() {
		let req = request(Method::GET, true);
		assert_eq!(
			pinned(Some(Version::HTTP_2)).required_version(&req, None),
			Some(Version::HTTP_2)
		);
		assert_eq!(
			HTTP::default().required_version(&req, Some(Version::HTTP_2)),
			Some(Version::HTTP_2)
		);
	}

	#[test]
	fn connect_is_not_treated_as_an_upgrade() {
		let req = request(Method::CONNECT, true);
		assert_eq!(HTTP::default().required_version(&req, None), None);
	}

	#[test]
	fn apply_sends_upgrade_request_as_http1() {
		let mut req = request(Method::GET, true);
		*req.version_mut() = Version::HTTP_2;
		HTTP::default().apply(&mut req, None);
		assert_eq!(req.version(), Version::HTTP_11);
	}
}

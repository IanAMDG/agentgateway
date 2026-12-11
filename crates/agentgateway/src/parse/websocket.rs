use std::borrow::Cow;
use std::io::{Error, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use async_openai::types::realtime::{
	RealtimeClientEvent, RealtimeResponseUsage, RealtimeServerEvent, UserMessageContent,
};
use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;
use websocket_sans_io::{FrameInfo, Opcode, WebsocketFrameEncoder, WebsocketFrameEvent};

use crate::llm::policy::PromptGuard;
use crate::llm::{InputFormat, LLMInfo, LLMRequest, LLMResponse, TokenGapSummary};
use crate::proxy::httpproxy::PolicyClient;
use crate::telemetry::log::AsyncLog;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ResponseDoneEvent {
	/// The response resource.
	pub response: ResponseResource,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ResponseResource {
	/// Usage statistics for the response.
	pub usage: Option<RealtimeResponseUsage>,
}

#[derive(Debug, Deserialize)]
struct EventTypeEnvelope<'a> {
	#[serde(borrow, rename = "type")]
	event_type: Cow<'a, str>,
}

#[derive(Debug, Deserialize)]
struct ResponsesWsTerminalEvent {
	response: ResponsesWsResponse,
}

#[derive(Debug, Deserialize)]
struct ResponsesWsResponse {
	id: Option<String>,
	model: Option<String>,
	usage: Option<ResponsesWsUsage>,
}

#[derive(Debug, Deserialize)]
struct ResponsesWsUsage {
	input_tokens: Option<u64>,
	output_tokens: Option<u64>,
	total_tokens: Option<u64>,
	input_tokens_details: Option<ResponsesWsInputDetails>,
	output_tokens_details: Option<ResponsesWsOutputDetails>,
}

#[derive(Debug, Deserialize)]
struct ResponsesWsInputDetails {
	cached_tokens: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ResponsesWsOutputDetails {
	reasoning_tokens: Option<u64>,
}

fn accumulate_tokens(dst: &mut Option<u64>, add: Option<u64>) {
	if let Some(v) = add {
		*dst = Some(dst.unwrap_or(0).saturating_add(v));
	}
}

/// Per-session budget enforcement context for long-lived Responses or Realtime WebSockets.
pub struct WebSocketBudgetSession {
	pub budgets: Vec<crate::http::budget::BudgetSettlement>,
	pub catalog: Arc<crate::llm::catalog::ModelCatalog>,
	pub credential_mode: crate::llm::CredentialBillingMode,
	pub seat_id: Option<String>,
	pub spilled_over: bool,
}

impl WebSocketBudgetSession {
	pub(crate) fn has_blocking_budget(&self) -> bool {
		self
			.budgets
			.iter()
			.any(|budget| budget.has_blocking_for_mode(self.credential_mode))
	}

	pub(crate) fn settle_and_check_turn(&self, turn_info: &LLMInfo) -> Result<(), Error> {
		let mut turn_ctx =
			crate::cel::LLMContext::from_llm_info(turn_info.clone(), Some(self.catalog.as_ref()));
		turn_ctx.credential_mode = Some(self.credential_mode);
		turn_ctx.seat_id = self.seat_id.as_deref().map(crate::strng::new);
		turn_ctx.spilled_over = self.spilled_over;
		for budget in &self.budgets {
			budget.settle_turn(&turn_ctx);
		}
		for budget in &self.budgets {
			match budget.check_for_mode(self.credential_mode) {
				Ok(Some(_exceeded)) => {
					return Err(Error::other("budget exceeded"));
				},
				Ok(None) => {},
				Err(err) => {
					if self.has_blocking_budget() {
						return Err(Error::other(err));
					}
				},
			}
		}
		Ok(())
	}
}

fn realtime_llm_response(usage: &RealtimeResponseUsage) -> LLMResponse {
	LLMResponse {
		cache_creation_1h_input_tokens: None,
		cache_creation_12h_input_tokens: None,
		usage_lines: Vec::new(),
		input_tokens: Some(usage.input_tokens as u64),
		input_image_tokens: None,
		input_text_tokens: None,
		input_audio_tokens: None,
		output_tokens: Some(usage.output_tokens as u64),
		output_image_tokens: None,
		output_text_tokens: None,
		output_audio_tokens: None,
		total_tokens: Some(usage.total_tokens as u64),
		service_tier: None,
		provider_model: None,
		served_model: None,
		response_id: None,
		finish_reasons: None,
		completion: None,
		output_messages: None,
		first_token: None,
		last_token_at: None,
		inter_chunk_latencies: TokenGapSummary::default(),
		count_tokens: None,
		pages: None,
		audio_seconds: None,
		reasoning_tokens: None,
		cache_creation_input_tokens: None,
		cached_input_tokens: usage
			.input_token_details
			.as_ref()
			.and_then(|d| d.cached_tokens)
			.map(|x| x as u64),
	}
}

fn settle_realtime_usage(
	usage: &RealtimeResponseUsage,
	log: &AsyncLog<LLMInfo>,
	session_budgets: Option<&WebSocketBudgetSession>,
) -> Result<(), Error> {
	let turn_response = realtime_llm_response(usage);
	let mut captured_request = None;
	log.non_atomic_mutate(|r| {
		captured_request = Some(r.request.clone());
		r.response = turn_response.clone();
	});
	if let Some(budgets) = session_budgets {
		let turn_info = LLMInfo::new(
			captured_request.unwrap_or_else(|| LLMRequest {
				input_format: InputFormat::Realtime,
				..Default::default()
			}),
			turn_response,
		);
		budgets.settle_and_check_turn(&turn_info)?;
	}
	Ok(())
}

struct EmitOutcome {
	turn_info: Option<LLMInfo>,
	degraded: bool,
}

/// Read-side lifecycle of a metered upstream stream. A policy close ends the stream cleanly
/// (end-of-stream rather than an error) so a copy loop writes out and flushes everything it has
/// already read, including the close frame, before returning. Leaving `Forwarding` (see
/// `Parser::enter_policy_close`) cancels the session's client-to-upstream direction at once, even
/// if the reader is too backed up to take the close frame yet.
#[derive(Default)]
enum ReadSideState {
	/// Upstream bytes are read, metered and forwarded.
	#[default]
	Forwarding,
	/// A policy close was decided at a frame boundary; these close-frame bytes are still owed to
	/// the reader and are handed over across as many reads as the reader's buffers require.
	/// Upstream is not read again.
	DeliveringCloseFrame(Bytes),
	/// The policy close is complete; every further read reports end-of-stream.
	Closed,
}

struct Parser<IO> {
	inner: IO,
	frames: WsFrameAccumulator,
	log: AsyncLog<LLMInfo>,
	input_format: Option<InputFormat>,
	session_budgets: Option<WebSocketBudgetSession>,
	read_side: ReadSideState,
	cancel: Option<CancellationToken>,
}

impl<IO> Parser<IO> {
	fn resolve_input_format(&mut self) -> InputFormat {
		if let Some(fmt) = self.input_format {
			return fmt;
		}
		if let Some(info) = self.log.load_clone() {
			let fmt = info.request.input_format;
			self.input_format = Some(fmt);
			return fmt;
		}
		InputFormat::Realtime
	}

	fn emit(&mut self, data: Bytes) -> EmitOutcome {
		let Ok(data) = str::from_utf8(&data) else {
			return EmitOutcome {
				turn_info: None,
				degraded: true,
			};
		};
		let Ok(envelope) = serde_json::from_str::<EventTypeEnvelope<'_>>(data) else {
			return EmitOutcome {
				turn_info: None,
				degraded: true,
			};
		};
		let input_format = self.resolve_input_format();
		match input_format {
			InputFormat::Responses => {
				if !matches!(
					envelope.event_type.as_ref(),
					"response.completed" | "response.incomplete" | "response.failed"
				) {
					return EmitOutcome {
						turn_info: None,
						degraded: false,
					};
				}
				let Ok(typed) = serde_json::from_str::<ResponsesWsTerminalEvent>(data) else {
					return EmitOutcome {
						turn_info: None,
						degraded: true,
					};
				};
				let response_id = typed
					.response
					.id
					.as_deref()
					.filter(|s| !s.is_empty())
					.map(crate::strng::new);
				let provider_model = typed
					.response
					.model
					.as_deref()
					.filter(|s| !s.is_empty())
					.map(crate::strng::new);
				let usage_line = typed.response.usage.as_ref().map(|usage| {
					let cached_tokens = usage
						.input_tokens_details
						.as_ref()
						.and_then(|d| d.cached_tokens);
					agent_llm::UsageLine {
						model: provider_model.clone(),
						input_tokens: usage.input_tokens.unwrap_or(0),
						output_tokens: usage.output_tokens.unwrap_or(0),
						cache_creation_input_tokens: None,
						cache_creation_1h_input_tokens: None,
						cached_input_tokens: cached_tokens,
					}
				});
				let turn_response = typed.response.usage.as_ref().map(|usage| {
					let cached_tokens = usage
						.input_tokens_details
						.as_ref()
						.and_then(|d| d.cached_tokens);
					let reasoning_tokens = usage
						.output_tokens_details
						.as_ref()
						.and_then(|d| d.reasoning_tokens);
					LLMResponse {
						response_id: response_id.clone(),
						provider_model: provider_model.clone(),
						input_tokens: usage.input_tokens,
						output_tokens: usage.output_tokens,
						total_tokens: usage.total_tokens,
						cached_input_tokens: cached_tokens,
						reasoning_tokens,
						usage_lines: usage_line.iter().cloned().collect(),
						..Default::default()
					}
				});

				let mut captured_request = None;
				self.log.non_atomic_mutate(|r| {
					captured_request = Some(r.request.clone());
					if let Some(id) = response_id.clone() {
						r.response.response_id = Some(id);
					}
					if let Some(model) = provider_model.clone() {
						r.response.provider_model = Some(model);
					}
					if let Some(usage) = typed.response.usage.as_ref() {
						accumulate_tokens(&mut r.response.input_tokens, usage.input_tokens);
						accumulate_tokens(&mut r.response.output_tokens, usage.output_tokens);
						accumulate_tokens(&mut r.response.total_tokens, usage.total_tokens);
						accumulate_tokens(
							&mut r.response.cached_input_tokens,
							usage
								.input_tokens_details
								.as_ref()
								.and_then(|d| d.cached_tokens),
						);
						accumulate_tokens(
							&mut r.response.reasoning_tokens,
							usage
								.output_tokens_details
								.as_ref()
								.and_then(|d| d.reasoning_tokens),
						);
					}
					if let Some(line) = usage_line.clone() {
						r.response.usage_lines.push(line);
					}
				});

				let turn_info = turn_response.map(|resp| {
					let req = captured_request.unwrap_or_else(|| LLMRequest {
						input_format,
						..Default::default()
					});
					LLMInfo::new(req, resp)
				});
				EmitOutcome {
					turn_info,
					degraded: false,
				}
			},
			InputFormat::Realtime => {
				if envelope.event_type.as_ref() != "response.done" {
					return EmitOutcome {
						turn_info: None,
						degraded: false,
					};
				}
				let Ok(typed) = serde_json::from_str::<ResponseDoneEvent>(data) else {
					return EmitOutcome {
						turn_info: None,
						degraded: true,
					};
				};
				let Some(usage) = typed.response.usage else {
					return EmitOutcome {
						turn_info: None,
						degraded: false,
					};
				};
				let turn_response = realtime_llm_response(&usage);
				let mut captured_request = None;
				self.log.non_atomic_mutate(|r| {
					captured_request = Some(r.request.clone());
					r.response = turn_response.clone();
				});
				let turn_info = Some(LLMInfo::new(
					captured_request.unwrap_or_else(|| LLMRequest {
						input_format,
						..Default::default()
					}),
					turn_response,
				));
				EmitOutcome {
					turn_info,
					degraded: false,
				}
			},
			_ => EmitOutcome {
				turn_info: None,
				degraded: false,
			},
		}
	}

	fn has_blocking_budget(&self) -> bool {
		self
			.session_budgets
			.as_ref()
			.is_some_and(WebSocketBudgetSession::has_blocking_budget)
	}

	fn policy_closed(&self) -> bool {
		!matches!(self.read_side, ReadSideState::Forwarding)
	}

	/// The only way `read_side` changes after construction: records the policy-close
	/// state and cancels the session's client-to-upstream direction in the same step, so no client
	/// bytes are forwarded once a close is decided, however long the close frame takes to deliver.
	fn enter_policy_close(&mut self, state: ReadSideState) {
		debug_assert!(!matches!(state, ReadSideState::Forwarding));
		self.read_side = state;
		if let Some(cancel) = &self.cancel {
			cancel.cancel();
		}
	}

	fn settle_and_check_turn(&self, turn_info: &LLMInfo) -> std::io::Result<()> {
		let Some(session) = self.session_budgets.as_ref() else {
			return Ok(());
		};
		session.settle_and_check_turn(turn_info)
	}

	/// Hands over as many owed close-frame bytes as `buf` has room for, keeping the rest for the
	/// next read. Once the last byte is handed over the read side is closed.
	fn deliver_close_frame(&mut self, buf: &mut ReadBuf<'_>, mut owed: Bytes) {
		let n = owed.len().min(buf.remaining());
		buf.put_slice(&owed.split_to(n));
		if owed.is_empty() {
			self.enter_policy_close(ReadSideState::Closed);
		} else {
			self.enter_policy_close(ReadSideState::DeliveringCloseFrame(owed));
		}
	}
}

impl<IO: AsyncWrite + Unpin + 'static> AsyncWrite for Parser<IO> {
	fn poll_write(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &[u8],
	) -> Poll<Result<usize, Error>> {
		Pin::new(&mut self.inner).poll_write(cx, buf)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
		Pin::new(&mut self.inner).poll_flush(cx)
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
		Pin::new(&mut self.inner).poll_shutdown(cx)
	}

	fn poll_write_vectored(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &[IoSlice<'_>],
	) -> Poll<Result<usize, Error>> {
		Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
	}

	fn is_write_vectored(&self) -> bool {
		self.inner.is_write_vectored()
	}
}
impl<IO: AsyncRead + Unpin + 'static> AsyncRead for Parser<IO> {
	fn poll_read(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &mut ReadBuf<'_>,
	) -> Poll<std::io::Result<()>> {
		match &self.read_side {
			ReadSideState::Forwarding => {},
			ReadSideState::DeliveringCloseFrame(owed) => {
				// A zero-capacity read cannot make progress; leave the owed bytes for the next read.
				if buf.remaining() > 0 {
					let owed = owed.clone();
					self.deliver_close_frame(buf, owed);
				}
				return Poll::Ready(Ok(()));
			},
			ReadSideState::Closed => return Poll::Ready(Ok(())),
		}
		let orig = buf.filled().len();
		ready!(Pin::new(&mut self.inner).poll_read(cx, buf)?);
		if buf.filled().len() - orig == 0 {
			// EOF
			return Poll::Ready(Ok(()));
		}
		self.frames.push(&buf.filled()[orig..]);
		let drained = self.frames.drain_frames_recovering();
		let has_blocking = self.has_blocking_budget();
		let mut metering_degraded = drained.degraded;
		let mut degraded_had_previous_bytes = drained.partial_frame_forwarded_previously;
		let mut last_valid_end_offset = 0usize;
		for drained_frame in drained.frames {
			let end_offset = drained_frame.end_offset_in_latest_push;
			let started_in_earlier_read = drained_frame.started_in_earlier_read;
			let valid_frame = drained_frame.valid_frame;
			match drained_frame.frame {
				WsCompletedFrame::Text { payload, .. } => {
					let outcome = self.emit(payload);
					if outcome.degraded {
						metering_degraded = true;
						if started_in_earlier_read {
							degraded_had_previous_bytes = true;
						}
						if has_blocking {
							break;
						}
						continue;
					}
					if let Some(turn_info) = outcome.turn_info
						&& let Err(err) = self.settle_and_check_turn(&turn_info)
					{
						let close_frame = policy_violation_close_frame_bytes(&err.to_string());
						if end_offset == 0 {
							buf.set_filled(orig);
							self.deliver_close_frame(buf, close_frame);
							return Poll::Ready(Ok(()));
						}
						buf.set_filled(orig + end_offset);
						self.enter_policy_close(ReadSideState::DeliveringCloseFrame(close_frame));
						return Poll::Ready(Ok(()));
					}
					if valid_frame {
						last_valid_end_offset = end_offset;
					}
				},
				WsCompletedFrame::Other { .. } => {
					if valid_frame {
						last_valid_end_offset = end_offset;
					}
				},
			}
		}
		if metering_degraded && has_blocking {
			const REASON: &str = "websocket metering degraded";
			if degraded_had_previous_bytes {
				// Part of the unfinishable frame was already forwarded, so no frame-aligned close is
				// possible: abort the stream with an error instead.
				buf.set_filled(orig);
				self.enter_policy_close(ReadSideState::Closed);
				return Poll::Ready(Err(Error::other(REASON)));
			}
			let close_frame = policy_violation_close_frame_bytes(REASON);
			if last_valid_end_offset == 0 {
				buf.set_filled(orig);
				self.deliver_close_frame(buf, close_frame);
				return Poll::Ready(Ok(()));
			}
			buf.set_filled(orig + last_valid_end_offset);
			self.enter_policy_close(ReadSideState::DeliveringCloseFrame(close_frame));
			return Poll::Ready(Ok(()));
		}
		Poll::Ready(Ok(()))
	}
}

pub async fn parser<IO>(
	body: IO,
	log: AsyncLog<LLMInfo>,
	frame_limit: usize,
) -> impl AsyncRead + AsyncWrite + Unpin + 'static
where
	IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
	let input_format = log.load_clone().map(|info| info.request.input_format);
	Parser {
		inner: body,
		frames: WsFrameAccumulator::new(frame_limit),
		log,
		input_format,
		session_budgets: None,
		read_side: ReadSideState::Forwarding,
		cancel: None,
	}
}

/// Wraps a WebSocket stream with frame-level metering and optional per-turn budget settlement
/// and enforcement for `input_format`.
pub async fn parser_for_session<IO>(
	body: IO,
	log: AsyncLog<LLMInfo>,
	frame_limit: usize,
	input_format: InputFormat,
	session_budgets: Option<WebSocketBudgetSession>,
) -> impl AsyncRead + AsyncWrite + Unpin + 'static
where
	IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
	Parser {
		inner: body,
		frames: WsFrameAccumulator::new(frame_limit),
		log,
		input_format: Some(input_format),
		session_budgets,
		read_side: ReadSideState::Forwarding,
		cancel: None,
	}
}

/// Proxies a metered WebSocket session with per-turn budget settlement and enforcement,
/// cancelling both directions immediately when a policy close occurs.
pub async fn proxy_metered_websocket<C, S>(
	client: C,
	server: S,
	log: AsyncLog<LLMInfo>,
	frame_limit: usize,
	input_format: InputFormat,
	session_budgets: Option<WebSocketBudgetSession>,
) where
	C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	let (mut client_reader, mut client_writer) = tokio::io::split(client);
	let (server_reader, mut server_writer) = tokio::io::split(server);
	let cancel = CancellationToken::new();
	let mut server_parser = Parser {
		inner: server_reader,
		frames: WsFrameAccumulator::new(frame_limit),
		log,
		input_format: Some(input_format),
		session_budgets,
		read_side: ReadSideState::Forwarding,
		cancel: Some(cancel.clone()),
	};

	let upstream_to_downstream = async {
		let copy_res = tokio::io::copy(&mut server_parser, &mut client_writer).await;
		if copy_res.is_err() || server_parser.policy_closed() {
			cancel.cancel();
		}
		let _ = client_writer.flush().await;
		let _ = client_writer.shutdown().await;
		drop(client_writer);
		drop(server_parser);
	};

	let downstream_to_upstream = async {
		tokio::select! {
			biased;
			_ = cancel.cancelled() => {},
			_ = tokio::io::copy(&mut client_reader, &mut server_writer) => {},
		}
		let _ = server_writer.shutdown().await;
		drop(server_writer);
		drop(client_reader);
	};

	tokio::join!(upstream_to_downstream, downstream_to_upstream);
}

// ---------------------------------------------------------------------------
// Guarded WebSocket realtime proxy
// ---------------------------------------------------------------------------

/// Encode an RFC 6455 unmasked server-to-client Close frame with status code `1008`
/// (Policy Violation) and a UTF-8 reason truncated to fit the 125-byte control frame limit.
fn policy_violation_close_frame_bytes(reason: &str) -> Bytes {
	const MAX_REASON_BYTES: usize = 123;
	let truncated = if reason.len() <= MAX_REASON_BYTES {
		reason
	} else {
		let mut end = MAX_REASON_BYTES;
		while !reason.is_char_boundary(end) {
			end -= 1;
		}
		&reason[..end]
	};
	let mut payload = Vec::with_capacity(2 + truncated.len());
	payload.extend_from_slice(&1008u16.to_be_bytes());
	payload.extend_from_slice(truncated.as_bytes());
	let mut encoder = WebsocketFrameEncoder::new();
	let frame_info = FrameInfo {
		opcode: Opcode::ConnectionClose,
		payload_length: payload.len() as u64,
		mask: None,
		fin: true,
		reserved: 0,
	};
	let header = encoder.start_frame(&frame_info);
	let mut out = BytesMut::with_capacity(header.len() + payload.len());
	out.extend_from_slice(&header);
	out.extend_from_slice(&payload);
	out.freeze()
}

/// Encode a WebSocket text frame (server-side, unmasked) containing `payload`.
fn encode_ws_text_frame(payload: &[u8]) -> Bytes {
	let mut encoder = WebsocketFrameEncoder::new();
	let frame_info = FrameInfo {
		opcode: Opcode::Text,
		payload_length: payload.len() as u64,
		mask: None,
		fin: true,
		reserved: 0,
	};
	let header = encoder.start_frame(&frame_info);
	let mut out = BytesMut::with_capacity(header.len() + payload.len());
	out.extend_from_slice(&header);
	out.extend_from_slice(payload);
	out.freeze()
}

/// Encode a WebSocket text frame with `mask` (client-side, masked).
fn encode_ws_text_frame_masked(payload: &[u8], mask: [u8; 4]) -> Bytes {
	let mut encoder = WebsocketFrameEncoder::new();
	let frame_info = FrameInfo {
		opcode: Opcode::Text,
		payload_length: payload.len() as u64,
		mask: Some(mask),
		fin: true,
		reserved: 0,
	};
	let header = encoder.start_frame(&frame_info);
	let mut out = BytesMut::with_capacity(header.len() + payload.len());
	out.extend_from_slice(&header);
	let mut payload_copy = payload.to_vec();
	encoder.transform_frame_payload(&mut payload_copy);
	out.extend_from_slice(&payload_copy);
	out.freeze()
}

/// Synthetic WebSocket error event sent when a guardrail blocks content.
fn guardrail_blocked_ws_event_bytes(body: Bytes) -> Bytes {
	let message = String::from_utf8_lossy(&body);
	let event = serde_json::json!({
		"type": "error",
		"error": {
			"type": "guardrail_blocked",
			"code": "guardrail_intervention",
			"message": message,
		}
	});
	encode_ws_text_frame(event.to_string().as_bytes())
}

/// Synthetic `response.cancel` event sent to the server when a response guard blocks.
///
/// The WebSocket spec requires client→server frames to be masked. We use a zero mask
/// so the XOR is identity (payload bytes are unchanged) while the frame is formally masked.
fn response_cancel_event_bytes(mask: [u8; 4]) -> Bytes {
	// NOTE: response.cancel is sent without a response_id; the server cancels its most-recent
	// active response. Correctly targeting a specific response in the Realtime API's out-of-band
	// (concurrent) response pattern requires a response_id here and per-response blocked tracking
	// — see https://github.com/agentgateway/agentgateway/issues/2213.
	let json = r#"{"type":"response.cancel"}"#;
	encode_ws_text_frame_masked(json.as_bytes(), mask)
}

// ---------------------------------------------------------------------------
// WebSocket frame accumulator
// ---------------------------------------------------------------------------

struct WsFrameAccumulator {
	decoder: websocket_sans_io::WebsocketFrameDecoder,
	frame_limit: usize,
	pending: BytesMut,
	current_frame_raw: BytesMut,
	text_raw: BytesMut,
	text_payload: BytesMut,
	in_text_message: bool,
	skip_current_frame: bool,
	skip_text_message: bool,
	latest_push_start_in_pending: usize,
	latest_push_len: usize,
	current_frame_has_previous_bytes: bool,
}

enum WsCompletedFrame {
	Text { raw: Bytes, payload: Bytes },
	Other { raw: Bytes },
}

struct DrainedFrame {
	frame: WsCompletedFrame,
	end_offset_in_latest_push: usize,
	started_in_earlier_read: bool,
	valid_frame: bool,
}

struct DrainResult {
	frames: Vec<DrainedFrame>,
	oversized: bool,
	degraded: bool,
	partial_frame_forwarded_previously: bool,
}

#[derive(Debug)]
struct FrameTooLarge;

impl WsFrameAccumulator {
	fn new(frame_limit: usize) -> Self {
		Self {
			decoder: websocket_sans_io::WebsocketFrameDecoder::new(),
			frame_limit,
			pending: BytesMut::new(),
			current_frame_raw: BytesMut::new(),
			text_raw: BytesMut::new(),
			text_payload: BytesMut::new(),
			in_text_message: false,
			skip_current_frame: false,
			skip_text_message: false,
			latest_push_start_in_pending: 0,
			latest_push_len: 0,
			current_frame_has_previous_bytes: false,
		}
	}

	fn push(&mut self, data: &[u8]) {
		if !data.is_empty()
			&& (!self.pending.is_empty()
				|| !self.current_frame_raw.is_empty()
				|| !self.decoder.eof_valid()
				|| self.skip_current_frame)
		{
			self.current_frame_has_previous_bytes = true;
		}
		self.latest_push_start_in_pending = self.pending.len();
		self.latest_push_len = data.len();
		self.pending.extend_from_slice(data);
	}

	fn drain_frames(&mut self) -> Result<Vec<WsCompletedFrame>, FrameTooLarge> {
		let result = self.drain_frames_recovering();
		if result.oversized {
			return Err(FrameTooLarge);
		}
		Ok(result.frames.into_iter().map(|df| df.frame).collect())
	}

	fn end_offset_from_consumed(&self, consumed_from_pending: usize) -> usize {
		consumed_from_pending
			.saturating_sub(self.latest_push_start_in_pending)
			.min(self.latest_push_len)
	}

	fn drain_frames_recovering(&mut self) -> DrainResult {
		let mut frames = Vec::new();
		let mut oversized = false;
		let mut degraded = false;
		let mut partial_frame_forwarded_previously = false;
		let mut consumed_from_pending = 0usize;
		// The decoder unmasks payloads in place; preserve pending for raw forwarding.
		let mut copy = self.pending.to_vec();
		let mut remaining = copy.as_mut_slice();
		loop {
			let ret = match self.decoder.add_data(remaining) {
				Ok(r) => r,
				Err(_) => {
					// Protocol error: forward all pending raw bytes as an opaque frame and
					// clear accumulator state so the proxy makes progress rather than
					// retrying the same bytes and stalling indefinitely.
					if !self.pending.is_empty() {
						consumed_from_pending += self.pending.len();
						let end_offset_in_latest_push = self.end_offset_from_consumed(consumed_from_pending);
						let started_in_earlier_read = self.current_frame_has_previous_bytes;
						if started_in_earlier_read {
							partial_frame_forwarded_previously = true;
						}
						let raw = self.pending.split().freeze();
						self.current_frame_raw.clear();
						self.text_raw.clear();
						self.text_payload.clear();
						self.in_text_message = false;
						self.skip_current_frame = false;
						self.skip_text_message = false;
						self.current_frame_has_previous_bytes = false;
						degraded = true;
						frames.push(DrainedFrame {
							frame: WsCompletedFrame::Other { raw },
							end_offset_in_latest_push,
							started_in_earlier_read,
							valid_frame: false,
						});
					}
					break;
				},
			};
			if ret.consumed_bytes == 0 && ret.event.is_none() {
				break;
			}

			consumed_from_pending += ret.consumed_bytes;
			let raw_chunk = self.pending.split_to(ret.consumed_bytes).freeze();
			let payload_slice = &remaining[..ret.consumed_bytes];

			match ret.event {
				Some(WebsocketFrameEvent::Start {
					frame_info,
					original_opcode,
				}) => {
					let is_control = frame_info.opcode.is_control();
					let is_text_data = !is_control && original_opcode == Opcode::Text;
					if frame_info.opcode == Opcode::Text {
						if self.in_text_message {
							degraded = true;
							if self.current_frame_has_previous_bytes {
								partial_frame_forwarded_previously = true;
							}
						}
						self.in_text_message = true;
						self.text_raw.clear();
						self.text_payload.clear();
						self.skip_text_message = false;
					}
					if is_text_data {
						let exceeds_frame_limit = frame_info.payload_length > self.frame_limit as u64;
						let exceeds_message_limit = (self.text_payload.len() as u64)
							.saturating_add(frame_info.payload_length)
							> self.frame_limit as u64;
						if frame_info.reserved != 0 {
							degraded = true;
							if self.current_frame_has_previous_bytes {
								partial_frame_forwarded_previously = true;
							}
							self.skip_text_message = true;
						}
						if exceeds_frame_limit || exceeds_message_limit {
							oversized = true;
							degraded = true;
							if self.current_frame_has_previous_bytes {
								partial_frame_forwarded_previously = true;
							}
							self.skip_text_message = true;
						}
						if self.skip_text_message {
							self.skip_current_frame = true;
							self.text_payload.clear();
							self.text_raw.clear();
							self.current_frame_raw.clear();
						} else {
							self.skip_current_frame = false;
							self.current_frame_raw.extend_from_slice(&raw_chunk);
						}
					} else if frame_info.payload_length > self.frame_limit as u64 {
						oversized = true;
						degraded = true;
						if self.current_frame_has_previous_bytes {
							partial_frame_forwarded_previously = true;
						}
						self.skip_current_frame = true;
						self.current_frame_raw.clear();
					} else {
						self.skip_current_frame = false;
						self.current_frame_raw.extend_from_slice(&raw_chunk);
					}
				},
				Some(WebsocketFrameEvent::PayloadChunk { original_opcode }) => {
					if !self.skip_current_frame {
						self.current_frame_raw.extend_from_slice(&raw_chunk);
						if original_opcode == Opcode::Text && !self.skip_text_message {
							if (self.text_payload.len() as u64).saturating_add(payload_slice.len() as u64)
								> self.frame_limit as u64
							{
								oversized = true;
								degraded = true;
								if self.current_frame_has_previous_bytes {
									partial_frame_forwarded_previously = true;
								}
								self.skip_text_message = true;
								self.skip_current_frame = true;
								self.text_payload.clear();
								self.text_raw.clear();
								self.current_frame_raw.clear();
							} else {
								self.text_payload.extend_from_slice(payload_slice);
							}
						}
					}
				},
				Some(WebsocketFrameEvent::End {
					frame_info,
					original_opcode,
				}) => {
					let end_offset_in_latest_push = self.end_offset_from_consumed(consumed_from_pending);
					let started_in_earlier_read = self.current_frame_has_previous_bytes;
					self.current_frame_has_previous_bytes = false;
					if self.skip_current_frame {
						self.skip_current_frame = false;
						self.current_frame_raw.clear();
						if !frame_info.opcode.is_control() && original_opcode == Opcode::Text && frame_info.fin
						{
							self.in_text_message = false;
							self.skip_text_message = false;
							self.text_payload.clear();
							self.text_raw.clear();
						}
					} else if frame_info.opcode.is_control() {
						self.current_frame_raw.extend_from_slice(&raw_chunk);
						let raw = self.current_frame_raw.split().freeze();
						frames.push(DrainedFrame {
							frame: WsCompletedFrame::Other { raw },
							end_offset_in_latest_push,
							started_in_earlier_read,
							valid_frame: true,
						});
					} else if original_opcode == Opcode::Text {
						self.current_frame_raw.extend_from_slice(&raw_chunk);
						self
							.text_raw
							.extend_from_slice(&self.current_frame_raw.split());
						if frame_info.fin {
							self.in_text_message = false;
							let raw = self.text_raw.split().freeze();
							let payload = self.text_payload.split().freeze();
							frames.push(DrainedFrame {
								frame: WsCompletedFrame::Text { raw, payload },
								end_offset_in_latest_push,
								started_in_earlier_read,
								valid_frame: true,
							});
						}
					} else {
						self.current_frame_raw.extend_from_slice(&raw_chunk);
						let raw = self.current_frame_raw.split().freeze();
						frames.push(DrainedFrame {
							frame: WsCompletedFrame::Other { raw },
							end_offset_in_latest_push,
							started_in_earlier_read,
							valid_frame: true,
						});
					}
				},
				None => {
					if !self.skip_current_frame {
						self.current_frame_raw.extend_from_slice(&raw_chunk);
					}
				},
			}
			remaining = &mut remaining[ret.consumed_bytes..];
		}
		if degraded && self.current_frame_has_previous_bytes {
			partial_frame_forwarded_previously = true;
		}
		DrainResult {
			frames,
			oversized,
			degraded,
			partial_frame_forwarded_previously,
		}
	}
}

// ---------------------------------------------------------------------------
// Guarded realtime proxy
// ---------------------------------------------------------------------------

/// A bidirectional guarded WebSocket proxy for the OpenAI Realtime API.
///
/// - **Client→Server:** applies request guards to `conversation.item.create` events.
/// - **Server→Client:** windowed evaluation of `response.output_text.delta` events —
///   deltas are held until ~`DEFAULT_EVAL_THRESHOLD` bytes of text accumulate, then
///   evaluated (with an overlap tail from previously evaluated text) and flushed on
///   pass. On block, the held (never-forwarded) deltas are discarded, a synthetic
///   error event is sent to the client, and `response.cancel` is sent to the server;
///   subsequent deltas for that response are dropped.
/// - Preserves existing telemetry on `response.done`.
/// - All non-text frames (audio, control, etc.) are forwarded immediately.
enum GuardedProxyExit {
	Clean,
	FrameTooLarge,
	PolicyViolation,
}

/// A bidirectional guarded WebSocket proxy for the OpenAI Realtime API with optional
/// per-turn budget settlement and enforcement.
#[allow(clippy::too_many_arguments)]
pub async fn guarded_realtime_proxy<C, S>(
	client: C,
	server: S,
	frame_limit: usize,
	guard: PromptGuard,
	policy_client: PolicyClient,
	log: AsyncLog<LLMInfo>,
	req_headers: ::http::HeaderMap,
	original: Option<std::sync::Arc<crate::cel::RequestSnapshot>>,
	guardrail_log: crate::telemetry::log::GuardrailLog,
	session_budgets: Option<WebSocketBudgetSession>,
) where
	C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	use crate::llm::policy::streaming_guardrails::{
		DEFAULT_EVAL_THRESHOLD, OVERLAP_BYTES, evaluate_window, tail_chars,
	};

	let (mut client_reader, mut client_writer_io) = tokio::io::split(client);
	let (mut server_reader, mut server_writer_io) = tokio::io::split(server);

	let (client_tx, mut client_rx) = tokio::sync::mpsc::channel::<Bytes>(256);
	let (server_tx, mut server_rx) = tokio::sync::mpsc::channel::<Bytes>(256);

	let guard_clone = guard.clone();
	let policy_client_clone = policy_client.clone();
	let request_guardrail_log = guardrail_log.clone();
	let log_clone = log.clone();
	let original_clone = original.clone();
	let has_blocking_budget = session_budgets
		.as_ref()
		.is_some_and(WebSocketBudgetSession::has_blocking_budget);

	let client_to_server = {
		let server_tx = server_tx.clone();
		let client_tx_err = client_tx.clone();
		async move {
			let mut accum = WsFrameAccumulator::new(frame_limit);
			let mut read_buf = [0u8; 4096];

			loop {
				let n = match client_reader.read(&mut read_buf).await {
					Ok(0) | Err(_) => break,
					Ok(n) => n,
				};
				accum.push(&read_buf[..n]);

				let Ok(frames) = accum.drain_frames() else {
					return GuardedProxyExit::FrameTooLarge;
				};
				for frame in frames {
					match frame {
						WsCompletedFrame::Text { raw, payload } => {
							if let Ok(text) = std::str::from_utf8(&payload)
								&& let Ok(RealtimeClientEvent::ConversationItemCreate(create)) =
									serde_json::from_str::<RealtimeClientEvent>(text)
							{
								let mut input_text = String::new();
								if let async_openai::types::realtime::RealtimeConversationItem::Message(
									async_openai::types::realtime::RealtimeConversationItemMessage::User(user_msg),
								) = &create.item
								{
									for content in &user_msg.content {
										if let UserMessageContent::InputText(t) = content {
											input_text.push_str(&t.text);
											input_text.push(' ');
										}
									}
								}

								if !input_text.is_empty()
									&& let Some(blocked_body) = guard
										.apply_realtime_request_guards(
											input_text.trim(),
											&policy_client,
											original.as_deref(),
											Some(&request_guardrail_log),
										)
										.await
								{
									let _ = client_tx_err
										.send(guardrail_blocked_ws_event_bytes(blocked_body))
										.await;
									continue;
								}
							}
							let _ = server_tx.send(raw).await;
						},
						WsCompletedFrame::Other { raw } => {
							let _ = server_tx.send(raw).await;
						},
					}
				}
			}
			GuardedProxyExit::Clean
		}
	};

	let server_to_client = {
		async move {
			let mut accum = WsFrameAccumulator::new(frame_limit);
			let mut read_buf = [0u8; 4096];
			let mut evaluators = guard_clone.begin_streaming_response_guard(
				&policy_client_clone,
				&req_headers,
				original_clone,
				None,
				guardrail_log,
			);
			let mut delta_hold: Vec<Bytes> = Vec::new();
			let mut pending_text = String::new();
			let mut overlap_tail = String::new();
			let mut response_blocked = false;

			loop {
				let n = match server_reader.read(&mut read_buf).await {
					Ok(0) | Err(_) => break,
					Ok(n) => n,
				};
				accum.push(&read_buf[..n]);
				let drained = accum.drain_frames_recovering();

				for drained_frame in drained.frames {
					if !drained_frame.valid_frame && has_blocking_budget {
						break;
					}
					match drained_frame.frame {
						WsCompletedFrame::Text { raw, payload } => {
							let Ok(text) = std::str::from_utf8(&payload) else {
								if has_blocking_budget {
									let _ = client_tx
										.send(policy_violation_close_frame_bytes(
											"websocket metering degraded",
										))
										.await;
									return GuardedProxyExit::PolicyViolation;
								}
								let _ = client_tx.send(raw).await;
								continue;
							};
							let event = serde_json::from_str::<RealtimeServerEvent>(text).ok();

							match event {
								Some(RealtimeServerEvent::ResponseOutputTextDelta(ref delta_event)) => {
									if response_blocked {
										continue;
									}
									pending_text.push_str(&delta_event.delta);
									delta_hold.push(raw);

									if pending_text.len() >= DEFAULT_EVAL_THRESHOLD {
										let batch = std::mem::take(&mut pending_text);
										let window = format!("{overlap_tail}{batch}");
										overlap_tail = tail_chars(&window, OVERLAP_BYTES).to_string();

										if let Some(blocked_body) = evaluate_window(&mut evaluators, &window).await {
											delta_hold.clear();
											// Clear text-state so a blocked response's content does not
											// bleed into the next response's evaluation window.
											overlap_tail.clear();
											pending_text.clear();
											response_blocked = true;
											let _ = client_tx
												.send(guardrail_blocked_ws_event_bytes(blocked_body))
												.await;
											let _ = server_tx
												.send(response_cancel_event_bytes([0, 0, 0, 0]))
												.await;
										} else {
											for f in delta_hold.drain(..) {
												let _ = client_tx.send(f).await;
											}
										}
									}
								},
								Some(RealtimeServerEvent::ResponseOutputTextDone(_)) => {
									if response_blocked {
										response_blocked = false;
										overlap_tail.clear();
										pending_text.clear();
										delta_hold.clear();
										continue;
									}

									let mut blocked_body = None;
									if !pending_text.is_empty() {
										let batch = std::mem::take(&mut pending_text);
										let window = format!("{overlap_tail}{batch}");
										blocked_body = evaluate_window(&mut evaluators, &window).await;
									}
									overlap_tail.clear();

									if let Some(blocked_body) = blocked_body {
										delta_hold.clear();
										response_blocked = true;
										let _ = client_tx
											.send(guardrail_blocked_ws_event_bytes(blocked_body))
											.await;
										let _ = server_tx
											.send(response_cancel_event_bytes([0, 0, 0, 0]))
											.await;
									} else {
										for f in delta_hold.drain(..) {
											let _ = client_tx.send(f).await;
										}
										let _ = client_tx.send(raw).await;
									}
								},
								Some(RealtimeServerEvent::ResponseDone(ref done_event)) => {
									if let Some(usage) = done_event.response.usage.as_ref()
										&& settle_realtime_usage(usage, &log_clone, session_budgets.as_ref()).is_err()
									{
										let _ = client_tx.send(raw).await;
										let _ = client_tx
											.send(policy_violation_close_frame_bytes("budget exceeded"))
											.await;
										return GuardedProxyExit::PolicyViolation;
									}
									let _ = client_tx.send(raw).await;
								},
								Some(_) => {
									let _ = client_tx.send(raw).await;
								},
								None => match serde_json::from_str::<EventTypeEnvelope<'_>>(text) {
									Ok(envelope) if envelope.event_type.as_ref() == "response.done" => {
										if let Ok(typed) = serde_json::from_str::<ResponseDoneEvent>(text) {
											if let Some(usage) = typed.response.usage.as_ref()
												&& settle_realtime_usage(usage, &log_clone, session_budgets.as_ref())
													.is_err()
											{
												let _ = client_tx.send(raw).await;
												let _ = client_tx
													.send(policy_violation_close_frame_bytes("budget exceeded"))
													.await;
												return GuardedProxyExit::PolicyViolation;
											}
											let _ = client_tx.send(raw).await;
										} else if has_blocking_budget {
											let _ = client_tx
												.send(policy_violation_close_frame_bytes(
													"websocket metering degraded",
												))
												.await;
											return GuardedProxyExit::PolicyViolation;
										} else {
											let _ = client_tx.send(raw).await;
										}
									},
									Ok(_) => {
										let _ = client_tx.send(raw).await;
									},
									Err(_) if has_blocking_budget => {
										let _ = client_tx
											.send(policy_violation_close_frame_bytes(
												"websocket metering degraded",
											))
											.await;
										return GuardedProxyExit::PolicyViolation;
									},
									Err(_) => {
										let _ = client_tx.send(raw).await;
									},
								},
							}
						},
						WsCompletedFrame::Other { raw } => {
							let _ = client_tx.send(raw).await;
						},
					}
				}
				if drained.degraded && has_blocking_budget {
					let _ = client_tx
						.send(policy_violation_close_frame_bytes(
							"websocket metering degraded",
						))
						.await;
					return GuardedProxyExit::PolicyViolation;
				}
				if drained.oversized {
					return GuardedProxyExit::FrameTooLarge;
				}
			}
			GuardedProxyExit::Clean
		}
	};

	// Spawn writer tasks as independent tokio tasks so they drain their channels
	// concurrently with the reader loops. Without independent tasks, the writers
	// would only run after a reader exits, which would drop buffered frames.
	let client_writer_join = tokio::spawn(async move {
		while let Some(bytes) = client_rx.recv().await {
			if client_writer_io.write_all(&bytes).await.is_err() {
				break;
			}
		}
		let _ = client_writer_io.flush().await;
	});

	let server_writer_join = tokio::spawn(async move {
		while let Some(bytes) = server_rx.recv().await {
			if server_writer_io.write_all(&bytes).await.is_err() {
				break;
			}
		}
		let _ = server_writer_io.flush().await;
	});

	// Exit when either reader closes; then wait for writers to drain remaining frames.
	let exit = tokio::select! {
		exit = client_to_server => exit,
		exit = server_to_client => exit,
	};
	match exit {
		GuardedProxyExit::Clean => {},
		GuardedProxyExit::FrameTooLarge => {
			client_writer_join.abort();
			server_writer_join.abort();
		},
		GuardedProxyExit::PolicyViolation => {
			server_writer_join.abort();
		},
	}
	let _ = tokio::join!(client_writer_join, server_writer_join);
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn checks_frame_limit_before_payload() {
		let mut frames = WsFrameAccumulator::new(4);
		let valid = encode_ws_text_frame_masked(b"test", [1, 2, 3, 4]);
		frames.push(&valid);
		let Ok(completed) = frames.drain_frames() else {
			panic!("frame at the limit should be accepted");
		};
		assert!(matches!(
			completed.as_slice(),
			[WsCompletedFrame::Text { raw, payload }]
				if raw == &valid && payload.as_ref() == b"test"
		));

		let header = WebsocketFrameEncoder::new().start_frame(&FrameInfo {
			opcode: Opcode::Text,
			payload_length: 5,
			mask: Some([1, 2, 3, 4]),
			fin: true,
			reserved: 0,
		});
		frames.push(&header);
		assert!(frames.drain_frames().is_err());
	}

	#[tokio::test]
	async fn responses_ws_accumulates_multiturn_usage() {
		let (mut server_io, client_io) = tokio::io::duplex(8192);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			crate::llm::LLMRequest {
				input_format: crate::llm::InputFormat::Responses,
				cache_convention: crate::llm::CacheTokenConvention::InputIncludesCache,
				request_model: crate::strng::literal!("gpt-5-codex"),
				streaming: true,
				provider: crate::strng::literal!("codex"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let turn1 = serde_json::json!({
			"type": "response.completed",
			"response": {
				"id": "resp_1",
				"model": "gpt-5-codex",
				"usage": {
					"input_tokens": 100,
					"input_tokens_details": { "cached_tokens": 20 },
					"output_tokens": 40,
					"output_tokens_details": { "reasoning_tokens": 10 },
					"total_tokens": 140
				}
			}
		});
		let turn2 = serde_json::json!({
			"type": "response.incomplete",
			"response": {
				"id": "resp_2",
				"model": "gpt-5-codex",
				"usage": {
					"input_tokens": 250,
					"input_tokens_details": { "cached_tokens": 50 },
					"output_tokens": 60,
					"output_tokens_details": { "reasoning_tokens": 15 },
					"total_tokens": 310
				}
			}
		});

		server_io
			.write_all(&encode_ws_text_frame(turn1.to_string().as_bytes()))
			.await
			.unwrap();
		server_io
			.write_all(&encode_ws_text_frame(turn2.to_string().as_bytes()))
			.await
			.unwrap();
		drop(server_io);

		let mut wrapped = parser(client_io, log.clone(), 64 * 1024).await;
		let mut drained = Vec::new();
		wrapped.read_to_end(&mut drained).await.unwrap();

		let info = log.take().expect("LLMInfo recorded");
		assert_eq!(info.response.response_id.as_deref(), Some("resp_2"));
		assert_eq!(info.response.provider_model.as_deref(), Some("gpt-5-codex"));
		assert_eq!(info.response.input_tokens, Some(350));
		assert_eq!(info.response.cached_input_tokens, Some(70));
		assert_eq!(info.response.output_tokens, Some(100));
		assert_eq!(info.response.reasoning_tokens, Some(25));
		assert_eq!(info.response.total_tokens, Some(450));
		assert_eq!(info.response.usage_lines.len(), 2);
		assert_eq!(
			info.response.usage_lines[0].model.as_deref(),
			Some("gpt-5-codex")
		);
		assert_eq!(info.response.usage_lines[0].input_tokens, 100);
		assert_eq!(info.response.usage_lines[0].output_tokens, 40);
		assert_eq!(info.response.usage_lines[0].cached_input_tokens, Some(20));
		assert_eq!(info.response.usage_lines[1].input_tokens, 250);
		assert_eq!(info.response.usage_lines[1].output_tokens, 60);
		assert_eq!(info.response.usage_lines[1].cached_input_tokens, Some(50));
	}

	fn encode_ws_frame(opcode: Opcode, fin: bool, payload: &[u8]) -> Bytes {
		let mut encoder = WebsocketFrameEncoder::new();
		let frame_info = FrameInfo {
			opcode,
			payload_length: payload.len() as u64,
			mask: None,
			fin,
			reserved: 0,
		};
		let header = encoder.start_frame(&frame_info);
		let mut out = BytesMut::with_capacity(header.len() + payload.len());
		out.extend_from_slice(&header);
		out.extend_from_slice(payload);
		out.freeze()
	}

	#[tokio::test]
	async fn realtime_response_done_with_responses_marker_in_transcript_still_meters() {
		let (mut server_io, client_io) = tokio::io::duplex(8192);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Realtime,
				request_model: crate::strng::literal!("gpt-realtime"),
				streaming: true,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let done = serde_json::json!({
			"type": "response.done",
			"response": {
				"id": "resp_rt_1",
				"output": [{
					"type": "message",
					"content": [{
						"type": "text",
						"text": "the literal text response.completed and response.incomplete and response.failed appears here"
					}]
				}],
				"usage": {
					"input_tokens": 12,
					"output_tokens": 18,
					"total_tokens": 30,
					"input_token_details": { "cached_tokens": 4 }
				}
			}
		});

		server_io
			.write_all(&encode_ws_text_frame(done.to_string().as_bytes()))
			.await
			.unwrap();
		drop(server_io);

		let mut wrapped = parser(client_io, log.clone(), 64 * 1024).await;
		let mut drained = Vec::new();
		wrapped.read_to_end(&mut drained).await.unwrap();

		let info = log.take().expect("LLMInfo recorded");
		assert_eq!(info.response.input_tokens, Some(12));
		assert_eq!(info.response.output_tokens, Some(18));
		assert_eq!(info.response.total_tokens, Some(30));
		assert_eq!(info.response.cached_input_tokens, Some(4));
	}

	#[tokio::test]
	async fn responses_ws_reassembles_fragmented_frames_with_interleaved_control() {
		let event = serde_json::json!({
			"type": "response.completed",
			"response": {
				"id": "resp_frag",
				"model": "gpt-5",
				"usage": {
					"input_tokens": 60,
					"output_tokens": 25,
					"total_tokens": 85
				}
			}
		})
		.to_string();
		let bytes = event.as_bytes();

		// 2-frame fragmentation
		{
			let (mut server_io, client_io) = tokio::io::duplex(8192);
			let log = AsyncLog::default();
			log.store(Some(LLMInfo::new(
				LLMRequest {
					input_format: InputFormat::Responses,
					provider: crate::strng::literal!("openai"),
					..Default::default()
				},
				LLMResponse::default(),
			)));
			let mid = bytes.len() / 2;
			server_io
				.write_all(&encode_ws_frame(Opcode::Text, false, &bytes[..mid]))
				.await
				.unwrap();
			server_io
				.write_all(&encode_ws_frame(Opcode::Continuation, true, &bytes[mid..]))
				.await
				.unwrap();
			drop(server_io);

			let mut wrapped = parser_for_session(
				client_io,
				log.clone(),
				64 * 1024,
				InputFormat::Responses,
				None,
			)
			.await;
			let mut drained = Vec::new();
			wrapped.read_to_end(&mut drained).await.unwrap();
			let info = log.take().expect("LLMInfo recorded");
			assert_eq!(info.response.response_id.as_deref(), Some("resp_frag"));
			assert_eq!(info.response.total_tokens, Some(85));
		}

		// 3-frame fragmentation with an RFC 6455 Ping control frame interleaved
		{
			let (mut server_io, client_io) = tokio::io::duplex(8192);
			let log = AsyncLog::default();
			log.store(Some(LLMInfo::new(
				LLMRequest {
					input_format: InputFormat::Responses,
					provider: crate::strng::literal!("openai"),
					..Default::default()
				},
				LLMResponse::default(),
			)));
			let third = bytes.len() / 3;
			let two_thirds = third * 2;
			server_io
				.write_all(&encode_ws_frame(Opcode::Text, false, &bytes[..third]))
				.await
				.unwrap();
			server_io
				.write_all(&encode_ws_frame(Opcode::Ping, true, b"keepalive"))
				.await
				.unwrap();
			server_io
				.write_all(&encode_ws_frame(
					Opcode::Continuation,
					false,
					&bytes[third..two_thirds],
				))
				.await
				.unwrap();
			server_io
				.write_all(&encode_ws_frame(
					Opcode::Continuation,
					true,
					&bytes[two_thirds..],
				))
				.await
				.unwrap();
			drop(server_io);

			let mut wrapped = parser_for_session(
				client_io,
				log.clone(),
				64 * 1024,
				InputFormat::Responses,
				None,
			)
			.await;
			let mut drained = Vec::new();
			wrapped.read_to_end(&mut drained).await.unwrap();
			let info = log.take().expect("LLMInfo recorded");
			assert_eq!(info.response.response_id.as_deref(), Some("resp_frag"));
			assert_eq!(info.response.total_tokens, Some(85));
		}
	}

	#[tokio::test]
	async fn non_budgeted_oversized_frame_is_skipped_and_subsequent_frame_metered() {
		let (mut server_io, client_io) = tokio::io::duplex(8192);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Responses,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let oversized_delta = serde_json::json!({
			"type": "response.output_text.delta",
			"delta": "x".repeat(512),
		})
		.to_string();
		let terminal = serde_json::json!({
			"type": "response.completed",
			"response": {
				"id": "resp_after_big",
				"model": "gpt-5",
				"usage": {
					"input_tokens": 30,
					"output_tokens": 12,
					"total_tokens": 42
				}
			}
		})
		.to_string();

		// frame_limit = 256: first frame exceeds limit, second frame fits and must still be metered.
		server_io
			.write_all(&encode_ws_text_frame(oversized_delta.as_bytes()))
			.await
			.unwrap();
		server_io
			.write_all(&encode_ws_text_frame(terminal.as_bytes()))
			.await
			.unwrap();
		drop(server_io);

		let mut wrapped =
			parser_for_session(client_io, log.clone(), 256, InputFormat::Responses, None).await;
		let mut drained = Vec::new();
		wrapped.read_to_end(&mut drained).await.unwrap();

		let info = log.take().expect("LLMInfo recorded");
		assert_eq!(info.response.response_id.as_deref(), Some("resp_after_big"));
		assert_eq!(info.response.total_tokens, Some(42));
	}

	async fn make_budget_session(
		billing_mode: &str,
		unit: &str,
		limit: u64,
		catalog: Arc<crate::llm::catalog::ModelCatalog>,
		credential_mode: crate::llm::CredentialBillingMode,
	) -> (
		Arc<crate::http::budget::BudgetPolicy>,
		WebSocketBudgetSession,
	) {
		let pool = sqlx::sqlite::SqlitePoolOptions::new()
			.max_connections(1)
			.connect("sqlite::memory:")
			.await
			.unwrap();
		let keys: crate::http::apikey::LocalAPIKeys = serde_json::from_value(serde_json::json!({
			"keys": [{
				"key": "sk-ws-budget",
				"metadata": {"name": "ws-tenant"},
				"budgets": [{
					"name": "ws-limit",
					"billingMode": billing_mode,
					"limit": {"unit": unit, "amount": limit},
					"window": {"rolling": "1h"},
					"onBudgetExceeded": "Block"
				}]
			}]
		}))
		.unwrap();
		let authentication = keys.compile().unwrap();
		let policy = Arc::new(crate::http::budget::BudgetPolicy::default());
		policy
			.initialize(crate::database::DatabasePool::Sqlite(pool))
			.await
			.unwrap();
		policy.register(&authentication, false).unwrap();
		let matched = authentication
			.users
			.values()
			.find_map(|p| p.budgets.clone())
			.expect("matched budgets");
		let session = WebSocketBudgetSession {
			budgets: vec![policy.settlement(matched)],
			catalog,
			credential_mode,
			seat_id: None,
			spilled_over: false,
		};
		(policy, session)
	}

	#[tokio::test]
	async fn budgeted_responses_ws_tracks_multimodel_lines_and_terminates_on_exhaustion() {
		let (mut server_io, client_io) = tokio::io::duplex(8192);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Responses,
				cache_convention: crate::llm::CacheTokenConvention::InputIncludesCache,
				request_model: crate::strng::literal!("gpt-5"),
				streaming: true,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::from_json(
			r#"{"providers":{"openai":{"models":{
				"gpt-5":{"rates":{"input":"10","output":"20"}},
				"gpt-5-mini":{"rates":{"input":"1","output":"2"}}
			}}}}"#,
		));
		// Token budget of 150 tokens: turn 1 uses 80 (allowed), turn 2 uses 90 (total 170 -> blocked).
		let (policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			150,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;

		let turn1 = serde_json::json!({
			"type": "response.completed",
			"response": {
				"id": "resp_m1",
				"model": "gpt-5",
				"usage": {
					"input_tokens": 50,
					"output_tokens": 30,
					"total_tokens": 80
				}
			}
		});
		let turn2 = serde_json::json!({
			"type": "response.completed",
			"response": {
				"id": "resp_m2",
				"model": "gpt-5-mini",
				"usage": {
					"input_tokens": 60,
					"output_tokens": 30,
					"total_tokens": 90
				}
			}
		});

		server_io
			.write_all(&encode_ws_text_frame(turn1.to_string().as_bytes()))
			.await
			.unwrap();

		let mut wrapped = parser_for_session(
			client_io,
			log.clone(),
			64 * 1024,
			InputFormat::Responses,
			Some(session),
		)
		.await;
		let mut buf = vec![0u8; 4096];
		let n1 = wrapped.read(&mut buf).await.expect("turn 1 passes");
		assert!(n1 > 0);

		let turn2_frame = encode_ws_text_frame(turn2.to_string().as_bytes());
		server_io.write_all(&turn2_frame).await.unwrap();
		drop(server_io);

		let n2 = wrapped
			.read(&mut buf)
			.await
			.expect("triggering terminal frame is preserved before close");
		assert_eq!(&buf[..n2], turn2_frame.as_ref());

		let n3 = wrapped
			.read(&mut buf)
			.await
			.expect("close frame follows the triggering terminal frame");
		assert_eq!(
			&buf[..n3],
			policy_violation_close_frame_bytes("budget exceeded").as_ref()
		);

		let n4 = wrapped
			.read(&mut buf)
			.await
			.expect("mid-session budget exhaustion ends the stream after the close frame");
		assert_eq!(n4, 0, "no bytes may follow the close frame");

		let info = log.take().expect("LLMInfo recorded");
		assert_eq!(info.response.usage_lines.len(), 2);
		assert_eq!(info.response.usage_lines[0].model.as_deref(), Some("gpt-5"));
		assert_eq!(
			info.response.usage_lines[1].model.as_deref(),
			Some("gpt-5-mini")
		);
		let status = policy.status(Some("ws-tenant")).unwrap();
		assert_eq!(status.budgets[0].usage.used, "170");
		assert!(status.budgets[0].usage.exceeded);
	}

	#[tokio::test]
	async fn budgeted_responses_ws_fails_closed_on_oversized_frame() {
		let (mut server_io, client_io) = tokio::io::duplex(8192);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Responses,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (_policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			1000,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;

		let oversized = serde_json::json!({
			"type": "response.output_text.delta",
			"delta": "z".repeat(512),
		})
		.to_string();
		server_io
			.write_all(&encode_ws_text_frame(oversized.as_bytes()))
			.await
			.unwrap();
		drop(server_io);

		let mut wrapped =
			parser_for_session(client_io, log, 128, InputFormat::Responses, Some(session)).await;
		let mut drained = Vec::new();
		wrapped
			.read_to_end(&mut drained)
			.await
			.expect("degraded metering must close with a close frame and end-of-stream");
		assert_eq!(
			drained,
			policy_violation_close_frame_bytes("websocket metering degraded").as_ref()
		);
	}

	fn assert_policy_violation_close_frame(bytes: &[u8], expected_reason: &str) {
		assert!(bytes.len() >= 4, "close frame too short: {bytes:?}");
		assert_eq!(bytes[0], 0x88, "expected FIN + Close opcode");
		let payload_len = (bytes[1] & 0x7f) as usize;
		assert_eq!(bytes[1] & 0x80, 0, "server close frame must be unmasked");
		assert_eq!(bytes.len(), 2 + payload_len);
		assert_eq!(&bytes[2..4], &1008u16.to_be_bytes());
		assert_eq!(std::str::from_utf8(&bytes[4..]).unwrap(), expected_reason);
	}

	#[tokio::test]
	async fn parser_emits_policy_violation_close_frame_and_truncates_long_reason() {
		let long_reason = "ä".repeat(80);
		let encoded = policy_violation_close_frame_bytes(&long_reason);
		assert_eq!(encoded[0], 0x88);
		let payload_len = (encoded[1] & 0x7f) as usize;
		assert!(payload_len <= 125);
		assert_eq!(&encoded[2..4], &1008u16.to_be_bytes());
		assert!(std::str::from_utf8(&encoded[4..]).is_ok());

		// A ReadBuf smaller than the close frame receives it across several reads, then end-of-stream.
		let (mut server_io, client_io) = tokio::io::duplex(8192);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Responses,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));
		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (_policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			10,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;
		let turn = serde_json::json!({
			"type": "response.completed",
			"response": {
				"id": "resp_small_buf",
				"model": "gpt-5",
				"usage": { "input_tokens": 10, "output_tokens": 10, "total_tokens": 20 }
			}
		});
		server_io
			.write_all(&encode_ws_text_frame(turn.to_string().as_bytes()))
			.await
			.unwrap();
		drop(server_io);

		let mut wrapped = parser_for_session(
			client_io,
			log,
			64 * 1024,
			InputFormat::Responses,
			Some(session),
		)
		.await;
		let terminal_frame = encode_ws_text_frame(turn.to_string().as_bytes());
		let mut delivered = Vec::new();
		let mut tiny = [0u8; 4];
		loop {
			let n = wrapped
				.read(&mut tiny)
				.await
				.expect("policy close must end the stream, not fail it");
			if n == 0 {
				break;
			}
			delivered.extend_from_slice(&tiny[..n]);
		}
		assert!(delivered.starts_with(terminal_frame.as_ref()));
		assert_policy_violation_close_frame(&delivered[terminal_frame.len()..], "budget exceeded");
	}

	#[tokio::test]
	async fn guarded_realtime_settles_response_done_and_terminates_both_directions_with_close_frame()
	{
		let (mut client_app, client_proxy) = tokio::io::duplex(16384);
		let (server_proxy, mut server_app) = tokio::io::duplex(16384);

		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Realtime,
				cache_convention: crate::llm::CacheTokenConvention::InputIncludesCache,
				request_model: crate::strng::literal!("gpt-realtime"),
				streaming: true,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			100,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;
		let pi = crate::test_helpers::proxymock::setup_proxy_test("{}")
			.unwrap()
			.pi;
		let empty_guard = || PromptGuard {
			streaming: crate::llm::policy::PromptGuardStreamingMode::Enabled,
			request: Vec::new(),
			response: Vec::new(),
		};
		let proxy_task = tokio::spawn(guarded_realtime_proxy(
			client_proxy,
			server_proxy,
			64 * 1024,
			empty_guard(),
			PolicyClient::new(pi),
			log.clone(),
			::http::HeaderMap::new(),
			None,
			crate::telemetry::log::GuardrailLog::default(),
			Some(session),
		));

		let turn1 = serde_json::json!({
			"type": "response.done",
			"event_id": "evt_1",
			"response": {
				"id": "resp_rt_1",
				"object": "realtime.response",
				"status": "completed",
				"output": [],
				"usage": {
					"input_tokens": 40,
					"output_tokens": 20,
					"total_tokens": 60
				}
			}
		});
		let turn1_frame = encode_ws_text_frame(turn1.to_string().as_bytes());
		server_app.write_all(&turn1_frame).await.unwrap();

		let mut client_buf = vec![0u8; 8192];
		let n1 = client_app.read(&mut client_buf).await.unwrap();
		assert_eq!(&client_buf[..n1], turn1_frame.as_ref());

		let turn2 = serde_json::json!({
			"type": "response.done",
			"event_id": "evt_2",
			"response": {
				"id": "resp_rt_2",
				"object": "realtime.response",
				"status": "completed",
				"output": [],
				"usage": {
					"input_tokens": 30,
					"output_tokens": 25,
					"total_tokens": 55
				}
			}
		});
		let turn3 = serde_json::json!({
			"type": "response.output_text.delta",
			"delta": "should never be forwarded"
		});
		let turn2_frame = encode_ws_text_frame(turn2.to_string().as_bytes());
		server_app.write_all(&turn2_frame).await.unwrap();
		server_app
			.write_all(&encode_ws_text_frame(turn3.to_string().as_bytes()))
			.await
			.unwrap();

		let mut remaining_client = Vec::new();
		client_app.read_to_end(&mut remaining_client).await.unwrap();
		assert!(
			remaining_client.starts_with(turn2_frame.as_ref()),
			"settled terminal frame must be forwarded before close frame"
		);
		assert_policy_violation_close_frame(&remaining_client[turn2_frame.len()..], "budget exceeded");

		// Both directions must be closed once the close frame is emitted.
		let mut server_drain = Vec::new();
		server_app.read_to_end(&mut server_drain).await.unwrap();
		assert!(server_drain.is_empty());

		proxy_task.await.unwrap();

		let status = policy.status(Some("ws-tenant")).unwrap();
		assert_eq!(status.budgets[0].usage.used, "115");
		assert!(status.budgets[0].usage.exceeded);
	}

	#[tokio::test]
	async fn guarded_realtime_terminates_with_close_frame_on_degraded_metering() {
		let (mut client_app, client_proxy) = tokio::io::duplex(16384);
		let (server_proxy, mut server_app) = tokio::io::duplex(16384);

		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Realtime,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (_policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			1000,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;
		let pi = crate::test_helpers::proxymock::setup_proxy_test("{}")
			.unwrap()
			.pi;
		let proxy_task = tokio::spawn(guarded_realtime_proxy(
			client_proxy,
			server_proxy,
			128,
			PromptGuard {
				streaming: crate::llm::policy::PromptGuardStreamingMode::Enabled,
				request: Vec::new(),
				response: Vec::new(),
			},
			PolicyClient::new(pi),
			log,
			::http::HeaderMap::new(),
			None,
			crate::telemetry::log::GuardrailLog::default(),
			Some(session),
		));

		let oversized = serde_json::json!({
			"type": "response.output_text.delta",
			"delta": "z".repeat(512),
		})
		.to_string();
		server_app
			.write_all(&encode_ws_text_frame(oversized.as_bytes()))
			.await
			.unwrap();

		let mut client_drained = Vec::new();
		client_app.read_to_end(&mut client_drained).await.unwrap();
		assert_policy_violation_close_frame(&client_drained, "websocket metering degraded");

		let mut server_drain = Vec::new();
		server_app.read_to_end(&mut server_drain).await.unwrap();
		assert!(server_drain.is_empty());

		proxy_task.await.unwrap();
	}

	#[tokio::test]
	async fn parser_delivers_multiread_terminal_event_followed_by_frame_aligned_close() {
		let (mut server_io, client_io) = tokio::io::duplex(16384);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Responses,
				cache_convention: crate::llm::CacheTokenConvention::InputIncludesCache,
				request_model: crate::strng::literal!("gpt-5"),
				streaming: true,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (_policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			50,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;

		let terminal = serde_json::json!({
			"type": "response.completed",
			"padding": "p".repeat(4200),
			"response": {
				"id": "resp_4k_terminal",
				"model": "gpt-5",
				"usage": {
					"input_tokens": 40,
					"output_tokens": 30,
					"total_tokens": 70
				}
			}
		});
		let terminal_frame = encode_ws_text_frame(terminal.to_string().as_bytes());
		assert!(terminal_frame.len() > 4096);
		let trailing_next_frame =
			encode_ws_text_frame(br#"{"type":"response.output_text.delta","delta":"must be stripped"}"#);
		let mut wire = BytesMut::from(terminal_frame.as_ref());
		// Append partial trailing bytes of a subsequent frame in the same final write.
		wire.extend_from_slice(&trailing_next_frame[..16]);

		let writer = tokio::spawn(async move {
			for chunk in wire.chunks(900) {
				server_io.write_all(chunk).await.unwrap();
				tokio::task::yield_now().await;
			}
		});

		let mut wrapped = parser_for_session(
			client_io,
			log,
			64 * 1024,
			InputFormat::Responses,
			Some(session),
		)
		.await;
		let mut delivered = Vec::new();
		let mut read_buf = [0u8; 1024];
		loop {
			let n = wrapped
				.read(&mut read_buf)
				.await
				.expect("policy close must end the stream after the close frame, not fail it");
			if n == 0 {
				break;
			}
			delivered.extend_from_slice(&read_buf[..n]);
		}
		writer.await.unwrap();

		let expected_close = policy_violation_close_frame_bytes("budget exceeded");
		assert_eq!(
			delivered.len(),
			terminal_frame.len() + expected_close.len(),
			"delivered bytes must contain exact terminal frame and close frame with zero trailing bytes"
		);
		let mut decoder = WsFrameAccumulator::new(64 * 1024);
		decoder.push(&delivered);
		let frames = decoder.drain_frames().unwrap();
		assert_eq!(frames.len(), 2);
		assert!(matches!(
			&frames[0],
			WsCompletedFrame::Text { raw, .. } if raw == &terminal_frame
		));
		match &frames[1] {
			WsCompletedFrame::Other { raw } => {
				assert_policy_violation_close_frame(raw, "budget exceeded");
			},
			WsCompletedFrame::Text { .. } => panic!("expected close frame after terminal event"),
		}
	}

	async fn assert_proxy_metered_closes_both_directions(input_format: InputFormat) {
		let (mut client_app, client_proxy) = tokio::io::duplex(16384);
		let (server_proxy, mut server_app) = tokio::io::duplex(16384);

		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format,
				cache_convention: crate::llm::CacheTokenConvention::InputIncludesCache,
				request_model: crate::strng::literal!("gpt-5"),
				streaming: true,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			100,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;

		let proxy_task = tokio::spawn(proxy_metered_websocket(
			client_proxy,
			server_proxy,
			log,
			64 * 1024,
			input_format,
			Some(session),
		));

		let make_turn = |id: &str, input: u64, output: u64| match input_format {
			InputFormat::Responses => serde_json::json!({
				"type": "response.completed",
				"response": {
					"id": id,
					"model": "gpt-5",
					"usage": {
						"input_tokens": input,
						"output_tokens": output,
						"total_tokens": input + output
					}
				}
			}),
			InputFormat::Realtime => serde_json::json!({
				"type": "response.done",
				"event_id": id,
				"response": {
					"id": id,
					"object": "realtime.response",
					"status": "completed",
					"output": [],
					"usage": {
						"input_tokens": input,
						"output_tokens": output,
						"total_tokens": input + output
					}
				}
			}),
			_ => unreachable!(),
		};

		let client_turn1 = encode_ws_text_frame_masked(br#"{"type":"ping"}"#, [1, 2, 3, 4]);
		client_app.write_all(&client_turn1).await.unwrap();
		let mut upstream_buf = vec![0u8; 4096];
		let u1 = server_app.read(&mut upstream_buf).await.unwrap();
		assert_eq!(&upstream_buf[..u1], client_turn1.as_ref());

		let turn1_frame = encode_ws_text_frame(make_turn("turn_1", 40, 20).to_string().as_bytes());
		server_app.write_all(&turn1_frame).await.unwrap();
		let mut client_buf = vec![0u8; 8192];
		let c1 = client_app.read(&mut client_buf).await.unwrap();
		assert_eq!(&client_buf[..c1], turn1_frame.as_ref());

		let turn2_frame = encode_ws_text_frame(make_turn("turn_2", 30, 25).to_string().as_bytes());
		let trailing =
			encode_ws_text_frame(br#"{"type":"response.output_text.delta","delta":"never delivered"}"#);
		let mut exceed_batch = BytesMut::from(turn2_frame.as_ref());
		exceed_batch.extend_from_slice(&trailing[..12]);
		server_app.write_all(&exceed_batch).await.unwrap();

		let mut remaining_client = Vec::new();
		client_app.read_to_end(&mut remaining_client).await.unwrap();
		let expected_close = policy_violation_close_frame_bytes("budget exceeded");
		assert_eq!(
			remaining_client.len(),
			turn2_frame.len() + expected_close.len()
		);
		assert!(remaining_client.starts_with(turn2_frame.as_ref()));
		assert_policy_violation_close_frame(&remaining_client[turn2_frame.len()..], "budget exceeded");

		let mut server_drain = Vec::new();
		server_app.read_to_end(&mut server_drain).await.unwrap();
		assert!(server_drain.is_empty());

		let post_close_client_frame =
			encode_ws_text_frame_masked(br#"{"type":"after_close"}"#, [9, 8, 7, 6]);
		let write_res = client_app.write_all(&post_close_client_frame).await;
		assert!(
			write_res.is_err(),
			"subsequent client writes must fail after bidirectional shutdown"
		);

		proxy_task.await.unwrap();

		let status = policy.status(Some("ws-tenant")).unwrap();
		assert_eq!(status.budgets[0].usage.used, "115");
		assert!(status.budgets[0].usage.exceeded);
	}

	#[tokio::test]
	async fn proxy_metered_websocket_closes_both_directions_on_budget_exceed() {
		assert_proxy_metered_closes_both_directions(InputFormat::Responses).await;
		assert_proxy_metered_closes_both_directions(InputFormat::Realtime).await;
	}

	#[tokio::test]
	async fn proxy_metered_websocket_multiread_oversized_frame_terminates_without_mid_payload_close_frame()
	 {
		let (mut client_app, client_proxy) = tokio::io::duplex(16384);
		let (server_proxy, mut server_app) = tokio::io::duplex(16384);

		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Responses,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (_policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			1000,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;

		let proxy_task = tokio::spawn(proxy_metered_websocket(
			client_proxy,
			server_proxy,
			log,
			128,
			InputFormat::Responses,
			Some(session),
		));

		let oversized_payload = serde_json::json!({
			"type": "response.output_text.delta",
			"delta": "z".repeat(512),
		})
		.to_string();
		let oversized_frame = encode_ws_text_frame(oversized_payload.as_bytes());
		// First read delivers only the first 2 header bytes (0x81, 0x7e) so the frame length
		// is not yet known; those 2 bytes are forwarded to the client.
		server_app.write_all(&oversized_frame[..2]).await.unwrap();
		let mut first_read = [0u8; 64];
		let n1 = client_app.read(&mut first_read).await.unwrap();
		assert_eq!(&first_read[..n1], &oversized_frame[..2]);

		// Second read reveals payload_length > frame_limit (128). Must terminate immediately
		// without injecting a 1008 close frame mid-frame/mid-payload, and close both sides.
		server_app.write_all(&oversized_frame[2..]).await.unwrap();
		let mut remaining_client = Vec::new();
		client_app.read_to_end(&mut remaining_client).await.unwrap();
		assert!(
			remaining_client.is_empty(),
			"must not inject close frame mid-payload after partial frame bytes were forwarded: {remaining_client:?}"
		);

		let mut server_drain = Vec::new();
		server_app.read_to_end(&mut server_drain).await.unwrap();
		assert!(server_drain.is_empty());

		let post_close_write = client_app
			.write_all(&encode_ws_text_frame_masked(
				br#"{"type":"after"}"#,
				[1, 2, 3, 4],
			))
			.await;
		assert!(post_close_write.is_err());

		proxy_task.await.unwrap();
	}

	#[tokio::test]
	async fn guarded_realtime_settles_terminal_frame_before_trailing_degraded_frame() {
		let (mut client_app, client_proxy) = tokio::io::duplex(16384);
		let (server_proxy, mut server_app) = tokio::io::duplex(16384);

		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Realtime,
				cache_convention: crate::llm::CacheTokenConvention::InputIncludesCache,
				request_model: crate::strng::literal!("gpt-realtime"),
				streaming: true,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			100,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;
		let pi = crate::test_helpers::proxymock::setup_proxy_test("{}")
			.unwrap()
			.pi;
		let proxy_task = tokio::spawn(guarded_realtime_proxy(
			client_proxy,
			server_proxy,
			512,
			PromptGuard {
				streaming: crate::llm::policy::PromptGuardStreamingMode::Enabled,
				request: Vec::new(),
				response: Vec::new(),
			},
			PolicyClient::new(pi),
			log,
			::http::HeaderMap::new(),
			None,
			crate::telemetry::log::GuardrailLog::default(),
			Some(session),
		));

		let terminal = serde_json::json!({
			"type": "response.done",
			"event_id": "evt_1",
			"response": {
				"id": "resp_rt_1",
				"object": "realtime.response",
				"status": "completed",
				"output": [],
				"usage": {
					"input_tokens": 60,
					"output_tokens": 50,
					"total_tokens": 110
				}
			}
		});
		let terminal_frame = encode_ws_text_frame(terminal.to_string().as_bytes());
		assert!(terminal_frame.len() < 512);
		let trailing_oversized = encode_ws_text_frame(
			serde_json::json!({
				"type": "response.output_text.delta",
				"delta": "x".repeat(700),
			})
			.to_string()
			.as_bytes(),
		);
		let mut batch = BytesMut::from(terminal_frame.as_ref());
		batch.extend_from_slice(&trailing_oversized);
		server_app.write_all(&batch).await.unwrap();

		let mut client_drained = Vec::new();
		client_app.read_to_end(&mut client_drained).await.unwrap();
		assert!(client_drained.starts_with(terminal_frame.as_ref()));
		assert_policy_violation_close_frame(&client_drained[terminal_frame.len()..], "budget exceeded");

		let mut server_drain = Vec::new();
		server_app.read_to_end(&mut server_drain).await.unwrap();
		assert!(server_drain.is_empty());

		proxy_task.await.unwrap();

		let status = policy.status(Some("ws-tenant")).unwrap();
		assert_eq!(status.budgets[0].usage.used, "110");
		assert!(status.budgets[0].usage.exceeded);
	}

	#[tokio::test]
	async fn parser_preserves_preceding_valid_frame_before_trailing_oversized_frame_close() {
		let (mut server_io, client_io) = tokio::io::duplex(16384);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Responses,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (_policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			1000,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;

		let valid_delta = encode_ws_text_frame(
			serde_json::json!({
				"type": "response.output_text.delta",
				"delta": "hello",
			})
			.to_string()
			.as_bytes(),
		);
		let oversized = encode_ws_text_frame(
			serde_json::json!({
				"type": "response.output_text.delta",
				"delta": "z".repeat(512),
			})
			.to_string()
			.as_bytes(),
		);
		let mut batch = BytesMut::from(valid_delta.as_ref());
		batch.extend_from_slice(&oversized);
		server_io.write_all(&batch).await.unwrap();
		drop(server_io);

		let mut wrapped =
			parser_for_session(client_io, log, 128, InputFormat::Responses, Some(session)).await;
		let mut drained = Vec::new();
		wrapped
			.read_to_end(&mut drained)
			.await
			.expect("must end the stream after delivering preceding valid frame and close frame");
		let expected_close = policy_violation_close_frame_bytes("websocket metering degraded");
		assert_eq!(drained.len(), valid_delta.len() + expected_close.len());
		assert!(drained.starts_with(valid_delta.as_ref()));
		assert_policy_violation_close_frame(
			&drained[valid_delta.len()..],
			"websocket metering degraded",
		);
	}

	const BACKPRESSURE_TEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

	fn padded_over_budget_terminal_event(
		input_format: InputFormat,
		padding_len: usize,
	) -> serde_json::Value {
		let padding = "p".repeat(padding_len);
		let usage = serde_json::json!({
			"input_tokens": 300,
			"output_tokens": 100,
			"total_tokens": 400
		});
		match input_format {
			InputFormat::Responses => serde_json::json!({
				"type": "response.completed",
				"padding": padding,
				"response": {
					"id": "resp_backpressure",
					"model": "gpt-5",
					"usage": usage
				}
			}),
			InputFormat::Realtime => serde_json::json!({
				"type": "response.done",
				"event_id": "evt_backpressure",
				"padding": padding,
				"response": {
					"id": "resp_backpressure",
					"object": "realtime.response",
					"status": "completed",
					"output": [],
					"usage": usage
				}
			}),
			_ => unreachable!(),
		}
	}

	/// Drives `proxy_metered_websocket` with a client-facing pipe smaller than the over-budget
	/// terminal event, so the upstream-to-client copy has unwritten bytes buffered when the parser
	/// signals the policy close. The client must still receive the whole terminal event, then the
	/// 1008 close frame, then end-of-stream, and the upstream side must see the session close.
	async fn assert_policy_close_survives_backed_up_client_pipe(
		input_format: InputFormat,
		client_pipe_capacity: usize,
		padding_len: usize,
		client_read_delay: std::time::Duration,
	) {
		let (mut client_app, client_proxy) = tokio::io::duplex(client_pipe_capacity);
		let (server_proxy, mut server_app) = tokio::io::duplex(64 * 1024);

		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format,
				cache_convention: crate::llm::CacheTokenConvention::InputIncludesCache,
				request_model: crate::strng::literal!("gpt-5"),
				streaming: true,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));

		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			100,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;

		let proxy_task = tokio::spawn(proxy_metered_websocket(
			client_proxy,
			server_proxy,
			log,
			64 * 1024,
			input_format,
			Some(session),
		));

		let terminal_frame = encode_ws_text_frame(
			padded_over_budget_terminal_event(input_format, padding_len)
				.to_string()
				.as_bytes(),
		);
		assert!(
			terminal_frame.len() > client_pipe_capacity,
			"terminal event must not fit in the client pipe"
		);
		server_app.write_all(&terminal_frame).await.unwrap();

		tokio::time::sleep(client_read_delay).await;
		let mut delivered = Vec::new();
		tokio::time::timeout(
			BACKPRESSURE_TEST_DEADLINE,
			client_app.read_to_end(&mut delivered),
		)
		.await
		.expect("client must reach end-of-stream after the policy close")
		.expect("client read must not fail");

		let expected_close = policy_violation_close_frame_bytes("budget exceeded");
		assert_eq!(
			delivered.len(),
			terminal_frame.len() + expected_close.len(),
			"client must receive the whole terminal event and the close frame ({input_format:?}, pipe {client_pipe_capacity})"
		);
		let mut decoder = WsFrameAccumulator::new(64 * 1024);
		decoder.push(&delivered);
		let frames = decoder.drain_frames().unwrap();
		assert_eq!(frames.len(), 2);
		assert!(matches!(
			&frames[0],
			WsCompletedFrame::Text { raw, .. } if raw == &terminal_frame
		));
		match &frames[1] {
			WsCompletedFrame::Other { raw } => {
				assert_policy_violation_close_frame(raw, "budget exceeded");
			},
			WsCompletedFrame::Text { .. } => panic!("expected close frame after terminal event"),
		}

		let mut server_drain = Vec::new();
		tokio::time::timeout(
			BACKPRESSURE_TEST_DEADLINE,
			server_app.read_to_end(&mut server_drain),
		)
		.await
		.expect("upstream side must observe the session closing")
		.unwrap();
		assert!(server_drain.is_empty());

		let post_close_write = client_app
			.write_all(&encode_ws_text_frame_masked(
				br#"{"type":"after_close"}"#,
				[9, 8, 7, 6],
			))
			.await;
		assert!(
			post_close_write.is_err(),
			"client writes must not be forwarded after the policy close"
		);

		tokio::time::timeout(BACKPRESSURE_TEST_DEADLINE, proxy_task)
			.await
			.expect("proxy must finish after the policy close")
			.unwrap();

		let status = policy.status(Some("ws-tenant")).unwrap();
		assert_eq!(status.budgets[0].usage.used, "400");
		assert!(status.budgets[0].usage.exceeded);
	}

	#[tokio::test]
	async fn policy_close_delivers_terminal_event_and_close_frame_through_small_client_pipe() {
		for input_format in [InputFormat::Responses, InputFormat::Realtime] {
			assert_policy_close_survives_backed_up_client_pipe(
				input_format,
				256,
				4 * 1024,
				std::time::Duration::ZERO,
			)
			.await;
		}
	}

	#[tokio::test]
	async fn policy_close_delivers_terminal_event_and_close_frame_to_slow_reading_client() {
		for input_format in [InputFormat::Responses, InputFormat::Realtime] {
			assert_policy_close_survives_backed_up_client_pipe(
				input_format,
				4096,
				6 * 1024,
				std::time::Duration::from_millis(200),
			)
			.await;
		}
	}

	#[tokio::test]
	async fn parser_hands_close_frame_across_reads_smaller_than_the_frame_then_ends_stream() {
		let (mut server_io, client_io) = tokio::io::duplex(16384);
		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format: InputFormat::Responses,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));
		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (_policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			100,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;
		let terminal_frame = encode_ws_text_frame(
			padded_over_budget_terminal_event(InputFormat::Responses, 64)
				.to_string()
				.as_bytes(),
		);
		server_io.write_all(&terminal_frame).await.unwrap();

		let cancel = CancellationToken::new();
		let mut parser = Parser {
			inner: client_io,
			frames: WsFrameAccumulator::new(64 * 1024),
			log,
			input_format: Some(InputFormat::Responses),
			session_budgets: Some(session),
			read_side: ReadSideState::Forwarding,
			cancel: Some(cancel.clone()),
		};

		let mut event_buf = vec![0u8; 8192];
		let n = tokio::time::timeout(BACKPRESSURE_TEST_DEADLINE, parser.read(&mut event_buf))
			.await
			.unwrap()
			.expect("terminal event is delivered before the close");
		assert_eq!(&event_buf[..n], terminal_frame.as_ref());
		assert!(parser.policy_closed());
		assert!(
			cancel.is_cancelled(),
			"client-to-upstream direction must be cancelled as soon as the close is decided"
		);

		let expected_close = policy_violation_close_frame_bytes("budget exceeded");
		let mut close_bytes = Vec::new();
		let mut small = [0u8; 3];
		while close_bytes.len() < expected_close.len() {
			let n = tokio::time::timeout(BACKPRESSURE_TEST_DEADLINE, parser.read(&mut small))
				.await
				.unwrap()
				.expect("close frame must be handed over in pieces, not replaced by an error");
			assert!(
				n > 0,
				"end-of-stream before the whole close frame was handed over"
			);
			close_bytes.extend_from_slice(&small[..n]);
		}
		assert_eq!(close_bytes, expected_close.as_ref());
		assert_policy_violation_close_frame(&close_bytes, "budget exceeded");
		assert!(parser.policy_closed());
		assert!(cancel.is_cancelled());

		for _ in 0..2 {
			let n = tokio::time::timeout(BACKPRESSURE_TEST_DEADLINE, parser.read(&mut small))
				.await
				.expect("reads after the close frame must not wait on upstream")
				.expect("reads after the close frame must end the stream, not fail");
			assert_eq!(n, 0);
		}
	}

	/// Size of the buffer `tokio::io::copy` reads into. When the read that decides a policy close
	/// leaves fewer free bytes in it than the close frame needs, the copy's read-ahead takes only
	/// part of the close frame and does not read again until the client drains the buffer.
	const COPY_BUFFER_SIZE: usize = 8 * 1024;

	/// Encodes an over-budget terminal event whose whole frame is exactly `frame_len` bytes.
	fn over_budget_terminal_frame_of_len(input_format: InputFormat, frame_len: usize) -> Bytes {
		let frame_len_with_padding = |padding_len: usize| {
			encode_ws_text_frame(
				padded_over_budget_terminal_event(input_format, padding_len)
					.to_string()
					.as_bytes(),
			)
		};
		let base = 1024;
		let base_len = frame_len_with_padding(base).len();
		let frame = frame_len_with_padding(base + frame_len - base_len);
		assert_eq!(frame.len(), frame_len);
		frame
	}

	/// The client never reads while the policy close is decided, so the upstream-to-client copy is
	/// stuck with its buffer full. A request the client writes afterwards must not reach the
	/// upstream, and once the client starts reading it must still receive the whole terminal event
	/// and the close frame.
	async fn assert_policy_close_stops_client_requests_while_client_is_not_reading(
		input_format: InputFormat,
		terminal_frame_len: usize,
	) {
		let (mut client_app, client_proxy) = tokio::io::duplex(256);
		let (server_proxy, mut server_app) = tokio::io::duplex(64 * 1024);

		let log = AsyncLog::default();
		log.store(Some(LLMInfo::new(
			LLMRequest {
				input_format,
				cache_convention: crate::llm::CacheTokenConvention::InputIncludesCache,
				request_model: crate::strng::literal!("gpt-5"),
				streaming: true,
				provider: crate::strng::literal!("openai"),
				..Default::default()
			},
			LLMResponse::default(),
		)));
		let catalog = Arc::new(crate::llm::catalog::ModelCatalog::default());
		let (_policy, session) = make_budget_session(
			"Paid",
			"Tokens",
			100,
			catalog,
			crate::llm::CredentialBillingMode::VaultedApiKey,
		)
		.await;

		let proxy_task = tokio::spawn(proxy_metered_websocket(
			client_proxy,
			server_proxy,
			log,
			64 * 1024,
			input_format,
			Some(session),
		));

		let terminal_frame = over_budget_terminal_frame_of_len(input_format, terminal_frame_len);
		server_app.write_all(&terminal_frame).await.unwrap();

		// Let the proxy read the terminal event and decide the close while the client is not reading.
		tokio::time::sleep(std::time::Duration::from_millis(300)).await;
		let request = encode_ws_text_frame_masked(br#"{"type":"response.create"}"#, [1, 2, 3, 4]);
		tokio::time::timeout(BACKPRESSURE_TEST_DEADLINE, client_app.write_all(&request))
			.await
			.expect("client request write must not hang")
			.expect("client request write");

		let mut upstream_buf = vec![0u8; 1024];
		let n = tokio::time::timeout(
			BACKPRESSURE_TEST_DEADLINE,
			server_app.read(&mut upstream_buf),
		)
		.await
		.expect("upstream read must reach end-of-stream after the policy close")
		.unwrap();
		assert_eq!(
			n,
			0,
			"client request reached the upstream after the policy close ({input_format:?}, terminal frame {terminal_frame_len} bytes, {} bytes free in the copy buffer)",
			COPY_BUFFER_SIZE.saturating_sub(terminal_frame_len)
		);

		let mut delivered = Vec::new();
		tokio::time::timeout(
			BACKPRESSURE_TEST_DEADLINE,
			client_app.read_to_end(&mut delivered),
		)
		.await
		.expect("client must reach end-of-stream once it reads")
		.expect("client read must not fail");
		let expected_close = policy_violation_close_frame_bytes("budget exceeded");
		assert_eq!(delivered.len(), terminal_frame.len() + expected_close.len());
		let mut decoder = WsFrameAccumulator::new(64 * 1024);
		decoder.push(&delivered);
		let frames = decoder.drain_frames().unwrap();
		assert_eq!(frames.len(), 2);
		assert!(matches!(
			&frames[0],
			WsCompletedFrame::Text { raw, .. } if raw == &terminal_frame
		));
		match &frames[1] {
			WsCompletedFrame::Other { raw } => {
				assert_policy_violation_close_frame(raw, "budget exceeded");
			},
			WsCompletedFrame::Text { .. } => panic!("expected close frame after terminal event"),
		}

		tokio::time::timeout(BACKPRESSURE_TEST_DEADLINE, proxy_task)
			.await
			.expect("proxy must finish after the policy close")
			.unwrap();
	}

	#[tokio::test]
	async fn policy_close_stops_forwarding_client_requests_while_client_is_not_reading() {
		let close_frame_len = policy_violation_close_frame_bytes("budget exceeded").len();
		let terminal_frame_lens = [
			// Five bytes free in the copy buffer: only a sliver of the close frame is read ahead.
			COPY_BUFFER_SIZE - 5,
			// One byte short of room for the whole close frame.
			COPY_BUFFER_SIZE - (close_frame_len - 1),
			// Exactly enough room for the whole close frame.
			COPY_BUFFER_SIZE - close_frame_len,
			// Plenty of room.
			6000,
		];
		for input_format in [InputFormat::Responses, InputFormat::Realtime] {
			for terminal_frame_len in terminal_frame_lens {
				assert_policy_close_stops_client_requests_while_client_is_not_reading(
					input_format,
					terminal_frame_len,
				)
				.await;
			}
		}
	}
}

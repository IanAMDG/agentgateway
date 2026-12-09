# OAuth Subscription Passthrough & `ext_authz` Seat Pooling Contract

This document specifies how Agentgateway authenticates caller-supplied OAuth subscriptions (`SeatPassthrough`), how an external `ext_authz` control-plane service leases pooled subscription seats (`SeatPool`), and how Agentgateway isolates health, billing budgets, header hygiene, WebSocket metering, and `429` / pool-exhausted failover to vaulted API keys (`Paid` / `VaultedApiKey`).

## 1. Credential Modes & Header Contract

Agentgateway classifies every upstream LLM attempt with `CredentialBillingMode`:

| Mode | Wire value | Source of upstream credential | Billing bucket |
| --- | --- | --- | --- |
| `VaultedApiKey` | `vaulted_api_key` | Static/vaulted backend secret (`backendAuth.key`, cloud IAM, etc.) | `Paid` (`All`) |
| `SeatPassthrough` | `seat_passthrough` | Untrusted caller header (e.g. `x-upstream-authorization`) | `Seat` (`All`) |
| `SeatPool` | `seat_pool` | Pooled seat injected by a trusted `ext_authz` allow response | `Seat` (`All`) |

### Inbound vs. Upstream Headers

Because standard OpenAI/Anthropic clients use `Authorization` for API keys and gateway virtual keys, `backendAuth.subscriptionPassthrough` decouples gateway auth from upstream auth:

1. **Gateway auth header** (default `x-gateway-key`): authenticated at the route via `apiKey` (or JWT). `apiKey` removes its own header after verification, `stripGatewayHeaders` (default `["x-gateway-key"]`) strips gateway credential headers on subscription attempts, and `AIBackend::subscription_strip_headers` strips them unconditionally whenever a non-subscription provider is selected.
2. **Upstream subscription header** (`sourceHeader`, default `x-upstream-authorization`): carries the OAuth token supplied by the caller or injected by `ext_authz`. Agentgateway validates `requiredPrefix` (for example `sk-ant-oat` for Anthropic OAuth subscription tokens, or `eyJ` for a lightweight JWT-like base64url JSON prefix check — note that `requiredPrefix` inspects only the raw token prefix and does not verify JWT signatures or OAuth claims/scopes), strips `sourceHeader` when `stripSourceHeader: true` (default), and writes the credential to `targetLocation` (default HTTP `Authorization: Bearer ...`).
3. **Provider companion headers** (`passthroughHeaders`, e.g. `chatgpt-account-id`, `anthropic-beta`, `anthropic-version`): preserved on subscription passthrough attempts and stripped unconditionally before calling any non-subscription provider.
4. **Sensitive-header redaction:** `authorization`, `proxy-authorization`, `x-upstream-authorization`, and `x-gateway-key` are marked sensitive by default so trace and debug output redacts them. Subscription-capable routes and backends also mark configured `sourceHeader`, `stripGatewayHeaders`, `poolModeHeader`, and `seatIdHeader` names as sensitive. Additional custom header names can be added via `config.sensitiveHeaders`.
5. **Config-load validation:** Agentgateway rejects contradictory `subscriptionPassthrough` settings at config load: empty/whitespace `requiredPrefix`, `requiredPrefix` paired with `requireCredential: false`, `poolModeHeader` or `seatIdHeader` matching `sourceHeader` or each other, `sourceHeader` listed in `stripGatewayHeaders`, and `passthroughHeaders` overlapping `authorization`, `sourceHeader`, `stripGatewayHeaders`, `poolModeHeader`, or `seatIdHeader`.

## 2. `ext_authz` Seat-Pool Wire Protocol (HTTP & gRPC)

An external seat-pool allocator implements Envoy-compatible `ext_authz` over either **HTTP** (`protocol.http`) or **gRPC** (`protocol.grpc`).

### Forwarding Caller Identity

When `apiKey` runs before `extAuthz`, `apiKey` strips `x-gateway-key`, and HTTP `extAuthz` forwards only `Authorization` by default unless `includeRequestHeaders` or `addRequestHeaders` is configured. Configure `addRequestHeaders` (for example `x-tenant-id: apiKey.name`) so the seat-pool allocator receives caller or tenant identity after gateway key verification.

### `Allow` Response Headers

When the pool grants a lease on an `Allow` (`200 OK` HTTP / `OK` gRPC) decision, it injects the following response headers onto the gateway request (for HTTP `ext_authz`, list them in `includeResponseHeaders`):

| Header name | Required | Example | Purpose |
| --- | --- | --- | --- |
| `x-upstream-authorization` | Yes (when leasing) | `Bearer eyJ...` | Pooled OAuth access token (or `Bearer sk-ant-oat...`) |
| `x-gateway-credential-mode` | Yes (`seat_pool` or `pool_exhausted`) | `seat_pool` | Promotes billing telemetry to `seat_pool`, or signals `pool_exhausted` |
| `x-gateway-seat-id` | Recommended | `seat-42` | Opaque leased seat identifier surfaced in `llm.seatId` telemetry |
| `chatgpt-account-id` | Provider-specific | `acct_1234` | OpenAI ChatGPT Codex workspace/account selector |
| `anthropic-beta` | Provider-specific | `oauth-2025-04-20` | Anthropic OAuth beta flag when required by endpoint |

### Pool Exhaustion & Failure Decisions

- **Hard deny / quota blocked:** return `403` / `429` (`DeniedHttpResponse`) from `ext_authz` directly.
- **No pooled seat available (failover to vaulted API key):** return an `Allow` decision injecting `x-gateway-credential-mode: pool_exhausted` (or the configured `poolModeHeader`, matched ASCII case-insensitively). When `ext_authz` runs at the gateway or route stage, Agentgateway excludes every `subscriptionPassthrough` provider from provider selection for that request and falls back immediately to Priority Group 1 (`VaultedApiKey`) without triggering health eviction, tagging `llm.seatSkipped = true` and `llm.spilledOver = true`. (If `ext_authz` runs at the backend stage after provider selection, `pool_exhausted` returns `NoHealthyEndpoints` so retry advances to the next priority group.)
- **Missing or invalid credential (`requireCredential: true`):** omitting `x-upstream-authorization` when `requireCredential: true` (the default) fails closed with a **non-retryable `401 Unauthorized`** (`ProxyResponseReason::SubscriptionAuth`). The gateway returns `401` to the client and does **not** fall back to the vault.
- **Non-caching of pooled credential responses:** `ext_authz` never inserts an `Allow` response into `extAuthz.cache` when the response injects `x-upstream-authorization` or `x-gateway-credential-mode` (case-insensitive), preventing pooled bearer tokens or seat modes from being replayed from cache across requests or tenants.

## 3. Anti-Spoofing Invariant

Untrusted callers must never be able to self-tag requests as pooled seats or forge seat IDs in logs and budgets:

1. **Single-boundary ingress strip & stage preservation:** `apply_gateway_policies` strips client-supplied `x-gateway-credential-mode` and `x-gateway-seat-id` before the first `ext_authz` stage (gateway `ext_authz`). At route and backend `ext_authz` stages, `strip_untrusted_seat_headers` removes both default names and any configured custom `poolModeHeader` / `seatIdHeader` names **only if** they are not already present in `ExtAuthzInjectedHeaders`, preserving values injected by an earlier `ext_authz` stage while blocking client spoofing.
2. **Typed `(HeaderName, HeaderValue)` trust extension:** `http::ext_authz` records the exact `(HeaderName, HeaderValue)` pairs applied by an `Allow` decision into the request-scoped `ExtAuthzInjectedHeaders` extension across:
   - live HTTP `ext_authz` (`includeResponseHeaders`),
   - live gRPC `ext_authz` (mutation-action-aware: respects Envoy `HeaderAppendAction` so non-applied `ADD_IF_ABSENT` values are not recorded, and `headers_to_remove` deletes matching entries), and
   - cached `Allow` responses (`CachedHttpPolicyResponse::Allow` and `CachedGrpcPolicyResponse::Allow`).
3. **Authoritative extension lookup:** `apply_subscription_passthrough` and `is_pool_exhausted` remove `poolModeHeader` and `seatIdHeader` from the mutable request headers and read the mode and `seat_id` exclusively from `ExtAuthzInjectedHeaders`. When resolving `sourceHeader`, `apply_subscription_passthrough` also prefers the exact value recorded in `ExtAuthzInjectedHeaders` over any inbound request header. A caller sending `x-upstream-authorization` without `ext_authz` injection always remains `SeatPassthrough` with `seat_id = None`.

## 4. Per-Request `429` Spillover, Header Hygiene & Health Isolation

Seat tokens belong to individual users or short-lived pool leases. One seat hitting upstream `429`, `401`, or `403` does **not** mean the upstream provider (`chatgpt.com` or `api.anthropic.com`) is unhealthy for other callers:

- **Gateway vs. upstream health isolation:** Gateway-generated rejections where the upstream never responded (`!log.upstream_responded`, such as local `401` missing-credential or local `429` budget rejections) never evict providers. For upstream responses, `DropOnLog::eviction_unhealthy` skips endpoint health eviction on `429`/`401`/`403` whenever `credential_mode != VaultedApiKey` (while keeping `5xx` and transport failures unhealthy).
- **Per-request failover & direct-to-vault tracking:** Within a single failing request, `httpproxy` excludes already-attempted provider names (plus any `pool_exhausted` seat providers) via `AIBackend::select_provider_excluding`, letting retry attempt 1 advance from Priority Group 0 (`SeatPassthrough`/`SeatPool`) to Priority Group 1 (`VaultedApiKey`) and tagging `llm.spilledOver = true`. If a subscription-capable backend skips the seat tier on attempt 0 (because the seat tier was evicted or excluded via `pool_exhausted`) and lands directly on a non-seat provider, `llm.seatSkipped = true` is emitted (along with `llm.spilledOver = true` for `pool_exhausted`).
- **Unconditional config-derived stripping on non-subscription providers:** Whenever the selected provider does **not** use `subscriptionPassthrough` — whether on a retry spillover, on attempt 0 direct-to-vault after seat health eviction or `pool_exhausted`, or on single-attempt unbuffered requests — `strip_non_subscription_headers` runs before backend policies and `backendAuth`. For AI backends, `AIBackend::subscription_strip_headers` derives the strip set from configuration across every `subscriptionPassthrough` provider in that backend: the defaults (`x-upstream-authorization`, `x-gateway-key`, `chatgpt-account-id`, `x-gateway-credential-mode`, `x-gateway-seat-id`) plus every configured `sourceHeader`, `stripGatewayHeaders`, `passthroughHeaders` (including `anthropic-beta` and `anthropic-version`), `poolModeHeader`, and `seatIdHeader`. When a prior seat attempt ran, it also strips `authorization` and `x-api-key`. Caller OAuth tokens, companion headers, and gateway keys never leak to vaulted paid accounts.

## 5. Codex Provider, Responses WebSocket, Budgets & Telemetry

### Codex Provider (`codex`)

- **Default upstream & path allowlist:** Targets `chatgpt.com:443` with base path `/backend-api/codex`. `Responses` and `Realtime` routes target `/backend-api/codex/responses`; `Passthrough` and `Detect` routes rewrite `/v1/responses` to `/backend-api/codex/responses` and otherwise accept only `/backend-api/codex` or `/backend-api/codex/*` (rejecting traversal segments such as `..` or percent-encoded equivalents). Non-chat routes such as `Embeddings` and `Rerank` are rejected.
- **Request shaping & account selection:** `normalize_codex_responses_request` forces `"store": false` on direct `Responses` requests and translated `Messages -> Responses` payloads. `accountIdOverride` unconditionally overwrites `chatgpt-account-id`, whereas `defaultAccountId` applies only when the caller did not supply `chatgpt-account-id`. Both header values are marked sensitive.
- **`Completions` / `Messages` caveat:** `codex` advertises `OpenAIResponses` as its supported upstream chat format: `Messages` translates to `Responses`, while `Completions` is not translated to `Responses`. Because live `chatgpt.com` validation (such as `stream: true`, `instructions`, or unsupported sampling fields) is not exercised by local mocks, smoke-test `Completions` and `Messages` clients against a live `chatgpt.com` target before production rollout.

### Responses WebSocket Transport

- **Opt-in & policy gating:** Responses WebSocket upgrades are disabled by default (`ai.allowResponsesWebsocket: false`), returning `405 Method Not Allowed` (`Allow: POST`, `code: websocket_not_supported`). `ModelRouter` always returns `405` for Responses WebSocket upgrades. Even when `ai.allowResponsesWebsocket: true` is set, Agentgateway fails closed with `405` whenever body-inspection LLM policies (`promptGuard`, `prompts`, `defaults`, `overrides`, `transformations`, `finalTransformations`, `modelAliases`, `promptCaching`), local or remote `Tokens` rate limits, or restricted `apiKey` model allow-lists apply.
- **Upgrade hygiene & per-turn metering/budgets:** Allowed upgrades strip `sec-websocket-extensions` from the upstream handshake so compression extensions cannot hide frames. The WebSocket parser reassembles fragmented messages, dispatches strictly on parsed JSON event `type` (`response.completed`, `response.incomplete`, `response.failed` for `Responses`, separate from `response.done` for `Realtime`), records per-turn `UsageLine` pricing, settles and re-checks budgets after each turn, and closes the connection when a blocking budget is exceeded or when metering degrades (e.g. invalid UTF-8/JSON or an oversized frame) while a blocking budget is active.

### Refresh Token Boundary, Budgets & Telemetry

- **Stateless refresh-token boundary:** OAuth refresh tokens, PKCE/device flows, proactive token refresh, concurrent lease locking, and per-seat cooldown state live inside the external `ext_authz` seat-pool service. Agentgateway receives only short-lived upstream access tokens per request (and never caches `ext_authz` `Allow` responses that inject `x-upstream-authorization` or `x-gateway-credential-mode`), never storing user refresh tokens on disk or in dynamic config snapshots.
- **Separated `Seat` vs `Paid` budgets:** `budgets[].billingMode` accepts `Paid` (default), `Seat`, or `All`. An exhausted `Paid` budget does not block Attempt 0 on `SeatPassthrough`/`SeatPool`, but blocks Attempt 1 spillover (or direct-to-vault fallback) to `VaultedApiKey` with `429` before any paid upstream request is sent. Both the UI (`BudgetStatus.billingMode`) and standalone CLI (`keys`) expose `billingMode`.
- **Telemetry, metrics & cost projection:**
  - CEL access-log/expression fields: `llm.credentialMode` (always emitted for LLM requests, including `vaulted_api_key`, `seat_passthrough`, `seat_pool`), `llm.seatId`, `llm.spilledOver`, and `llm.seatSkipped`.
  - Log and trace span attributes: `agw.ai.credential_mode`, `agw.ai.seat_id`, `agw.ai.spilled_over`, and `agw.ai.seat_skipped`.
  - Prometheus metrics: `gen_ai_client_token_usage` (and companion GenAI metrics) carry the `credential_mode` label.
  - Cost catalog: `codex` falls back to `openai` rates (including per-line `usage_lines`), while attributing missing-price debug traces under `codex`.

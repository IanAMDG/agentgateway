# OAuth Subscription Passthrough & `ext_authz` Seat Pooling Contract

This document specifies how Agentgateway authenticates caller-supplied OAuth subscriptions (`SeatPassthrough`), how an external `ext_authz` control-plane service leases pooled subscription seats (`SeatPool`), and how Agentgateway isolates health, billing budgets, header hygiene, WebSocket metering, and `429` / pool-exhausted failover to vaulted API keys (`Paid` / `VaultedApiKey`).

## 1. Credential Modes & Header Contract

Agentgateway classifies every upstream LLM attempt with `CredentialBillingMode`:

| Mode | Wire value | Source of upstream credential | Billing bucket |
| --- | --- | --- | --- |
| `VaultedApiKey` | `vaulted_api_key` | Static/vaulted backend secret (`backendAuth.key`, cloud IAM, etc.) | `Paid` (`All`) |
| `SeatPassthrough` | `seat_passthrough` | Untrusted caller header (e.g. `x-upstream-authorization`) | `Seat` (`All`) |
| `SeatPool` | `seat_pool` | Pooled seat injected by a trusted `ext_authz` allow response | `Seat` (`All`) |

### Inbound vs. Upstream Headers & Effective `backendAuth` Inheritance

Because standard OpenAI/Anthropic clients use `Authorization` for API keys and gateway virtual keys, `backendAuth.subscriptionPassthrough` decouples gateway auth from upstream auth:

1. **Effective `backendAuth` inheritance:** `subscriptionPassthrough` can be attached at the provider level, the AI backend level, the `backendRef` (`backends[].policies`) level, or via a targeted `Policy`. Provider-level policies (inline or section-targeted) override parent `backendAuth`, so a priority group 1 vault provider with `backendAuth.key` overrides a backend-level `subscriptionPassthrough` policy. The resolved effective `backendAuth` governs sensitive-header redaction, header stripping, seat capability detection (including route budget preflight and `ModelRouter` target inspection), `llm.seatSkipped` telemetry, and local mixed priority-group validation. (Note: if a provider delegates to a `provider_backend`, that referenced backend's own `backendAuth` is merged at execution time and is not inspected by mixed-group validation or route-stage seat detection.)
2. **Gateway auth header** (default `x-gateway-key`): authenticated at the route via `apiKey` (or JWT). `apiKey` removes its own header after verification, `stripGatewayHeaders` (default `["x-gateway-key"]`) strips gateway credential headers on subscription attempts, and non-subscription AI attempts strip cross-backend credential/pool headers whenever any `subscriptionPassthrough` policy is configured in the store (or any seat headers when a prior seat attempt ran on the same request; see §4). Non-AI backends (plain HTTP, Service, MCP, Dynamic, Internal, etc.) are never stripped by store-wide `subscriptionPassthrough` policies.
3. **Upstream subscription header** (`sourceHeader`, default `x-upstream-authorization`): carries the OAuth token supplied by the caller or injected by `ext_authz`. Agentgateway validates `requiredPrefix` (for example `sk-ant-oat` for Anthropic OAuth subscription tokens, or `eyJ` for a lightweight JWT-like base64url JSON prefix check — note that `requiredPrefix` inspects only the raw token prefix and does not verify JWT signatures or OAuth claims/scopes), strips `sourceHeader` when `stripSourceHeader: true` (default), and writes the credential to `targetLocation` (default HTTP `Authorization: Bearer ...`).
4. **Provider companion headers** (`passthroughHeaders`, e.g. `chatgpt-account-id`, `anthropic-beta`, `anthropic-version`): preserved on subscription passthrough attempts and stripped **only** on spillover or skip within the AI backend that configured them (they are not stripped across other AI backends or non-AI backends by the store-wide registry).
5. **Sensitive-header redaction:** `authorization`, `proxy-authorization`, `x-upstream-authorization`, and `x-gateway-key` are marked sensitive by default so trace and debug output redacts them. Routes and backends with effective `subscriptionPassthrough` policies also mark configured `sourceHeader`, `stripGatewayHeaders`, `poolModeHeader`, and `seatIdHeader` names as sensitive. Additional custom header names can be added via `config.sensitiveHeaders`.
6. **Config-load validation:** On local configuration load (not xDS), Agentgateway rejects contradictory `subscriptionPassthrough` settings: empty/whitespace `requiredPrefix`, `requiredPrefix` paired with `requireCredential: false`, `poolModeHeader` or `seatIdHeader` matching `sourceHeader` or each other, `sourceHeader` listed in `stripGatewayHeaders`, `passthroughHeaders` overlapping `authorization`, `sourceHeader`, `stripGatewayHeaders`, `poolModeHeader`, or `seatIdHeader`, and any AI backend priority group that mixes effective `subscriptionPassthrough` providers with non-`subscriptionPassthrough` providers (across inline, `backendRef`, and targeted policies; does not inspect a delegated `provider_backend`'s own `backendAuth`).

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
- **No pooled seat available (failover to vaulted API key):** return an `Allow` decision injecting `x-gateway-credential-mode: pool_exhausted` (or the configured `poolModeHeader`, matched ASCII case-insensitively).
  - **Gateway or route stage:** Agentgateway excludes every `subscriptionPassthrough` provider from provider selection for that request and falls back immediately to Priority Group 1 (`VaultedApiKey`) without triggering health eviction, tagging `llm.seatSkipped = true` and `llm.spilledOver = true`.
  - **Backend stage:** `pool_exhausted` sets `llm.credentialMode = seat_pool` (`CredentialBillingMode::SeatPool`) and returns a retryable `ProxyError::SeatPoolExhausted` (`503 Service Unavailable`, reason `SubscriptionAuth`) without evicting the seat provider (`!upstream_dispatched`). Failover to the vault tier tags `llm.spilledOver = true`, but requires a configured retry policy, a replayable request body, and at least as many retry attempts as provider-level seat allocators in the seat priority group (each exhausted seat provider consumes one attempt; without these, the client receives `503 Service Unavailable`). Attaching the seat-pool allocator at the route stage excludes all exhausted seat providers in a single step and avoids a redundant allocator call when spilling over to a vault provider.
- **Missing or invalid credential (`requireCredential: true`):** omitting `x-upstream-authorization` when `requireCredential: true` (the default) fails closed with a **non-retryable `401 Unauthorized`** (`ProxyResponseReason::SubscriptionAuth`). The gateway returns `401` to the client and does **not** fall back to the vault.
- **Non-caching of pooled credential responses:** Across all `ext_authz` deployments, injected `authorization`, `x-gateway-seat-id`, `x-upstream-authorization`, and `x-gateway-credential-mode` are built-in non-cacheable headers. In addition, `ext_authz` never inserts an HTTP or gRPC `Allow` response into `extAuthz.cache` when the response injects any configured `subscriptionPassthrough` header (`sourceHeader`, `poolModeHeader`, `seatIdHeader` — discovered by the cached `SubscriptionHeaderRegistry` and attached as `SubscriptionCacheExcludedHeaders` at the **gateway, route, and backend** stages) or any header listed in `extAuthz.cache.excludeWhenInjecting` (all matched ASCII case-insensitively). Note that `extAuthz.cache.excludeWhenInjecting` is currently a local-configuration field (not yet exposed in xDS protos). This prevents pooled bearer tokens, seat modes, or seat IDs from being replayed from cache across requests or tenants.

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

- **Gateway vs. upstream health isolation:** Local gateway rejections *before upstream dispatch* (`!log.upstream_dispatched` with 4xx/5xx statuses) never evict providers regardless of reason (missing-credential `401`, budget `429`, rate-limit, `extAuthz` denials, disallowed Codex paths, `SeatPoolExhausted`, internal errors before dispatch, etc.), **except** explicit CEL `Authorization` (`403`) rules so model/tenant authorization failover policies keep working. Once a call is dispatched (`log.upstream_dispatched == true`), it feeds endpoint health normally — including route `requestTimeout` (`504`), `backendRequestTimeout`, transport failures, upstream `5xx`, and CONNECT tunnels — while `DropOnLog::eviction_unhealthy` skips endpoint health eviction on `429`/`401`/`403` whenever `credential_mode != VaultedApiKey`.
- **Per-request failover & direct-to-vault tracking:** Within a single failing request, `httpproxy` excludes already-attempted provider names (plus any `pool_exhausted` seat providers) via `AIBackend::select_provider_excluding`, letting retry attempt 1 advance from Priority Group 0 (`SeatPassthrough`/`SeatPool`) to Priority Group 1 (`VaultedApiKey`) and tagging `llm.spilledOver = true`. If a subscription-capable backend (determined via effective `backendAuth` inheritance) skips the seat tier on attempt 0 (because the seat tier was evicted or excluded via `pool_exhausted`) and lands directly on a non-seat provider, `llm.seatSkipped = true` is emitted (along with `llm.spilledOver = true` for `pool_exhausted`).
- **Store-wide cached registry & non-subscription AI header stripping:** `BindStore` maintains a cached `SubscriptionHeaderRegistry` (rebuilt on store mutations) that discovers `subscriptionPassthrough` policies attached at AI provider, AI backend, targeted policy, HTTP route/`backendRef`, and model-route levels. Non-subscription header stripping runs inside `apply_backend_policies` **after** backend-stage `ext_authz` and just before `apply_backend_auth`, ensuring pooled tokens or companion headers injected by a backend-level `ext_authz` never reach vault upstreams:
  - Cross-backend header stripping applies strictly to non-subscription **AI** attempts (`Backend::AI` without effective `subscriptionPassthrough`). Plain HTTP, Service, MCP, Dynamic, Internal, and other non-AI backends are never stripped by store-wide `subscriptionPassthrough` policies (stripping runs on a non-AI backend only if a prior seat attempt ran on the same request).
  - When the registry sees at least one `subscriptionPassthrough` policy anywhere in the store, `build_non_subscription_strip_headers` strips cross-backend credential and pool headers across other AI backends: the five defaults (`x-upstream-authorization`, `x-gateway-key`, `chatgpt-account-id`, `x-gateway-credential-mode`, `x-gateway-seat-id`) plus every configured `sourceHeader` (excluding `authorization`), `stripGatewayHeaders`, `poolModeHeader`, and `seatIdHeader`.
  - `passthroughHeaders` (such as `anthropic-beta`, `anthropic-version`) and backend-specific `sourceHeader: authorization` are stripped **only** on spillover or skip within the AI backend that configured them (never across unrelated AI or non-AI backends); when retrying after a prior seat attempt, `authorization` and `x-api-key` are also stripped.
  - Deployments with zero `subscriptionPassthrough` policies anywhere in the store (and no prior seat attempt) leave request headers (such as `x-gateway-key` and `chatgpt-account-id`) intact.

## 5. Codex Provider, Responses WebSocket, Budgets & Telemetry

### Codex Provider (`codex`)

- **Default upstream & path allowlist:** Targets `chatgpt.com:443` with base path `/backend-api/codex`. `Responses` routes target `/backend-api/codex/responses`; `Passthrough` and `Detect` routes rewrite `/v1/responses` to `/backend-api/codex/responses` and otherwise accept only `/backend-api/codex` or `/backend-api/codex/*` while rejecting raw or percent-encoded path traversal and path separators (`..`, `%2e%2e`, `%2e.`, `.%2e`, `%2f`, `%5c`, and `\`). Codex does **not** support `Realtime` (`RouteType::Realtime` is rejected with `400 Bad Request`), `Embeddings`, or `Rerank`.
- **Request shaping & account selection:** `normalize_codex_responses_request` forces `"store": false` on direct `Responses` requests and translated `Messages -> Responses` payloads. `accountIdOverride` unconditionally overwrites `chatgpt-account-id`, whereas `defaultAccountId` applies only when the caller did not supply `chatgpt-account-id`. Both header values are marked sensitive.
- **`Completions` / `Messages` caveat:** `codex` advertises `OpenAIResponses` as its supported upstream chat format: `Messages` translates to `Responses`, while `Completions` is not translated to `Responses`. Because live `chatgpt.com` validation (such as `stream: true`, `instructions`, or unsupported sampling fields) is not exercised by local mocks, smoke-test `Completions` and `Messages` clients against a live `chatgpt.com` target before production rollout.

### Responses WebSocket Transport

- **Opt-in & policy gating:** Responses WebSocket upgrades are disabled by default (`ai.allowResponsesWebsocket: false`), returning `405 Method Not Allowed` (`Allow: POST`, `code: websocket_not_supported`). `ai.allowResponsesWebsocket` is currently a local-configuration field (not yet exposed in xDS protos) and follows normal `Option<bool>` override precedence, so a route-level `allowResponsesWebsocket: false` disables an inherited backend-level `allowResponsesWebsocket: true`. `ModelRouter` always returns `405` for Responses WebSocket upgrades. Even when `ai.allowResponsesWebsocket: true` is in effect, Agentgateway fails closed with `405` whenever any of the following apply:
  - request-inspection LLM policies (`promptGuard` request or response rules, `prompts` prepend or append, `defaults`, `overrides`, `transformations`, `finalTransformations`, `modelAliases`, or `promptCaching`),
  - a provider `model` pin (whenever the selected provider pins a `model`),
  - `ext_proc` (gateway or route),
  - `llm.*` CEL authorization (route or backend),
  - a restricted API-key `ModelAccessPolicy`, or
  - local or remote `Tokens` rate limits.
- **Upgrade hygiene, rate limits, & per-turn metering/budgets:**
  - Allowed upgrades strip `sec-websocket-extensions` from the upstream handshake so compression extensions cannot hide frames.
  - Request-count rate limits count one WebSocket upgrade handshake as one request regardless of how many turns are exchanged over the connection.
  - On AI routes, the WebSocket parser reassembles fragmented frames up to the 32 MiB (`DEFAULT_BUFFER_LIMIT`) maximum metered WebSocket frame limit, dispatches strictly on parsed JSON event `type` (`response.completed`, `response.incomplete`, `response.failed` for `Responses`; `response.done` for `Realtime`), and records per-turn `UsageLine` pricing. Abandoned turns that disconnect or cancel without emitting a terminal event are unbilled.
  - Both guarded `Realtime` (`guarded_realtime_proxy`) and unguarded `Responses` / `Realtime` (`proxy_metered_websocket`) metered WebSocket sessions settle and re-check budgets after each turn. When a blocking budget is exceeded (or metering degrades on invalid UTF-8/JSON or single-read malformed frames), Agentgateway emits a frame-aligned RFC 6455 close frame with status code `1008` (Policy Violation, with the UTF-8 reason truncated to fit the 125-byte control-frame payload limit) after delivering the settled terminal event and immediately shuts down **both** client and upstream directions. For multi-read oversized frames whose leading bytes were already forwarded on the unguarded path (or `FrameTooLarge` on the guarded path), Agentgateway terminates both directions immediately without injecting a close frame mid-payload.

### Refresh Token Boundary, Budgets & Telemetry

- **Stateless refresh-token boundary:** OAuth refresh tokens, PKCE/device flows, proactive token refresh, concurrent lease locking, and per-seat cooldown state live inside the external `ext_authz` seat-pool service. Agentgateway receives only short-lived upstream access tokens per request (and never caches `ext_authz` `Allow` responses that inject built-in `authorization`, `x-gateway-seat-id`, `x-upstream-authorization`, or `x-gateway-credential-mode`, configured `subscriptionPassthrough` headers at gateway/route/backend stages, or headers in local `extAuthz.cache.excludeWhenInjecting`), never storing user refresh tokens on disk or in dynamic config snapshots.
- **Separated `Seat` vs `Paid` budgets & preflight:** `budgets[].billingMode` accepts `Paid` (default), `Seat`, or `All`.
  - A key whose `Seat` budget is exhausted receives a local `429` (`BudgetExceeded`, non-retryable) on a seat attempt rather than spilling over to vault.
  - An exhausted `Paid` budget does not block Attempt 0 on `SeatPassthrough`/`SeatPool`, but blocks Attempt 1 spillover (or direct-to-vault fallback) to `VaultedApiKey` with `429` before any paid upstream request is sent.
  - Route-level budget preflight runs before route `ext_authz` and rate limits: seat-capable backends (including `ModelRouter` backends with at least one seat-capable target) block early at route preflight only when both a `Seat`-matching and a `Paid`-matching blocking budget (or an `All` blocking budget) are exceeded, while vault-only backends — including vault-only `ModelRouter` backends — receive strict `Paid` route preflight (`429`).
  - Both the UI (`Keys` page budget cards and budget editor, displaying `billingMode` tags and a `Paid`/`Seat`/`All` selector) and the standalone CLI (`keys` and `budgets` commands) expose `billingMode`.
- **Telemetry, metrics & cost projection:**
  - CEL access-log/expression fields: `llm.credentialMode` (always emitted for LLM requests, including `vaulted_api_key`, `seat_passthrough`, `seat_pool`), `llm.seatId`, `llm.spilledOver`, and `llm.seatSkipped`.
  - Log and trace span attributes: `agw.ai.credential_mode`, `agw.ai.seat_id`, `agw.ai.spilled_over`, and `agw.ai.seat_skipped`.
  - Prometheus metrics: `gen_ai_client_token_usage` (and companion GenAI metrics) carry the `credential_mode` label.
  - Cost catalog: `codex` falls back to `openai` rates (including per-line `usage_lines`), while attributing missing-price debug traces under `codex`.

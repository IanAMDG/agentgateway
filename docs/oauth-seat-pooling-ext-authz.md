# OAuth Subscription Passthrough & `ext_authz` Seat Pooling Contract

This document specifies how Agentgateway authenticates caller-supplied OAuth subscriptions (`SeatPassthrough`), how an external `ext_authz` control-plane service can lease pooled subscription seats (`SeatPool`), and how Agentgateway isolates health, billing budgets, and `429` failover to vaulted API keys (`Paid` / `VaultedApiKey`).

## 1. Credential Modes & Header Contract

Agentgateway classifies every upstream LLM attempt with `CredentialBillingMode`:

| Mode | Wire value | Source of upstream credential | Billing bucket |
| --- | --- | --- | --- |
| `VaultedApiKey` | `vaulted_api_key` | Static/vaulted backend secret (`backendAuth.key`, cloud IAM, etc.) | `Paid` (`All`) |
| `SeatPassthrough` | `seat_passthrough` | Untrusted caller header (e.g. `x-upstream-authorization`) | `Seat` (`All`) |
| `SeatPool` | `seat_pool` | Pooled seat injected by a trusted `ext_authz` allow response | `Seat` (`All`) |

### Inbound vs. Upstream Headers

Because standard OpenAI/Anthropic clients use `Authorization` for API keys and gateway virtual keys, `backendAuth.subscriptionPassthrough` decouples gateway auth from upstream auth:

1. **Gateway auth header** (default `x-gateway-key`): authenticated at the route via `apiKey` (or JWT) and **stripped** before any upstream call or `ext_authz` forward-to-upstream leakage (`stripGatewayHeaders: ["x-gateway-key"]`).
2. **Upstream subscription header** (`sourceHeader`, default `x-upstream-authorization`): carries the OAuth token supplied by the caller or injected by `ext_authz`. Agentgateway validates `requiredPrefix` (for example `sk-ant-oat` for Claude Pro/Max OAuth), strips `sourceHeader`, and writes the credential to `targetLocation` (default HTTP `Authorization: Bearer ...`).
3. **Provider companion headers** (`passthroughHeaders`, e.g. `chatgpt-account-id`, `anthropic-beta`, `anthropic-version`): preserved only on subscription passthrough attempts and stripped before spilling over to a vaulted backend.

## 2. `ext_authz` Seat-Pool Wire Protocol (HTTP & gRPC)

An external seat-pool allocator implements Envoy-compatible `ext_authz` over either **HTTP** (`protocol.http`) or **gRPC** (`protocol.grpc`).

When the pool grants a lease on an `Allow` (`200 OK` HTTP / `OK` gRPC) decision, it injects the following response headers onto the gateway request (for HTTP `ext_authz`, list them in `includeResponseHeaders`):

| Header name | Required | Example | Purpose |
| --- | --- | --- | --- |
| `x-upstream-authorization` | Yes | `Bearer eyJ...` | Pooled OAuth access token (or `Bearer sk-ant-oat...`) |
| `x-gateway-credential-mode` | Yes (`seat_pool`) | `seat_pool` | Promotes billing telemetry from `seat_passthrough` to `seat_pool` |
| `x-gateway-seat-id` | Recommended | `seat-42` | Opaque leased seat identifier surfaced in `llm.seatId` telemetry |
| `chatgpt-account-id` | Provider-specific | `acct_1234` | OpenAI ChatGPT Codex workspace/account selector |
| `anthropic-beta` | Provider-specific | `oauth-2025-04-20` | Anthropic OAuth beta flag when required by endpoint |

Wait/pool-exhausted decisions:
- **Hard deny / quota blocked:** return `403` / `429` (`DeniedHttpResponse`) from `ext_authz` directly.
- **No pooled seat available (failover to vaulted API key):** omit `x-upstream-authorization` and let `SubscriptionPassthroughAuth` fail closed, OR configure a pool sentinel tier with `429` retry failover to Priority Group 1 (`VaultedApiKey`).

## 3. Anti-Spoofing Invariant

Untrusted callers must never be able to self-tag requests as pooled seats or forge seat IDs in logs and budgets:

1. **Pre-`ext_authz` strip:** `httpproxy` removes client-supplied `x-gateway-credential-mode` and `x-gateway-seat-id` before running route-level and backend-level `ext_authz`.
2. **Typed trust extension:** `http::ext_authz` records every header name actually inserted by an `Allow` decision (live HTTP, live gRPC, or cached `Allow`) into the request-scoped `ExtAuthzInjectedHeaders` extension.
3. **Conditional promotion:** `apply_subscription_passthrough` strips `poolModeHeader` (`x-gateway-credential-mode`) and `seatIdHeader` (`x-gateway-seat-id`) unconditionally, and reads `seat_pool` / `seat_id` **only** when that header name is present in `ExtAuthzInjectedHeaders`. A caller sending `x-upstream-authorization` without `ext_authz` injection always remains `SeatPassthrough` with `seat_id = None`.

## 4. Per-Request `429` Spillover & Health Isolation

Seat tokens belong to individual users or short-lived pool leases. One seat hitting upstream `429`, `401`, or `403` does **not** mean the upstream provider (`chatgpt.com` or `api.anthropic.com`) is unhealthy for other callers:

- `DropOnLog::eviction_unhealthy` skips endpoint health eviction on `429`/`401`/`403` whenever `credential_mode != VaultedApiKey` (while keeping `5xx` and transport failures unhealthy).
- Within a single failing request, `httpproxy` excludes already-attempted provider names via `AIBackend::select_provider_excluding`, letting retry attempt 1 advance from Priority Group 0 (`SeatPassthrough`/`SeatPool`) to Priority Group 1 (`VaultedApiKey`).
- Before applying Priority Group 1's vaulted `backendAuth`, Agentgateway strips all seat/caller headers (`authorization`, `x-api-key`, `x-gateway-key`, `x-upstream-authorization`, `chatgpt-account-id`, `x-gateway-credential-mode`, `x-gateway-seat-id`) and tags `llm.spilledOver = true`. Caller `sk-ant-oat*` tokens, `chatgpt-account-id`, and gateway keys never leak to vaulted paid accounts.

## 5. Refresh Token & Secret Ownership Boundary

Agentgateway intentionally stays **stateless on the data plane** for OAuth seat pooling:

- OAuth refresh tokens, PKCE/device flows, proactive token refresh, concurrent lease locking, and per-seat cooldown state live inside the external `ext_authz` seat-pool service.
- Agentgateway receives only short-lived upstream access tokens per request (or within the `extAuthz.cache.ttl` bound) and never stores user refresh tokens on disk or in dynamic config snapshots.
- Billing enforcement separates `Seat` vs `Paid` budgets via `budgets[].billingMode` (`Paid` default, `Seat`, or `All`). An exhausted `Paid` budget does not block Attempt 0 on `SeatPassthrough`/`SeatPool`, but blocks Attempt 1 spillover to `VaultedApiKey` with `429` before any paid upstream request is sent.

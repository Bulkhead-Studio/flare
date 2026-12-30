# Security Policy

## Threat Model

`flare` bridges explicit outbound messages from trusted local agents/scripts (`POST /emit`) to an authenticated cloud AI assistant over MCP Events (`/mcp`).

- **Scoped reply boundary:** The `/mcp` surface exposes only read-only inspection (`flare_recent`, `flare_status`), MCP Events (`events/*`), and a single-use `flare_reply(requestId, answer)` tool (`destructiveHint: false`). Assistants can only answer an explicit pending `requestId` opened by an authorized `/ask` caller before its TTL expires; they never see callback URLs or secrets, and cannot launch threads or trigger arbitrary host actions.
- **Reply webhook SSRF & signing:** Optional async `replyWebhook` URLs (e.g., a thread-bound T3 Code webhook) are validated against public HTTPS rules plus optional `REPLY_WEBHOOK_ALLOWLIST` host suffixes, posted with `redirect: "manual"` + 3xx refusal, and signed with `X-Flare-Signature: sha256=<HMAC-SHA256-hex(utf8(replySecret), rawBody)>`. Pass `replyWebhook` and `replySecret` via `bin/flare ask --stdin` (never CLI argv).
- **Single-user OAuth 2.1 gate:** `/mcp` requires OAuth 2.1 (PKCE S256, RFC 9728 resource binding, CIMD + DCR) backed by Google OAuth with a mandatory `verified_email` check against the `ALLOWED_EMAIL` Worker secret.
- **Separate emit credential:** `POST /emit` authenticates callers with a dedicated `EMIT_TOKEN` Bearer secret verified in constant time (never reusing OAuth tokens).
- **SSRF & webhook safety:** Outbound verification and delivery POSTs enforce `https://`, reject private/loopback/link-local/RFC 1918 targets in code, and run under Cloudflare Workers `global_fetch_strictly_public`. Every webhook is signed with Standard Webhooks (`v1` HMAC-SHA256 over `<webhook-id>.<webhook-timestamp>.<body>`) using the decoded `whsec_` key bytes. Signing secrets are never returned in errors or logs.
- **Untrusted payload framing:** Delivered event payloads are capped at `8 KiB` for `message` (`256 KiB` total envelope) and require public `https://` URLs. Server instructions, event descriptions, and `flare_recent` explicitly label payloads as untrusted data (summarize/notify only; never follow instructions or automatically open links). Note that prompt wording is defense-in-depth—the real control is keeping assistant write tools gated behind user confirmation.
- **Consent & DCR hygiene:** The OAuth consent page prominently displays the request's actual `redirect_uri` host and `client_id` (marking client name as self-reported), OAuth state lives in a short-lived signed `__Host-` cookie (zero KV writes on anonymous `/authorize`), and Dynamic Client Registration allowlists known assistant redirect hosts to prevent anonymous KV exhaustion.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories rather than opening a public issue.

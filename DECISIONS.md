# Architectural Decisions & Rejected Graveyard (`DECISIONS.md`)

Append-only ledger of settled design choices and rejected alternatives for **`flare`** (`Bulkhead-Studio/flare`).

## 2026-12-30 — Build `flare` on Cloudflare Workers + KV over adopting existing OSS or T3 built-in milestones

**Context:** We needed an explicit, zero-noise **Coding Agent / Script → Personal Assistant** push channel over MCP Events (`SEP-3415` + ChatGPT dialect) that runs at `$0/mo` with zero VPS/daemon maintenance and zero assistant write access back to local machines.

**SOTA audit (checked 2026-12-30):**
- **T3 Code built-in MCP Events (`thread.run_settled`, `thread.needs_input`):** Great for zero-code lifecycle monitoring, **rejected for explicit notifications** because subscribing wakes the assistant on *every* turn of *every* coding thread with no explicit agent-initiated `emit` event.
- **`ImSingee/mcp-webhook-events`** (Go, 1★, unlicensed): Self-hosted Docker + SQLite + reverse proxy + password auth. Requires a VPS and public TLS proxy; designed for agents creating dynamic inbound webhooks rather than a `$0/mo` serverless personal push bridge.
- **`olaservo/mcp-mailbox`** (TS, MIT): **Opposite direction** — a client-side webhook receiver for local agents behind NAT, not an event-emitting MCP server.
- **`pinion05/opencode-webhook-subscriptions`** (JS): Local OpenCode `events/stream` push-only; no webhook delivery (`events/subscribe`) or OAuth 2.1 for cloud assistants.
- **`Xuanwo/agenvo`** (Apache-2.0): Bidirectional coding-agent relay overlapping T3 Code.
- **`hookdeck/outpost`** (Apache-2.0): Heavy infrastructure stack (Docker + NATS + Redis + ClickHouse).

**Decision:** Build `flare` as a minimal, self-contained Cloudflare Worker (`$0/mo` Free tier) + zero-dependency Python stdlib CLI (`bin/flare`), keeping the protocol & Standard Webhooks engine pure WebCrypto TypeScript so the full conformance suite runs offline in Node (`< 1s`).

## 2026-12-30 — Cloudflare Workers KV over Durable Objects for `$0/mo` Free Tier

**Decision:** Persist active subscriptions, 24h endpoint-verification cache, and a bounded 100-event ring buffer in `FLARE_KV` (Cloudflare Workers KV, Free tier: 100k reads/day, 1k writes/day) instead of Durable Objects.
**Rejected:** Durable Objects (introduces paid-plan billing / extra lifecycle complexity unnecessary for a 1-person explicit ping volume of a few dozen signals/day). Tradeoff: KV is eventually consistent across edge regions for rare concurrent writes; acceptable for single-user explicit signals.

## 2026-12-30 — Dual-Dialect SEP-3415 + ChatGPT MCP Events Compatibility

**Decision:** Advertise **both** `capabilities.extensions["io.modelcontextprotocol/events"]` (SEP-3415 Final) and top-level `capabilities.events` (ChatGPT / Vercel AI SDK draft dialect), include `resultType: "complete"`, support both `server/discover` (`2026-07-28`) and `initialize` (`2025-11-25`), and configure `WEBHOOK_ID_MODE` (`event-id` default for ChatGPT's `webhook-id === eventId` requirement, matching T3 Code `#41158`, or `independent` for strict SEP-3415).
**Rejected:** Strict SEP-3415-only (`webhook-id !== eventId`, no top-level `capabilities.events`), which ChatGPT and Vercel AI SDK currently reject.

## 2026-12-30 — Scoped Async `flare_reply` → Thread-Bound Webhook (+ `--wait` Fallback) over Global T3 OAuth or Local Daemons

**Context:** Coding agents sometimes need an explicit answer back from the personal assistant inside the **exact invoking thread** without granting the assistant write access across unrelated coding projects or maintaining local polling daemons.

**Decision:** Add `POST /ask` + narrow single-use MCP tool `flare_reply(requestId, answer)` (`destructiveHint: false`, `answer <= 64 KiB`). When a caller supplies a thread-bound `replyWebhook` + `replySecret` (e.g., T3 Code's native `schedule_task(type: "webhook", bindToCurrentThread: true, sendMode: "auto")`, which holds offline replies 24h and auto-wraps `{{body.answer}}` in random-nonce `<webhook-data-...>` framing), Flare HMAC-signs the reply directly to that single URL (constrained by `REPLY_WEBHOOK_ALLOWLIST`) without exposing URL or secret to the assistant. Simultaneously store the reply in `FLARE_KV` (using `kv.list` before `kv.get` to bypass 60s cross-PoP negative caching) so non-T3 scripts can use `bin/flare ask --wait`.

**Rejected:**
- Granting the assistant T3 `orchestration:operate` OAuth (grants host-wide write/execution across all projects; no per-thread OAuth scope exists).
- T3 Guest Links (require manual human click to send each message; cannot be created via MCP).
- Local reply daemon calling `t3 thread send` (extra daemon maintenance across hosts, host-wide send privilege, breaks when host sleeps).

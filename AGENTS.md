# Flare — Repo Instructions (`AGENTS.md`)

Explicit **Agent → Assistant** push & scoped single-use reply bridge over **MCP Events (SEP-3415 + ChatGPT dialect)** on Cloudflare Workers (`$0/mo` Free tier). `CLAUDE.md` loads this file via `@AGENTS.md`.

## Commands

```sh
pnpm run type-check                       # strict TypeScript + unused-code checks
pnpm test                                 # offline protocol, webhook signing, and SSRF tests
python3 scripts/check-invariants.py --self-test && python3 scripts/check-invariants.py
./scripts/check-private.sh                # OSS privacy/secret hygiene check
pnpm run check                            # all gates above in one shot
```

## Architecture & Hard Invariants

- **Methodology (BPINP):** Follow BPINP (Best Part Is No Part) — keep changes clean and minimal, and research SOTA / existing solutions outside the repo before reinventing the wheel.
- **Scoped reply & trigger boundary:** Assistants connected to `/mcp` only get read-only inspection (`flare_recent`, `flare_status`), `events/*` subscriptions, single-use `flare_reply(requestId, answer)`, and optional server-allowlisted enum triggers via `flare_request` (`TRIGGER_MAP` secret; `destructiveHint: false`)—never expose callback URLs/secrets, arbitrary thread steering, or host execution.
- **Zero secrets in code or logs:** Never log, return in errors, or commit `EMIT_TOKEN`, `whsec_*` signing secrets, reply secrets, OAuth credentials, or personal Cloudflare KV IDs (`wrangler.jsonc` & `.private-patterns` stay gitignored; commit only `wrangler.example.jsonc`).
- **Auth & SSRF safety:** Authenticate `/emit`, `/ask`, `/replies/*`, and `/requests/*` with constant-time comparison (`timingSafeEqualString`); require an authenticated OAuth principal on `events/subscribe`, `events/unsubscribe`, and `flare_reply`; keep `global_fetch_strictly_public` enabled, wrap global `fetch`, and use `redirect: "manual"` + 3xx refusal (never `redirect: "error"`, which throws in Cloudflare `workerd`).
- **Dual-dialect wire compatibility:** Advertise both `capabilities.extensions["io.modelcontextprotocol/events"]` and top-level `capabilities.events`; keep `WEBHOOK_ID_MODE` configurable (`event-id` for ChatGPT/Dot, `independent` for strict SEP-3415).
- **Git:** Direct linear commits on `main` (no PR theater); `.githooks/pre-push` runs `pnpm run check` before push; ephemeral worktrees only for concurrent multi-agent waves.
- **Decisions:** Record architecture tradeoffs and rejected alternatives in [DECISIONS.md](DECISIONS.md).

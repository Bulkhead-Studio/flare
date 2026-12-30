import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";

export interface Props {
	email: string;
	name: string;
}

export type WebhookIdMode = "event-id" | "independent";

export interface Env {
	OAUTH_KV: KVNamespace;
	FLARE_KV: KVNamespace;
	OAUTH_PROVIDER: OAuthHelpers;
	MCP_RESOURCE: string;
	WEBHOOK_ID_MODE?: string;
	REPLY_WEBHOOK_ALLOWLIST?: string;
	// Worker secrets (set via `wrangler secret put`, never committed):
	ALLOWED_EMAIL: string;
	GOOGLE_CLIENT_ID: string;
	GOOGLE_CLIENT_SECRET: string;
	COOKIE_ENCRYPTION_KEY: string;
	EMIT_TOKEN: string;
	TRIGGER_MAP?: string;
}

declare global {
	namespace Cloudflare {
		interface Env {
			MCP_RESOURCE: string;
		}
	}
}

import { env } from "cloudflare:workers";
import OAuthProvider from "@cloudflare/workers-oauth-provider";
import type { Env, Props, WebhookIdMode } from "./env";
import { GoogleHandler } from "./google-handler";
import { FlareProtocol, parseTriggerMap } from "./protocol";
import { KvFlareStore } from "./store";

async function handleMcpRequest(
	request: Request,
	workerEnv: Env,
	ctx: ExecutionContext & { props?: Props },
): Promise<Response> {
	const allowed = (workerEnv.ALLOWED_EMAIL || "").trim().toLowerCase();
	const callerEmail = (ctx.props?.email || "").trim().toLowerCase();
	if (!allowed || callerEmail !== allowed) {
		return new Response(JSON.stringify({ error: "forbidden" }), {
			status: 403,
			headers: { "Content-Type": "application/json" },
		});
	}

	if (request.method !== "POST") {
		return new Response(null, {
			status: 405,
			headers: { Allow: "POST" },
		});
	}

	const webhookIdMode: WebhookIdMode =
		workerEnv.WEBHOOK_ID_MODE === "independent" ? "independent" : "event-id";
	const protocol = new FlareProtocol({
		store: new KvFlareStore(workerEnv.FLARE_KV),
		iconUrl: new URL("/icon.png", request.url).href,
		webhookIdMode,
		replyWebhookAllowlist: workerEnv.REPLY_WEBHOOK_ALLOWLIST,
		triggers: parseTriggerMap(workerEnv.TRIGGER_MAP),
		waitUntil: (p) => ctx.waitUntil(p),
	});

	const rawBody = await request.text();
	const reqVersion = request.headers.get("MCP-Protocol-Version");
	const result = await protocol.handleJsonRpcBody(rawBody, callerEmail, {
		protocolVersion: reqVersion,
		mcpName: request.headers.get("Mcp-Name"),
	});
	const respVersion = reqVersion || "2026-07-28";
	if (result.status === 202 || result.body === undefined) {
		return new Response(null, { status: 202, headers: { "MCP-Protocol-Version": respVersion } });
	}
	try {
		const reqObj = JSON.parse(rawBody) as {
			method?: string;
			params?: Record<string, unknown>;
		};
		const resObj = JSON.parse(result.body) as { error?: { code?: number; message?: string } };
		const deliveryObj =
			reqObj.params && typeof reqObj.params.delivery === "object" && reqObj.params.delivery !== null
				? (reqObj.params.delivery as Record<string, unknown>)
				: null;
		const entry = {
			ts: new Date().toISOString(),
			method: reqObj.method ?? "unknown",
			protocolVersion: reqVersion ?? null,
			hasMcpName: request.headers.has("Mcp-Name"),
			httpStatus: result.status,
			paramKeys: reqObj.params ? Object.keys(reqObj.params) : [],
			deliveryKeys: deliveryObj ? Object.keys(deliveryObj) : [],
			...(resObj.error ? { rpcError: resObj.error.code, reason: resObj.error.message } : {}),
		};
		console.log(JSON.stringify(entry));
	} catch {
		// Ignore parse errors for diagnostic log.
	}
	return new Response(result.body, {
		status: result.status,
		headers: {
			"Content-Type": "application/json",
			"Cache-Control": "no-store",
			"MCP-Protocol-Version": respVersion,
		},
	});
}

const ALLOWED_DCR_HOSTS = new Set([
	"chatgpt.com",
	"platform.openai.com",
	"claude.ai",
	"claude.com",
	"localhost",
	"127.0.0.1",
]);

function isAllowedDcrRedirect(uri: string): boolean {
	try {
		const u = new URL(uri);
		const host = u.hostname.toLowerCase();
		if (host === "localhost" || host === "127.0.0.1") {
			return u.protocol === "http:" || u.protocol === "https:";
		}
		return u.protocol === "https:" && ALLOWED_DCR_HOSTS.has(host);
	} catch {
		return false;
	}
}

export default new OAuthProvider<Env>({
	apiHandler: {
		fetch(request: Request, workerEnv: Env, ctx: ExecutionContext) {
			return handleMcpRequest(
				request,
				workerEnv,
				ctx as ExecutionContext & { props?: Props },
			);
		},
	},
	apiRoute: "/mcp",
	authorizeEndpoint: "/authorize",
	tokenEndpoint: "/token",
	clientRegistrationEndpoint: "/register",
	clientRegistrationCallback: ({ clientMetadata }) => {
		const raw = clientMetadata.redirect_uris;
		const uris = Array.isArray(raw) ? raw : [];
		if (
			uris.length === 0 ||
			!uris.every((u): u is string => typeof u === "string" && isAllowedDcrRedirect(u))
		) {
			return {
				code: "invalid_redirect_uri",
				description: "Redirect URI host is not in the allowed assistant allowlist",
				status: 403,
			};
		}
	},
	clientIdMetadataDocumentEnabled: true,
	refreshTokenIdleTTL: 2_592_000,
	defaultHandler: GoogleHandler as unknown as ExportedHandler<Env>,
	resourceMetadata: {
		resource: env.MCP_RESOURCE,
	},
});

import type { AuthRequest } from "@cloudflare/workers-oauth-provider";
import { Hono } from "hono";
import type { Env, Props, WebhookIdMode } from "./env";
import { iconPngBytes } from "./icon";
import {
	addApprovedClient,
	createSignedOAuthState,
	generateCSRFProtection,
	isClientApproved,
	OAuthError,
	renderApprovalDialog,
	validateCSRFToken,
	validateSignedOAuthState,
} from "./oauth-utils";
import { type AskInput, type EmitInput, FlareProtocol } from "./protocol";
import { KvFlareStore } from "./store";
import { timingSafeEqualString } from "./webhooks";

const app = new Hono<{ Bindings: Env }>();

app.get("/", (c) => c.json({ ok: true, service: "flare" }));

const iconResponse = () =>
	new Response(iconPngBytes(), {
		headers: {
			"Content-Type": "image/png",
			"Cache-Control": "public, max-age=86400",
		},
	});

app.get("/icon.png", iconResponse);
app.get("/favicon.ico", iconResponse);

async function isEmitAuthorized(authHeader: string, expectedToken: string): Promise<boolean> {
	const expected = expectedToken.trim();
	const match = /^Bearer\s+(.+)$/i.exec(authHeader);
	const provided = match ? match[1].trim() : "";
	return Boolean(expected && provided && (await timingSafeEqualString(provided, expected)));
}

function makeProtocol(c: {
	env: Env;
	req: { url: string };
	executionCtx: { waitUntil(p: Promise<unknown>): void };
}): FlareProtocol {
	const webhookIdMode: WebhookIdMode =
		c.env.WEBHOOK_ID_MODE === "independent" ? "independent" : "event-id";
	return new FlareProtocol({
		store: new KvFlareStore(c.env.FLARE_KV),
		iconUrl: new URL("/icon.png", c.req.url).href,
		webhookIdMode,
		replyWebhookAllowlist: c.env.REPLY_WEBHOOK_ALLOWLIST,
		waitUntil: (p) => c.executionCtx.waitUntil(p),
	});
}

/**
 * Explicit Agent -> Assistant emit endpoint.
 * Authenticated with dedicated static Bearer `EMIT_TOKEN` (constant-time compare).
 */
app.post("/emit", async (c) => {
	if (!(await isEmitAuthorized(c.req.header("Authorization") || "", c.env.EMIT_TOKEN || ""))) {
		return c.json({ ok: false, error: "unauthorized" }, 401);
	}

	let body: EmitInput;
	try {
		body = (await c.req.json()) as EmitInput;
	} catch {
		return c.json({ ok: false, error: "invalid JSON body" }, 400);
	}

	try {
		const result = await makeProtocol(c).emitSignal(body);
		return c.json(result, 200);
	} catch (err) {
		const msg = err instanceof Error ? err.message : "emit failed";
		return c.json({ ok: false, error: msg }, 400);
	}
});

/**
 * Explicit Agent -> Assistant ask endpoint (async thread-scoped reply webhook or sync poll fallback).
 */
app.post("/ask", async (c) => {
	if (!(await isEmitAuthorized(c.req.header("Authorization") || "", c.env.EMIT_TOKEN || ""))) {
		return c.json({ ok: false, error: "unauthorized" }, 401);
	}

	let body: AskInput;
	try {
		body = (await c.req.json()) as AskInput;
	} catch {
		return c.json({ ok: false, error: "invalid JSON body" }, 400);
	}

	try {
		const result = await makeProtocol(c).askSignal(body);
		return c.json(result, 200);
	} catch (err) {
		const msg = err instanceof Error ? err.message : "ask failed";
		return c.json({ ok: false, error: msg }, 400);
	}
});

/** Poll for a reply to a pending requestId (Option A sync fallback). */
app.get("/replies/:requestId", async (c) => {
	if (!(await isEmitAuthorized(c.req.header("Authorization") || "", c.env.EMIT_TOKEN || ""))) {
		return c.json({ ok: false, error: "unauthorized" }, 401);
	}
	const requestId = c.req.param("requestId");
	const status = await makeProtocol(c).getReplyStatus(requestId);
	if (status.status === "replied") {
		return c.json({ ok: true, status: "replied", reply: status.reply }, 200);
	}
	if (status.status === "pending") {
		return c.json({ ok: true, status: "pending", expiresAt: status.expiresAt }, 202);
	}
	return c.json({ ok: false, error: "not_found" }, 404);
});

/** Cancel a pending ask request so late assistant replies are refused. */
app.delete("/requests/:requestId", async (c) => {
	if (!(await isEmitAuthorized(c.req.header("Authorization") || "", c.env.EMIT_TOKEN || ""))) {
		return c.json({ ok: false, error: "unauthorized" }, 401);
	}
	const requestId = c.req.param("requestId");
	const deleted = await makeProtocol(c).cancelPendingRequest(requestId);
	return c.json({ ok: true, deleted }, 200);
});

app.get("/authorize", async (c) => {
	const oauthReqInfo = await c.env.OAUTH_PROVIDER.parseAuthRequest(c.req.raw);
	if (!oauthReqInfo.clientId) {
		return c.text("Invalid request", 400);
	}

	if (await isClientApproved(c.req.raw, oauthReqInfo.clientId, c.env.COOKIE_ENCRYPTION_KEY)) {
		const { stateToken, setCookie: stateCookie } = await createSignedOAuthState(
			oauthReqInfo,
			c.env.COOKIE_ENCRYPTION_KEY,
		);
		return redirectToGoogle(c.req.raw, c.env, stateToken, [stateCookie]);
	}

	const { token: csrfToken, setCookie } = generateCSRFProtection();
	return renderApprovalDialog(c.req.raw, {
		client: await c.env.OAUTH_PROVIDER.lookupClient(oauthReqInfo.clientId),
		oauthReqInfo,
		csrfToken,
		setCookie,
		state: { oauthReqInfo },
	});
});

app.post("/authorize", async (c) => {
	try {
		const formData = await c.req.raw.formData();
		validateCSRFToken(formData, c.req.raw);

		const encodedState = formData.get("state");
		if (!encodedState || typeof encodedState !== "string") {
			return c.text("Missing state", 400);
		}
		const state = JSON.parse(atob(encodedState)) as { oauthReqInfo?: AuthRequest };
		if (!state.oauthReqInfo?.clientId) {
			return c.text("Invalid state", 400);
		}

		const approvedCookie = await addApprovedClient(
			c.req.raw,
			state.oauthReqInfo.clientId,
			c.env.COOKIE_ENCRYPTION_KEY,
		);
		const { stateToken, setCookie: stateCookie } = await createSignedOAuthState(
			state.oauthReqInfo,
			c.env.COOKIE_ENCRYPTION_KEY,
		);

		return redirectToGoogle(c.req.raw, c.env, stateToken, [approvedCookie, stateCookie]);
	} catch (err) {
		if (err instanceof OAuthError) return err.toResponse();
		return c.text("Authorization error", 400);
	}
});

function redirectToGoogle(
	request: Request,
	env: Env,
	stateToken: string,
	cookies: string[],
): Response {
	const upstream = new URL("https://accounts.google.com/o/oauth2/v2/auth");
	upstream.searchParams.set("client_id", env.GOOGLE_CLIENT_ID);
	upstream.searchParams.set("redirect_uri", new URL("/callback", request.url).href);
	upstream.searchParams.set("response_type", "code");
	upstream.searchParams.set("scope", "openid email profile");
	upstream.searchParams.set("state", stateToken);
	upstream.searchParams.set("prompt", "select_account");

	const headers = new Headers({ Location: upstream.href });
	for (const cookie of cookies) {
		headers.append("Set-Cookie", cookie);
	}
	return new Response(null, { status: 302, headers });
}

app.get("/callback", async (c) => {
	let oauthReqInfo: AuthRequest;
	let clearSessionCookie: string;
	try {
		const validated = await validateSignedOAuthState(c.req.raw, c.env.COOKIE_ENCRYPTION_KEY);
		oauthReqInfo = validated.oauthReqInfo;
		clearSessionCookie = validated.clearCookie;
	} catch (err) {
		if (err instanceof OAuthError) return err.toResponse();
		return c.text("State validation failed", 400);
	}

	const code = c.req.query("code");
	if (!code) return c.text("Missing authorization code", 400);

	const tokenResp = await fetch("https://accounts.google.com/o/oauth2/token", {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({
			client_id: c.env.GOOGLE_CLIENT_ID,
			client_secret: c.env.GOOGLE_CLIENT_SECRET,
			code,
			grant_type: "authorization_code",
			redirect_uri: new URL("/callback", c.req.url).href,
		}).toString(),
	});
	if (!tokenResp.ok) {
		return c.text("Upstream token exchange failed", 502);
	}
	const tokenData = (await tokenResp.json()) as { access_token?: string };
	if (!tokenData.access_token) {
		return c.text("Missing upstream access token", 502);
	}

	const userResp = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", {
		headers: { Authorization: `Bearer ${tokenData.access_token}` },
	});
	if (!userResp.ok) {
		return c.text("Failed to fetch Google userinfo", 502);
	}

	const user = (await userResp.json()) as {
		id: string;
		email?: string;
		verified_email?: boolean;
		name?: string;
	};

	const allowed = (c.env.ALLOWED_EMAIL || "").trim().toLowerCase();
	const actual = (user.email || "").trim().toLowerCase();
	if (!allowed || !user.verified_email || actual !== allowed) {
		return c.text("Forbidden: unauthorized account", 403);
	}

	const { redirectTo } = await c.env.OAUTH_PROVIDER.completeAuthorization({
		metadata: { label: user.name || actual },
		props: { email: actual, name: user.name || actual } satisfies Props,
		request: oauthReqInfo,
		scope: oauthReqInfo.scope,
		userId: user.id,
	});

	const headers = new Headers({ Location: redirectTo });
	headers.append("Set-Cookie", clearSessionCookie);
	return new Response(null, { status: 302, headers });
});

export { app as GoogleHandler };

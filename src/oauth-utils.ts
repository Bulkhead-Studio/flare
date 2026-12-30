import type { AuthRequest, ClientInfo } from "@cloudflare/workers-oauth-provider";

export class OAuthError extends Error {
	code: string;
	description: string;
	statusCode: number;

	constructor(code: string, description: string, statusCode = 400) {
		super(description);
		this.name = "OAuthError";
		this.code = code;
		this.description = description;
		this.statusCode = statusCode;
	}

	toResponse(): Response {
		return new Response(
			JSON.stringify({ error: this.code, error_description: this.description }),
			{ status: this.statusCode, headers: { "Content-Type": "application/json" } },
		);
	}
}

export function sanitizeText(text: string): string {
	return text
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;")
		.replace(/'/g, "&#039;");
}

export function sanitizeUrl(url: string): string {
	const normalized = url.trim();
	if (!normalized) return "";
	for (let i = 0; i < normalized.length; i++) {
		const code = normalized.charCodeAt(i);
		if ((code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f)) return "";
	}
	try {
		const parsed = new URL(normalized);
		const scheme = parsed.protocol.slice(0, -1).toLowerCase();
		return scheme === "https" || scheme === "http" ? normalized : "";
	} catch {
		return "";
	}
}

export function generateCSRFProtection(): { token: string; setCookie: string } {
	const token = crypto.randomUUID();
	return {
		token,
		setCookie: `__Host-CSRF_TOKEN=${token}; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=600`,
	};
}

export function validateCSRFToken(formData: FormData, request: Request): void {
	const tokenFromForm = formData.get("csrf_token");
	if (!tokenFromForm || typeof tokenFromForm !== "string") {
		throw new OAuthError("invalid_request", "Missing CSRF token", 400);
	}
	const cookie = (request.headers.get("Cookie") || "")
		.split(";")
		.map((c) => c.trim())
		.find((c) => c.startsWith("__Host-CSRF_TOKEN="));
	const tokenFromCookie = cookie ? cookie.slice("__Host-CSRF_TOKEN=".length) : null;
	if (!tokenFromCookie || tokenFromCookie !== tokenFromForm) {
		throw new OAuthError("invalid_request", "Invalid CSRF token", 400);
	}
}

function toBase64Url(input: string): string {
	const bytes = new TextEncoder().encode(input);
	let bin = "";
	for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
	return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(encoded: string): string | null {
	try {
		const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
		const bin = atob(padded);
		const bytes = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
		return new TextDecoder().decode(bytes);
	} catch {
		return null;
	}
}

async function hmacSign(data: string, secret: string): Promise<string> {
	const key = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
	return Array.from(new Uint8Array(sig))
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

async function hmacVerify(sigHex: string, data: string, secret: string): Promise<boolean> {
	const key = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["verify"],
	);
	const bytes = sigHex.match(/.{1,2}/g)?.map((b) => Number.parseInt(b, 16));
	if (!bytes) return false;
	return crypto.subtle.verify("HMAC", key, new Uint8Array(bytes), new TextEncoder().encode(data));
}

/**
 * Stores OAuth state in a short-lived HMAC-signed __Host- cookie (zero KV writes on anonymous
 * /authorize traffic, still bound to this browser session and one-time cleared on /callback).
 */
export async function createSignedOAuthState(
	oauthReqInfo: AuthRequest,
	cookieSecret: string,
	ttlSec = 600,
): Promise<{ stateToken: string; setCookie: string }> {
	const stateToken = crypto.randomUUID();
	const envelope = JSON.stringify({
		state: stateToken,
		exp: Date.now() + ttlSec * 1000,
		oauthReqInfo,
	});
	const encoded = toBase64Url(envelope);
	const sig = await hmacSign(encoded, cookieSecret);
	return {
		stateToken,
		setCookie: `__Host-OAUTH_STATE=${sig}.${encoded}; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=${ttlSec}`,
	};
}

export async function validateSignedOAuthState(
	request: Request,
	cookieSecret: string,
): Promise<{ oauthReqInfo: AuthRequest; clearCookie: string }> {
	const stateFromQuery = new URL(request.url).searchParams.get("state");
	if (!stateFromQuery) {
		throw new OAuthError("invalid_request", "Missing state parameter", 400);
	}
	const cookie = (request.headers.get("Cookie") || "")
		.split(";")
		.map((c) => c.trim())
		.find((c) => c.startsWith("__Host-OAUTH_STATE="));
	if (!cookie) {
		throw new OAuthError("invalid_request", "Missing OAuth state session cookie", 400);
	}
	const parts = cookie.slice("__Host-OAUTH_STATE=".length).split(".");
	if (parts.length !== 2) {
		throw new OAuthError("invalid_request", "Malformed OAuth state cookie", 400);
	}
	const [sigHex, encoded] = parts;
	if (!(await hmacVerify(sigHex, encoded, cookieSecret))) {
		throw new OAuthError("invalid_request", "Invalid OAuth state signature", 400);
	}
	const decoded = fromBase64Url(encoded);
	if (!decoded) {
		throw new OAuthError("invalid_request", "Corrupt OAuth state payload", 400);
	}
	let parsed: { state?: string; exp?: number; oauthReqInfo?: AuthRequest };
	try {
		parsed = JSON.parse(decoded) as { state?: string; exp?: number; oauthReqInfo?: AuthRequest };
	} catch {
		throw new OAuthError("invalid_request", "Invalid OAuth state JSON", 400);
	}
	if (
		!parsed.oauthReqInfo ||
		parsed.state !== stateFromQuery ||
		typeof parsed.exp !== "number" ||
		parsed.exp < Date.now()
	) {
		throw new OAuthError("invalid_request", "Expired or mismatched OAuth state", 400);
	}
	return {
		oauthReqInfo: parsed.oauthReqInfo,
		clearCookie: "__Host-OAUTH_STATE=; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=0",
	};
}

async function getApprovedClients(request: Request, secret: string): Promise<string[]> {
	const cookie = (request.headers.get("Cookie") || "")
		.split(";")
		.map((c) => c.trim())
		.find((c) => c.startsWith("__Host-APPROVED_CLIENTS="));
	if (!cookie) return [];
	const parts = cookie.slice("__Host-APPROVED_CLIENTS=".length).split(".");
	if (parts.length !== 2) return [];
	try {
		const payload = atob(parts[1]);
		if (!(await hmacVerify(parts[0], payload, secret))) return [];
		const parsed = JSON.parse(payload);
		return Array.isArray(parsed) && parsed.every((x) => typeof x === "string") ? parsed : [];
	} catch {
		return [];
	}
}

export async function isClientApproved(
	request: Request,
	clientId: string,
	secret: string,
): Promise<boolean> {
	return (await getApprovedClients(request, secret)).includes(clientId);
}

export async function addApprovedClient(
	request: Request,
	clientId: string,
	secret: string,
): Promise<string> {
	const existing = await getApprovedClients(request, secret);
	const payload = JSON.stringify(Array.from(new Set([...existing, clientId])));
	const sig = await hmacSign(payload, secret);
	return `__Host-APPROVED_CLIENTS=${sig}.${btoa(payload)}; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=2592000`;
}

export function renderApprovalDialog(
	request: Request,
	options: {
		client: ClientInfo | null;
		oauthReqInfo: AuthRequest;
		state: Record<string, unknown>;
		csrfToken: string;
		setCookie: string;
	},
): Response {
	const encodedState = btoa(JSON.stringify(options.state));
	const clientName = options.client?.clientName
		? sanitizeText(options.client.clientName)
		: "Unknown client";
	const clientId = sanitizeText(options.oauthReqInfo.clientId);
	const activeRedirect = sanitizeUrl(options.oauthReqInfo.redirectUri || "");
	let redirectHost = "(unknown)";
	if (activeRedirect) {
		try {
			redirectHost = sanitizeText(new URL(activeRedirect).host);
		} catch {
			redirectHost = "(invalid)";
		}
	}

	const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Authorize ${clientName} · Flare</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b1220; color: #f8fafc; margin: 0; padding: 2rem 1rem; }
    .card { max-width: 540px; margin: 0 auto; background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 1.75rem; box-shadow: 0 12px 32px rgba(0,0,0,.45); }
    .head { display: flex; align-items: center; gap: .75rem; margin-bottom: .75rem; }
    .logo { width: 40px; height: 40px; border-radius: 9px; }
    h1 { font-size: 1.2rem; margin: 0; }
    p { color: #94a3b8; line-height: 1.5; }
    .meta { background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: .85rem 1rem; font-family: ui-monospace, monospace; font-size: .82rem; word-break: break-all; margin: 1rem 0; color: #cbd5e1; display: grid; gap: .45rem; }
    .host { color: #fdba74; font-weight: 600; }
    .actions { display: flex; justify-content: flex-end; gap: .75rem; margin-top: 1.5rem; }
    button { padding: .65rem 1.25rem; border-radius: 7px; font-size: .95rem; font-weight: 500; cursor: pointer; }
    .primary { background: #f97316; color: #0b1220; border: none; font-weight: 600; }
    .secondary { background: transparent; color: #cbd5e1; border: 1px solid #334155; }
  </style>
</head>
<body>
  <div class="card">
    <div class="head">
      <img class="logo" src="/icon.png" alt="Flare" />
      <h1>Authorize MCP Client</h1>
    </div>
    <p>Verify the destination host below before continuing with Google. This grants read-only access to recent signals and event subscriptions (zero host execution).</p>
    <div class="meta">
      <div><strong>Code destination host:</strong> <span class="host">${redirectHost}</span></div>
      <div><strong>Redirect URI:</strong> ${sanitizeText(activeRedirect || "(missing)")}</div>
      <div><strong>Client ID:</strong> ${clientId}</div>
      <div><strong>Self-reported name:</strong> ${clientName}</div>
    </div>
    <form method="post" action="${new URL(request.url).pathname}">
      <input type="hidden" name="state" value="${encodedState}" />
      <input type="hidden" name="csrf_token" value="${options.csrfToken}" />
      <div class="actions">
        <button type="button" class="secondary" onclick="window.history.back()">Cancel</button>
        <button type="submit" class="primary">Continue with Google</button>
      </div>
    </form>
  </div>
</body>
</html>`;

	return new Response(html, {
		headers: {
			"Content-Type": "text/html; charset=utf-8",
			"Content-Security-Policy": "frame-ancestors 'none'",
			"X-Frame-Options": "DENY",
			"Set-Cookie": options.setCookie,
		},
	});
}

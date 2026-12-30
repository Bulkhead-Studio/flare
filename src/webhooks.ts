const SECRET_PREFIX = "whsec_";
const MIN_SECRET_BYTES = 24;
const MAX_SECRET_BYTES = 64;

function bytesToBase64(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary);
}

function base64ToBytes(encoded: string): Uint8Array | undefined {
	if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
		return undefined;
	}
	const padded =
		encoded.length % 4 === 0
			? encoded
			: encoded.length % 4 === 2
				? `${encoded}==`
				: encoded.length % 4 === 3
					? `${encoded}=`
					: undefined;
	if (!padded) return undefined;
	try {
		const binary = atob(padded);
		const out = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) {
			out[i] = binary.charCodeAt(i);
		}
		// Reject non-canonical trailing bits while allowing missing '=' padding.
		if (bytesToBase64(out) !== padded) return undefined;
		return out;
	} catch {
		return undefined;
	}
}

/**
 * Validates and decodes a Standard Webhooks signing secret (`whsec_<base64>` of 24..64 bytes).
 * Returns undefined if malformed. Never includes the secret value in error messages.
 */
export function parseWebhookSecret(secret: unknown): Uint8Array | undefined {
	if (typeof secret !== "string" || !secret.startsWith(SECRET_PREFIX)) {
		return undefined;
	}
	const key = base64ToBytes(secret.slice(SECRET_PREFIX.length));
	if (!key || key.length < MIN_SECRET_BYTES || key.length > MAX_SECRET_BYTES) {
		return undefined;
	}
	return key;
}

/** Constant-time string comparison via SHA-256 digests so lengths do not leak. */
export async function timingSafeEqualString(a: string, b: string): Promise<boolean> {
	const enc = new TextEncoder();
	const [da, db] = await Promise.all([
		crypto.subtle.digest("SHA-256", enc.encode(a)),
		crypto.subtle.digest("SHA-256", enc.encode(b)),
	]);
	const ba = new Uint8Array(da);
	const bb = new Uint8Array(db);
	let diff = 0;
	for (let i = 0; i < ba.length; i++) {
		diff |= ba[i] ^ bb[i];
	}
	return diff === 0;
}

async function hmacSha256Base64(keyBytes: Uint8Array, message: string): Promise<string> {
	const key = await crypto.subtle.importKey(
		"raw",
		keyBytes,
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
	return bytesToBase64(new Uint8Array(sig));
}

/**
 * Produces Standard Webhooks `v1` HMAC-SHA256 headers over `<id>.<timestamp>.<body>`.
 * Supports multiple active keys during a secret rotation grace window.
 */
export async function signStandardWebhook(
	secrets: string[],
	webhookId: string,
	timestampSec: string,
	body: string,
): Promise<Record<string, string>> {
	const signedPayload = `${webhookId}.${timestampSec}.${body}`;
	const sigs: string[] = [];
	for (const secret of secrets) {
		const key = parseWebhookSecret(secret);
		if (!key) continue;
		const digest = await hmacSha256Base64(key, signedPayload);
		sigs.push(`v1,${digest}`);
	}
	if (sigs.length === 0) {
		throw new Error("No valid webhook signing secrets available");
	}
	return {
		"webhook-id": webhookId,
		"webhook-timestamp": timestampSec,
		"webhook-signature": sigs.join(" "),
	};
}

/** Verifies that at least one `v1,<sig>` entry matches `secret`. */
export async function verifyStandardWebhook(
	secret: string,
	webhookId: string,
	timestampSec: string,
	body: string,
	signatureHeader: string,
): Promise<boolean> {
	const key = parseWebhookSecret(secret);
	if (!key) return false;
	const expected = `v1,${await hmacSha256Base64(key, `${webhookId}.${timestampSec}.${body}`)}`;
	const candidates = signatureHeader.trim().split(/\s+/);
	for (const candidate of candidates) {
		if (await timingSafeEqualString(candidate, expected)) {
			return true;
		}
	}
	return false;
}

export async function sha256Hex(input: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
	return Array.from(new Uint8Array(digest))
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

/** HMAC-SHA256 hex digest with UTF-8 key bytes over raw message bytes (matches T3 webhook verification). */
export async function hmacSha256Hex(secret: string, body: string): Promise<string> {
	const enc = new TextEncoder();
	const key = await crypto.subtle.importKey(
		"raw",
		enc.encode(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const sig = await crypto.subtle.sign("HMAC", key, enc.encode(body));
	return Array.from(new Uint8Array(sig))
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

export function randomUrlSafeId(prefix: string, bytesLen = 15): string {
	const bytes = new Uint8Array(bytesLen);
	crypto.getRandomValues(bytes);
	const b64url = bytesToBase64(bytes)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/g, "");
	return `${prefix}${b64url}`;
}

function isPrivateIpv4(host: string): boolean {
	const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
	if (!m) return false;
	const parts = m.slice(1).map(Number);
	if (parts.some((n) => n < 0 || n > 255)) return true;
	const [a, b, c] = parts;
	if (a === 0 || a === 10 || a === 127) return true;
	if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
	if (a === 169 && b === 254) return true; // link-local / cloud metadata
	if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
	if (a === 192 && b === 168) return true; // RFC 1918
	if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
	if (a === 198 && (b === 18 || b === 19)) return true;
	if (a === 198 && b === 51 && c === 100) return true;
	if (a === 203 && b === 0 && c === 113) return true;
	if (a >= 224) return true; // multicast / reserved
	return false;
}

function isPrivateIpv6(host: string): boolean {
	if (!host.includes(":")) return false;
	const h = host.toLowerCase();
	if (h === "::1" || h === "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) {
		return true;
	}
	if (h.startsWith("::ffff:")) {
		const mapped = h.slice("::ffff:".length);
		return isPrivateIpv4(mapped) || !mapped.includes(".");
	}
	// Require global unicast 2000::/3, excluding 2001:db8::/32, 2002::/16 (6to4), 2001::/23, 3fff::/20.
	if (
		h.startsWith("2001:db8:") ||
		h.startsWith("2001:0db8:") ||
		h.startsWith("2002:") ||
		h.startsWith("3fff:")
	) {
		return true;
	}
	return !(h.startsWith("2") || h.startsWith("3"));
}

/**
 * Validates that a callback URL is a public HTTPS endpoint (SSRF defense-in-depth alongside
 * Cloudflare Workers `global_fetch_strictly_public`).
 */
export function validateCallbackUrl(
	rawUrl: unknown,
	options: { allowLoopback?: boolean } = {},
): { url?: URL; error?: string } {
	if (typeof rawUrl !== "string" || rawUrl.trim() === "") {
		return { error: "delivery.url must be a non-empty string" };
	}
	let url: URL;
	try {
		url = new URL(rawUrl);
	} catch {
		return { error: "delivery.url is not a valid URL" };
	}
	if (url.username || url.password) {
		return { error: "delivery.url must not contain credentials" };
	}
	const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
	const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1";
	if (options.allowLoopback && isLoopback && (url.protocol === "http:" || url.protocol === "https:")) {
		url.hash = "";
		return { url };
	}
	if (url.protocol !== "https:") {
		return { error: "delivery.url must use https" };
	}
	if (
		!host ||
		(!host.includes(".") && !host.includes(":")) ||
		isLoopback ||
		host.endsWith(".localhost") ||
		host.endsWith(".local") ||
		host.endsWith(".internal") ||
		isPrivateIpv4(host) ||
		isPrivateIpv6(host)
	) {
		return { error: "delivery.url must point to a public host" };
	}
	url.hash = "";
	return { url };
}

/**
 * Validates an async reply webhook URL against public HTTPS rules AND an optional
 * comma-separated host suffix allowlist (e.g. "t3coderelay.com").
 */
export function validateReplyWebhookUrl(
	rawUrl: unknown,
	allowlistRaw?: string,
	options: { allowLoopback?: boolean } = {},
): { url?: URL; error?: string } {
	const base = validateCallbackUrl(rawUrl, options);
	if (!base.url) return base;
	const allowed = (allowlistRaw || "")
		.split(",")
		.map((s) => s.trim().replace(/^\.+/, "").toLowerCase())
		.filter(Boolean);
	if (allowed.length === 0) return base;
	const host = base.url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
	const matched = allowed.some((suffix) => host === suffix || host.endsWith(`.${suffix}`));
	if (!matched) {
		return { error: "replyWebhook host is not in REPLY_WEBHOOK_ALLOWLIST" };
	}
	return base;
}

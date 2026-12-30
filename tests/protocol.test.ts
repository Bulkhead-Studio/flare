import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import http from "node:http";
import test from "node:test";
import { promisify } from "node:util";
import { FlareProtocol, parseTriggerMap } from "../src/protocol.ts";

const execFileAsync = promisify(execFile);
import { KvFlareStore, MemoryFlareStore } from "../src/store.ts";
import {
	hmacSha256Hex,
	parseWebhookSecret,
	timingSafeEqualString,
	validateCallbackUrl,
	validateReplyWebhookUrl,
	verifyStandardWebhook,
} from "../src/webhooks.ts";

function makeTestSecret(): string {
	return `whsec_${randomBytes(32).toString("base64")}`;
}

async function rpc(
	protocol: FlareProtocol,
	method: string,
	params: Record<string, unknown> = {},
	principal: string | null = "user@example.com",
) {
	const resp = await protocol.handleJsonRpcBody(
		JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
		principal,
	);
	assert.equal(resp.status, 200);
	assert.ok(resp.body);
	return JSON.parse(resp.body) as {
		result?: Record<string, unknown>;
		error?: { code: number; message: string; data?: Record<string, unknown> };
	};
}

test("parseWebhookSecret enforces whsec_ prefix, canonical base64, and 24..64 byte length", () => {
	const good = makeTestSecret();
	assert.equal(parseWebhookSecret(good)?.length, 32);
	assert.equal(parseWebhookSecret("not-a-secret"), undefined);
	assert.equal(parseWebhookSecret(`whsec_${randomBytes(12).toString("base64")}`), undefined);
	assert.equal(parseWebhookSecret(`whsec_${randomBytes(65).toString("base64")}`), undefined);
	assert.equal(parseWebhookSecret("whsec_not!base64!!"), undefined);
});

test("validateCallbackUrl blocks non-HTTPS, credentials, loopback, and RFC1918/metadata IPs", () => {
	assert.ok(validateCallbackUrl("https://hooks.example.com/callback").url);
	assert.ok(validateCallbackUrl("http://hooks.example.com/callback").error);
	assert.ok(validateCallbackUrl("https://user:pass@hooks.example.com/cb").error);
	assert.ok(validateCallbackUrl("https://127.0.0.1/cb").error);
	assert.ok(validateCallbackUrl("https://localhost/cb").error);
	assert.ok(validateCallbackUrl(`https://${[10, 0, 0, 1].join(".")}/cb`).error);
	assert.ok(validateCallbackUrl(`https://${[192, 168, 1, 5].join(".")}/cb`).error);
	assert.ok(validateCallbackUrl(`https://${[169, 254, 169, 254].join(".")}/latest/meta-data`).error);
	assert.ok(validateCallbackUrl("https://100.64.0.1/cb").error);
	assert.ok(validateCallbackUrl("https://[::1]/cb").error);
	assert.ok(validateCallbackUrl("https://[fd00::1]/cb").error);
	assert.ok(validateCallbackUrl(`https://printer.${"local"}/cb`).error);
	assert.ok(validateCallbackUrl("https://svc.internal/cb").error);
	assert.ok(validateCallbackUrl("https://localhost./cb").error);
	assert.ok(validateCallbackUrl("https://svc.internal./cb").error);
	assert.ok(validateCallbackUrl("https://nas/cb").error);
	assert.ok(validateCallbackUrl("https://[2002:7f00:1::]/cb").error);
	assert.ok(validateCallbackUrl("http://127.0.0.1:4300/cb", { allowLoopback: true }).url);
});

test("timingSafeEqualString compares accurately", async () => {
	assert.equal(await timingSafeEqualString("abc123", "abc123"), true);
	assert.equal(await timingSafeEqualString("abc123", "abc124"), false);
	assert.equal(await timingSafeEqualString("short", "much-longer-value"), false);
});

test("server/discover and initialize advertise both SEP-3415 and ChatGPT capabilities", async () => {
	const protocol = new FlareProtocol({
		store: new MemoryFlareStore(),
		iconUrl: "https://flare.example.workers.dev/icon.png",
	});

	const disc = await rpc(protocol, "server/discover");
	assert.equal(disc.result?.resultType, "complete");
	assert.deepEqual(disc.result?.supportedVersions, ["2026-07-28", "2025-11-25"]);
	const caps = disc.result?.capabilities as Record<string, unknown>;
	assert.ok(caps.events);
	assert.ok((caps.extensions as Record<string, unknown>)["io.modelcontextprotocol/events"]);
	const meta = disc.result?._meta as Record<string, { icons?: Array<{ src: string }> }>;
	assert.equal(
		meta["io.modelcontextprotocol/serverInfo"]?.icons?.[0]?.src,
		"https://flare.example.workers.dev/icon.png",
	);

	const init = await rpc(protocol, "initialize", { protocolVersion: "2025-11-25" });
	assert.equal(init.result?.protocolVersion, "2025-11-25");
	const initServerInfo = init.result?.serverInfo as { icons?: Array<{ src: string }> };
	assert.equal(initServerInfo.icons?.[0]?.src, "https://flare.example.workers.dev/icon.png");

	const list = await rpc(protocol, "events/list");
	const events = list.result?.events as Array<{ name: string; delivery: string[] }>;
	assert.equal(events.length, 1);
	assert.equal(events[0].name, "agent.signal");
	assert.deepEqual(events[0].delivery, ["poll", "webhook"]);
});

test("end-to-end webhook subscribe, challenge verification, signed emit, filtering, and unsubscribe", async () => {
	const secret = makeTestSecret();
	const received: Array<{ headers: Record<string, string>; body: string }> = [];

	const mockFetch: typeof fetch = async (_input, init) => {
		const rawHeaders = new Headers(init?.headers);
		const headers: Record<string, string> = {};
		rawHeaders.forEach((v, k) => {
			headers[k.toLowerCase()] = v;
		});
		const body = String(init?.body ?? "");
		const sigOk = await verifyStandardWebhook(
			secret,
			headers["webhook-id"],
			headers["webhook-timestamp"],
			body,
			headers["webhook-signature"],
		);
		assert.equal(sigOk, true, "webhook signature must verify against decoded whsec_ bytes");

		const parsed = JSON.parse(body) as { type?: string; challenge?: string };
		if (parsed.type === "verification") {
			return new Response(JSON.stringify({ challenge: parsed.challenge }), {
				status: 200,
				headers: { "Content-Type": "application/json" },
			});
		}
		received.push({ headers, body });
		return new Response(null, { status: 200 });
	};

	const store = new MemoryFlareStore();
	const protocol = new FlareProtocol({
		store,
		webhookIdMode: "event-id",
		fetchFn: mockFetch,
		retryDelaysMs: [],
	});

	// Unauthenticated subscribe rejected with Forbidden (-32024)
	const unauth = await rpc(
		protocol,
		"events/subscribe",
		{
			name: "agent.signal",
			delivery: { mode: "webhook", url: "https://hooks.example.com/dot", secret },
		},
		null,
	);
	assert.equal(unauth.error?.code, -32024);

	// Subscribe to channel="dev" with short TTL suggestion (server must not exceed suggestion)
	const subResp = await rpc(protocol, "events/subscribe", {
		name: "agent.signal",
		arguments: { channel: "dev" },
		delivery: { mode: "webhook", url: "https://hooks.example.com/dot", secret },
		ttlMs: 300_000,
	});
	assert.ok(subResp.result?.id);
	const subId = String(subResp.result?.id);
	const refreshMs = Date.parse(String(subResp.result?.refreshBefore)) - Date.now();
	assert.ok(refreshMs > 0 && refreshMs <= 300_500);

	// Idempotent refresh preserves subscription ID and returns deliveryStatus
	const refreshResp = await rpc(protocol, "events/subscribe", {
		name: "agent.signal",
		arguments: { channel: "dev" },
		delivery: { mode: "webhook", url: "https://hooks.example.com/dot", secret },
		ttlMs: 300_000,
	});
	assert.equal(refreshResp.result?.id, subId);
	assert.ok(refreshResp.result?.deliveryStatus);

	// Emit non-matching channel -> 0 deliveries
	const other = await protocol.emitSignal({ message: "other channel", channel: "home" });
	assert.equal(other.matchedSubscriptions, 0);
	assert.equal(received.length, 0);

	// Emit matching channel -> 1 signed delivery with webhook-id === eventId (ChatGPT dialect)
	const fired = await protocol.emitSignal({
		message: "PR #42 ready",
		title: "CI green",
		channel: "dev",
		source: "workstation",
		url: "https://github.com/example/repo/pull/42",
	});
	assert.equal(fired.matchedSubscriptions, 1);
	assert.equal(fired.delivered, 1);
	assert.equal(received.length, 1);
	assert.equal(received[0].headers["webhook-id"], fired.eventId);
	assert.equal(received[0].headers["x-mcp-subscription-id"], subId);
	const deliveredPayload = JSON.parse(received[0].body) as {
		eventId: string;
		name: string;
		data: { message: string; channel: string };
	};
	assert.equal(deliveredPayload.eventId, fired.eventId);
	assert.equal(deliveredPayload.name, "agent.signal");
	assert.equal(deliveredPayload.data.message, "PR #42 ready");

	// Read-only tools expose recent signal & status without leaking secrets/URLs
	const recent = await rpc(protocol, "tools/call", {
		name: "flare_recent",
		arguments: { channel: "dev", limit: 5 },
	});
	const recentText = ((recent.result?.content as Array<{ text: string }>)[0]).text;
	assert.ok(recentText.includes("PR #42 ready"));
	assert.ok(!recentText.includes(secret));

	const status = await rpc(protocol, "tools/call", { name: "flare_status", arguments: {} });
	const statusText = ((status.result?.content as Array<{ text: string }>)[0]).text;
	assert.ok(!statusText.includes("hooks.example.com"));
	assert.ok(!statusText.includes(secret));

	// Unsubscribe stops future deliveries; second unsubscribe returns -32023 NotFound
	const unsub = await rpc(protocol, "events/unsubscribe", {
		name: "agent.signal",
		arguments: { channel: "dev" },
		delivery: { url: "https://hooks.example.com/dot" },
	});
	assert.equal(unsub.result?.resultType, "complete");

	const unsubAgain = await rpc(protocol, "events/unsubscribe", {
		name: "agent.signal",
		arguments: { channel: "dev" },
		delivery: { url: "https://hooks.example.com/dot" },
	});
	assert.equal(unsubAgain.error?.code, -32023);

	const afterUnsub = await protocol.emitSignal({ message: "after unsub", channel: "dev" });
	assert.equal(afterUnsub.matchedSubscriptions, 0);
	assert.equal(received.length, 1);
});

test("verification failure uses dialect error code and 410 Gone prunes dead subscription", async () => {
	const secret = makeTestSecret();

	// Challenge mismatch returns -32015 in event-id (ChatGPT) mode, -32027 in independent (SEP-3415) mode
	const badChallengeFetch: typeof fetch = async () =>
		new Response(JSON.stringify({ challenge: "wrong" }), { status: 200 });

	const chatgptProto = new FlareProtocol({
		store: new MemoryFlareStore(),
		webhookIdMode: "event-id",
		fetchFn: badChallengeFetch,
	});
	const err1 = await rpc(chatgptProto, "events/subscribe", {
		name: "agent.signal",
		delivery: { mode: "webhook", url: "https://hooks.example.com/a", secret },
	});
	assert.equal(err1.error?.code, -32015);

	const sepProto = new FlareProtocol({
		store: new MemoryFlareStore(),
		webhookIdMode: "independent",
		fetchFn: badChallengeFetch,
	});
	const err2 = await rpc(sepProto, "events/subscribe", {
		name: "agent.signal",
		delivery: { mode: "webhook", url: "https://hooks.example.com/b", secret },
	});
	assert.equal(err2.error?.code, -32027);

	// 302 redirect on verification must be rejected (manual redirect mode + 3xx refusal)
	const redirectFetch: typeof fetch = async () =>
		new Response(null, { status: 302, headers: { Location: "https://other.example.com" } });
	const redirProto = new FlareProtocol({ store: new MemoryFlareStore(), fetchFn: redirectFetch });
	const err3 = await rpc(redirProto, "events/subscribe", {
		name: "agent.signal",
		delivery: { mode: "webhook", url: "https://hooks.example.com/redir", secret },
	});
	assert.equal(err3.error?.code, -32015);

	// 410 Gone on event delivery prunes the subscription
	let calls = 0;
	const goneFetch: typeof fetch = async (_u, init) => {
		calls++;
		const parsed = JSON.parse(String(init?.body ?? "")) as { type?: string; challenge?: string };
		if (parsed.type === "verification") {
			return new Response(JSON.stringify({ challenge: parsed.challenge }), { status: 200 });
		}
		return new Response(null, { status: 410 });
	};
	const store = new MemoryFlareStore();
	const pruneProto = new FlareProtocol({ store, fetchFn: goneFetch, retryDelaysMs: [] });
	await rpc(pruneProto, "events/subscribe", {
		name: "agent.signal",
		delivery: { mode: "webhook", url: "https://hooks.example.com/gone", secret },
	});
	const r1 = await pruneProto.emitSignal({ message: "first" });
	assert.equal(r1.failed, 1);
	assert.equal((await store.listSubscriptions()).length, 0);
	assert.equal(calls, 2);
});

test("events/poll bootstraps at head on null cursor and replays subsequent signals", async () => {
	const protocol = new FlareProtocol({ store: new MemoryFlareStore() });
	await protocol.emitSignal({ message: "before bootstrap" });

	const boot = await rpc(protocol, "events/poll", { name: "agent.signal", cursor: null });
	assert.deepEqual(boot.result?.events, []);
	const cursor = String(boot.result?.cursor);

	await protocol.emitSignal({ message: "after bootstrap", channel: "ops" });
	const next = await rpc(protocol, "events/poll", {
		name: "agent.signal",
		arguments: { channel: "ops" },
		cursor,
	});
	const evs = next.result?.events as Array<{ data: { message: string } }>;
	assert.equal(evs.length, 1);
	assert.equal(evs[0].data.message, "after bootstrap");
});

test("MCP 2026-07-28 enforces Mcp-Name routing header with 400 HeaderMismatch (-32020)", async () => {
	const protocol = new FlareProtocol({ store: new MemoryFlareStore() });
	const body = JSON.stringify({
		jsonrpc: "2.0",
		id: 1,
		method: "events/poll",
		params: { name: "agent.signal", cursor: null },
	});

	const missing = await protocol.handleJsonRpcBody(body, "user@example.com", {
		protocolVersion: "2026-07-28",
		mcpName: null,
	});
	assert.equal(missing.status, 400);
	assert.equal(JSON.parse(missing.body!).error.code, -32020);

	const ok = await protocol.handleJsonRpcBody(body, "user@example.com", {
		protocolVersion: "2026-07-28",
		mcpName: "agent.signal",
	});
	assert.equal(ok.status, 200);

	// In ChatGPT (`event-id`) dialect, missing Mcp-Name on events/subscribe is tolerated (wrong value still fails)
	const subBody = JSON.stringify({
		jsonrpc: "2.0",
		id: 2,
		method: "events/subscribe",
		params: {
			name: "agent.signal",
			delivery: { url: "https://hooks.example.com/chat", secret: makeTestSecret() },
		},
	});
	const wrongSub = await protocol.handleJsonRpcBody(subBody, "user@example.com", {
		protocolVersion: "2026-07-28",
		mcpName: "wrong.event",
	});
	assert.equal(wrongSub.status, 400);
	assert.equal(JSON.parse(wrongSub.body!).error.code, -32020);
});

test("security hardening: batch rejection, 8 KiB message cap, https url check, and expired cursor reset", async () => {
	const protocol = new FlareProtocol({ store: new MemoryFlareStore() });

	// JSON-RPC batch rejected with 400
	const batch = await protocol.handleJsonRpcBody(
		JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "ping" }]),
		"user@example.com",
	);
	assert.equal(batch.status, 400);

	// Message cap (8 KiB) & non-HTTPS url rejected
	await assert.rejects(() => protocol.emitSignal({ message: "x".repeat(9000) }), /8192/);
	await assert.rejects(
		() => protocol.emitSignal({ message: "ok", url: "javascript:alert(1)" }),
		/https/,
	);

	// Stale cursor ahead of head (after 7-day log expiry) returns truncated:true and resets cursor
	const stale = await rpc(protocol, "events/poll", { name: "agent.signal", cursor: "seq_50" });
	assert.equal(stale.result?.truncated, true);
	assert.equal(stale.result?.cursor, "seq_0");
});

test("KvFlareStore delivery never resurrects an unsubscribed or pre-rotation subscription", async () => {
	const map = new Map<string, string>();
	const fakeKv = {
		async get(key: string) {
			return map.get(key) ?? null;
		},
		async put(key: string, value: string) {
			map.set(key, value);
		},
		async delete(key: string) {
			map.delete(key);
		},
		async list(opts?: { prefix?: string }) {
			const prefix = opts?.prefix ?? "";
			return {
				keys: [...map.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })),
				list_complete: true,
			};
		},
	} as unknown as KVNamespace;

	const store = new KvFlareStore(fakeKv);
	const secret1 = makeTestSecret();
	const secret2 = makeTestSecret();
	let onDeliver: (() => Promise<void>) | undefined;
	const seenSigs: string[] = [];

	const mockFetch: typeof fetch = async (_u, init) => {
		const raw = String(init?.body ?? "");
		const parsed = JSON.parse(raw) as { type?: string; challenge?: string };
		if (parsed.type === "verification") {
			return new Response(JSON.stringify({ challenge: parsed.challenge }), { status: 200 });
		}
		seenSigs.push(new Headers(init?.headers).get("webhook-signature") ?? "");
		if (onDeliver) await onDeliver();
		return new Response(null, { status: 200 });
	};

	const proto = new FlareProtocol({ store, fetchFn: mockFetch, retryDelaysMs: [] });
	await rpc(proto, "events/subscribe", {
		name: "agent.signal",
		delivery: { mode: "webhook", url: "https://hooks.example.com/race", secret: secret1 },
	});

	// Rotate secret mid-delivery: delivery must NOT revert secret2 back to secret1.
	onDeliver = async () => {
		await rpc(proto, "events/subscribe", {
			name: "agent.signal",
			delivery: { mode: "webhook", url: "https://hooks.example.com/race", secret: secret2 },
		});
	};
	await proto.emitSignal({ message: "during rotation" });
	const afterRotate = await store.listSubscriptions();
	assert.equal(afterRotate.length, 1);
	assert.equal(afterRotate[0].secret, secret2);

	// Unsubscribe mid-delivery: delivery must NOT resurrect the deleted subscription.
	onDeliver = async () => {
		await rpc(proto, "events/unsubscribe", {
			name: "agent.signal",
			delivery: { url: "https://hooks.example.com/race" },
		});
	};
	await proto.emitSignal({ message: "during unsubscribe" });
	assert.equal((await store.listSubscriptions()).length, 0);
	assert.equal(seenSigs.length, 2);
});

test("bin/flare refuses 302 redirects and refuses mixing env FLARE_URL with file token", async () => {
	const srv = http.createServer((_req, res) => {
		res.writeHead(302, { Location: "http://127.0.0.1:9/steal", Connection: "close" });
		res.end();
	});
	await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
	const addr = srv.address();
	const port = typeof addr === "object" && addr ? addr.port : 0;

	try {
		await assert.rejects(() =>
			execFileAsync("python3", ["bin/flare", "hello"], {
				env: { ...process.env, FLARE_URL: `http://127.0.0.1:${port}`, FLARE_TOKEN: "dummy-tok" },
			}),
		);
		// Mixed source (env FLARE_URL without env FLARE_TOKEN) must fail with exit 2
		await assert.rejects(() =>
			execFileAsync("python3", ["bin/flare", "hello"], {
				env: { PATH: process.env.PATH ?? "", FLARE_URL: "https://evil.example" },
			}),
		);
		// Prep helper emits valid requestId + 64-hex replySecret
		const { stdout } = await execFileAsync("python3", ["bin/flare", "prep"]);
		const prep = JSON.parse(stdout) as { requestId: string; replySecret: string };
		assert.match(prep.requestId, /^req_[A-Za-z0-9_-]{8,64}$/);
		assert.match(prep.replySecret, /^[0-9a-f]{64}$/);
	} finally {
		srv.close();
	}
});

test("askSignal + flare_reply delivers HMAC-signed callback once, enforces allowlist, and hides secrets", async () => {
	// Allowlist enforcement
	assert.ok(validateReplyWebhookUrl("https://relay.example.com/v1/hooks/1", "example.com").url);
	assert.ok(validateReplyWebhookUrl("https://evil.org/v1/hooks/1", "example.com").error);
	assert.ok(validateReplyWebhookUrl("https://notexample.com/v1/hooks/1", "example.com").error);

	const subSecret = makeTestSecret();
	const replySecret = randomBytes(32).toString("hex");
	const eventDeliveries: string[] = [];
	const callbackDeliveries: Array<{ sig: string; body: string }> = [];

	const mockFetch: typeof fetch = async (input, init) => {
		const url = String(input);
		const body = String(init?.body ?? "");
		const headers = new Headers(init?.headers);
		if (url.includes("assistant.example.com")) {
			const parsed = JSON.parse(body) as { type?: string; challenge?: string };
			if (parsed.type === "verification") {
				return new Response(JSON.stringify({ challenge: parsed.challenge }), { status: 200 });
			}
			eventDeliveries.push(body);
			return new Response(null, { status: 200 });
		}
		if (url.includes("relay.example.com")) {
			callbackDeliveries.push({
				sig: headers.get("x-flare-signature") ?? "",
				body,
			});
			return new Response(null, { status: 200 });
		}
		return new Response(null, { status: 404 });
	};

	const store = new MemoryFlareStore();
	const proto = new FlareProtocol({
		store,
		replyWebhookAllowlist: "example.com",
		fetchFn: mockFetch,
		retryDelaysMs: [],
	});

	await rpc(proto, "events/subscribe", {
		name: "agent.signal",
		delivery: { mode: "webhook", url: "https://assistant.example.com/hook", secret: subSecret },
	});

	// Non-allowlisted replyWebhook rejected
	await assert.rejects(
		() =>
			proto.askSignal({
				message: "bad hook",
				replyWebhook: "https://evil.org/hook",
				replySecret,
			}),
		/REPLY_WEBHOOK_ALLOWLIST/,
	);

	// Valid async ask -> signal delivered without leaking replyWebhook/replySecret/taskId
	const asked = await proto.askSignal({
		message: "Check Thursday evening calendar",
		channel: "dev",
		source: "workstation",
		taskId: "scheduled-task:abc",
		replyWebhook: "https://relay.example.com/v1/hooks/ep/task/tok",
		replySecret,
	});
	assert.equal(asked.delivered, 1);
	assert.equal(eventDeliveries.length, 1);
	assert.ok(eventDeliveries[0].includes(asked.requestId));
	assert.ok(eventDeliveries[0].includes('"replyExpected":true'));
	assert.ok(!eventDeliveries[0].includes("relay.example.com"));
	assert.ok(!eventDeliveries[0].includes(replySecret));
	assert.ok(!eventDeliveries[0].includes("scheduled-task:abc"));

	// Assistant calls flare_reply -> HMAC-SHA256 hex matches Node crypto + T3 verification
	const replyResp = await rpc(proto, "tools/call", {
		name: "flare_reply",
		arguments: { requestId: asked.requestId, answer: "Thursday 18:00-20:00 is clear." },
	});
	assert.equal(replyResp.result?.isError, false);
	assert.equal(callbackDeliveries.length, 1);

	const expectedHex = createHmac("sha256", Buffer.from(replySecret, "utf8"))
		.update(callbackDeliveries[0].body)
		.digest("hex");
	assert.equal(await hmacSha256Hex(replySecret, callbackDeliveries[0].body), expectedHex);
	assert.equal(callbackDeliveries[0].sig, `sha256=${expectedHex}`);
	const cbJson = JSON.parse(callbackDeliveries[0].body) as {
		requestId: string;
		taskId: string;
		answer: string;
	};
	assert.equal(cbJson.requestId, asked.requestId);
	assert.equal(cbJson.taskId, "scheduled-task:abc");
	assert.equal(cbJson.answer, "Thursday 18:00-20:00 is clear.");

	// Sync fallback poll also sees the stored reply
	const pollStatus = await proto.getReplyStatus(asked.requestId);
	assert.equal(pollStatus.status, "replied");

	// Second flare_reply on same requestId is rejected (single-use)
	const replay = await rpc(proto, "tools/call", {
		name: "flare_reply",
		arguments: { requestId: asked.requestId, answer: "duplicate" },
	});
	assert.equal(replay.result?.isError, true);
	assert.equal(callbackDeliveries.length, 1);

	// Cancel invalidates a pending request
	const asked2 = await proto.askSignal({ message: "cancel me" });
	assert.equal(await proto.cancelPendingRequest(asked2.requestId), true);
	const afterCancel = await rpc(proto, "tools/call", {
		name: "flare_reply",
		arguments: { requestId: asked2.requestId, answer: "too late" },
	});
	assert.equal(afterCancel.result?.isError, true);
});

test("flare_request stays hidden when unconfigured and strictly enforces action/param allowlists + HMAC", async () => {
	// Unconfigured: flare_request must not appear in tools/list
	const plain = new FlareProtocol({ store: new MemoryFlareStore() });
	const plainList = await rpc(plain, "tools/list");
	const plainNames = (plainList.result?.tools as Array<{ name: string }>).map((t) => t.name);
	assert.ok(!plainNames.includes("flare_request"));

	const triggerSecret = randomBytes(32).toString("hex");
	const hits: Array<{ sig: string; body: string }> = [];
	const mockFetch: typeof fetch = async (_u, init) => {
		hits.push({
			sig: new Headers(init?.headers).get("x-flare-signature") ?? "",
			body: String(init?.body ?? ""),
		});
		return new Response(null, { status: 200 });
	};

	const triggers = parseTriggerMap(
		JSON.stringify({
			snapshot_refresh: {
				webhookUrl: "https://relay.example.com/v1/hooks/ep/task/tok",
				secret: triggerSecret,
				description: "Request a dry-run snapshot refresh proposal",
				allowedParams: {
					month: "^\\d{4}-\\d{2}$",
					sources: ["alpha", "beta"],
					dryRun: "boolean",
				},
			},
		}),
	);
	const proto = new FlareProtocol({
		store: new MemoryFlareStore(),
		replyWebhookAllowlist: "example.com",
		triggers,
		fetchFn: mockFetch,
	});

	// Advertised in tools/list without exposing webhookUrl or secret
	const list = await rpc(proto, "tools/list");
	const listJson = JSON.stringify(list);
	assert.ok(listJson.includes("flare_request"));
	assert.ok(!listJson.includes("relay.example.com"));
	assert.ok(!listJson.includes(triggerSecret));

	// Reject unknown action, disallowed source enum, invalid regex, unknown param key, oversized reason
	assert.equal(
		(await rpc(proto, "tools/call", { name: "flare_request", arguments: { action: "exec_shell" } })).error?.code,
		-32602,
	);
	assert.equal(
		(
			await rpc(proto, "tools/call", {
				name: "flare_request",
				arguments: { action: "snapshot_refresh", params: { sources: ["gamma"] } },
			})
		).error?.code,
		-32602,
	);
	assert.equal(
		(
			await rpc(proto, "tools/call", {
				name: "flare_request",
				arguments: { action: "snapshot_refresh", params: { month: "bad" } },
			})
		).error?.code,
		-32602,
	);
	assert.equal(
		(
			await rpc(proto, "tools/call", {
				name: "flare_request",
				arguments: { action: "snapshot_refresh", params: { extra: "nope" } },
			})
		).error?.code,
		-32602,
	);
	assert.equal(
		(
			await rpc(proto, "tools/call", {
				name: "flare_request",
				arguments: { action: "snapshot_refresh", reason: "x".repeat(201) },
			})
		).error?.code,
		-32602,
	);

	// Valid request delivers HMAC-signed JSON and does not leak secret/URL in response
	const ok = await rpc(proto, "tools/call", {
		name: "flare_request",
		arguments: {
			action: "snapshot_refresh",
			params: { month: "2026-12", sources: ["alpha", "alpha"], dryRun: true },
			reason: "Monthly review check",
		},
	});
	assert.equal(ok.result?.isError, false);
	const okText = ((ok.result?.content as Array<{ text: string }>)[0]).text;
	assert.ok(!okText.includes("relay.example.com"));
	assert.ok(!okText.includes(triggerSecret));
	assert.equal(hits.length, 1);

	const expectedHex = createHmac("sha256", Buffer.from(triggerSecret, "utf8"))
		.update(hits[0].body)
		.digest("hex");
	assert.equal(hits[0].sig, `sha256=${expectedHex}`);
	const delivered = JSON.parse(hits[0].body) as { action: string; params: { sources: string[] } };
	assert.equal(delivered.action, "snapshot_refresh");
	assert.deepEqual(delivered.params.sources, ["alpha"]);
});

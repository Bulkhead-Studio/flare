export interface SignalData {
	message: string;
	channel: string;
	title?: string;
	source?: string;
	url?: string;
	requestId?: string;
	replyExpected?: boolean;
	expiresAt?: string;
	metadata?: Record<string, unknown>;
}

export interface PendingRequest {
	requestId: string;
	taskId?: string;
	callbackUrl?: string;
	callbackSecret?: string;
	channel: string;
	createdAt: number;
	expiresAt: number;
	status: "pending" | "replied";
}

export interface StoredReply {
	requestId: string;
	answer: string;
	repliedAt: string;
}

export interface StoredSignal {
	seq: number;
	eventId: string;
	name: "agent.signal";
	timestamp: string;
	data: SignalData;
}

export interface SubscriptionArgs {
	channel?: string;
	source?: string;
}

export type DeliveryErrorCategory =
	| "connection_refused"
	| "timeout"
	| "tls_error"
	| "http_4xx"
	| "http_5xx";

export interface DeliveryStatusRecord {
	active: boolean;
	lastDeliveryAt: number | null;
	lastError: DeliveryErrorCategory | null;
	failedSince?: number;
}

export interface WebhookSubscription {
	key: string;
	id: string;
	principal: string;
	name: "agent.signal";
	arguments: SubscriptionArgs;
	url: string;
	secret: string;
	previousSecret?: { value: string; until: number };
	refreshBefore: number;
	createdAt: number;
}

export interface SignalLogState {
	head: number;
	events: StoredSignal[];
}

export interface FlareStore {
	getLog(): Promise<SignalLogState>;
	appendSignal(signal: Omit<StoredSignal, "seq">): Promise<StoredSignal>;
	listSubscriptions(): Promise<WebhookSubscription[]>;
	getSubscription(key: string): Promise<WebhookSubscription | null>;
	putSubscription(sub: WebhookSubscription): Promise<void>;
	deleteSubscription(key: string): Promise<boolean>;
	getDeliveryStatus(key: string): Promise<DeliveryStatusRecord>;
	putDeliveryStatus(key: string, status: DeliveryStatusRecord, ttlMs: number): Promise<void>;
	isEndpointVerified(cacheKey: string, now: number): Promise<boolean>;
	markEndpointVerified(cacheKey: string, untilMs: number): Promise<void>;
	putPendingRequest(req: PendingRequest): Promise<void>;
	getPendingRequest(requestId: string): Promise<PendingRequest | null>;
	deletePendingRequest(requestId: string): Promise<boolean>;
	putReply(reply: StoredReply, ttlMs: number): Promise<void>;
	getReply(requestId: string): Promise<StoredReply | null>;
}

const MAX_RETAINED_EVENTS = 100;
const LOG_KV_KEY = "flare:log:v1";
const SUB_PREFIX = "flare:sub:";
const STATUS_PREFIX = "flare:status:";
const VERIFIED_PREFIX = "flare:verified:";
const REQ_PREFIX = "flare:req:";
const REPLY_PREFIX = "flare:reply:";

const DEFAULT_STATUS: DeliveryStatusRecord = {
	active: true,
	lastDeliveryAt: null,
	lastError: null,
};

export class MemoryFlareStore implements FlareStore {
	private head = 0;
	private events: StoredSignal[] = [];
	private subs = new Map<string, WebhookSubscription>();
	private statuses = new Map<string, DeliveryStatusRecord>();
	private verified = new Map<string, number>();
	private requests = new Map<string, PendingRequest>();
	private replies = new Map<string, StoredReply>();

	async getLog(): Promise<SignalLogState> {
		return { head: this.head, events: [...this.events] };
	}

	async appendSignal(signal: Omit<StoredSignal, "seq">): Promise<StoredSignal> {
		const stored: StoredSignal = { ...signal, seq: ++this.head };
		this.events.push(stored);
		if (this.events.length > MAX_RETAINED_EVENTS) {
			this.events.splice(0, this.events.length - MAX_RETAINED_EVENTS);
		}
		return stored;
	}

	async listSubscriptions(): Promise<WebhookSubscription[]> {
		const now = Date.now();
		return [...this.subs.values()].filter((s) => s.refreshBefore > now);
	}

	async getSubscription(key: string): Promise<WebhookSubscription | null> {
		const sub = this.subs.get(key);
		if (!sub || sub.refreshBefore <= Date.now()) return null;
		return sub;
	}

	async putSubscription(sub: WebhookSubscription): Promise<void> {
		this.subs.set(sub.key, sub);
	}

	async deleteSubscription(key: string): Promise<boolean> {
		this.statuses.delete(key);
		return this.subs.delete(key);
	}

	async getDeliveryStatus(key: string): Promise<DeliveryStatusRecord> {
		return this.statuses.get(key) ?? { ...DEFAULT_STATUS };
	}

	async putDeliveryStatus(key: string, status: DeliveryStatusRecord, _ttlMs: number): Promise<void> {
		this.statuses.set(key, status);
	}

	async isEndpointVerified(cacheKey: string, now: number): Promise<boolean> {
		const until = this.verified.get(cacheKey);
		return until !== undefined && until > now;
	}

	async markEndpointVerified(cacheKey: string, untilMs: number): Promise<void> {
		this.verified.set(cacheKey, untilMs);
	}

	async putPendingRequest(req: PendingRequest): Promise<void> {
		this.requests.set(req.requestId, req);
	}

	async getPendingRequest(requestId: string): Promise<PendingRequest | null> {
		const req = this.requests.get(requestId);
		if (!req || req.expiresAt <= Date.now()) return null;
		return req;
	}

	async deletePendingRequest(requestId: string): Promise<boolean> {
		return this.requests.delete(requestId);
	}

	async putReply(reply: StoredReply, _ttlMs: number): Promise<void> {
		this.replies.set(reply.requestId, reply);
	}

	async getReply(requestId: string): Promise<StoredReply | null> {
		return this.replies.get(requestId) ?? null;
	}
}

/**
 * KV-backed store with one KV key per subscription (`flare:sub:<key>`) and a separate
 * best-effort delivery status key (`flare:status:<key>`) so delivery attempts can never
 * clobber an unsubscribe or a rotated signing secret.
 */
export class KvFlareStore implements FlareStore {
	private readonly kv: KVNamespace;

	constructor(kv: KVNamespace) {
		this.kv = kv;
	}

	async getLog(): Promise<SignalLogState> {
		const raw = await this.kv.get(LOG_KV_KEY);
		if (!raw) return { head: 0, events: [] };
		try {
			const parsed = JSON.parse(raw) as Partial<SignalLogState>;
			return {
				head: typeof parsed.head === "number" ? parsed.head : 0,
				events: Array.isArray(parsed.events) ? parsed.events : [],
			};
		} catch {
			return { head: 0, events: [] };
		}
	}

	async appendSignal(signal: Omit<StoredSignal, "seq">): Promise<StoredSignal> {
		const log = await this.getLog();
		const stored: StoredSignal = { ...signal, seq: log.head + 1 };
		const events = [...log.events, stored].slice(-MAX_RETAINED_EVENTS);
		await this.kv.put(LOG_KV_KEY, JSON.stringify({ head: stored.seq, events }), {
			expirationTtl: 7 * 24 * 60 * 60,
		});
		return stored;
	}

	async listSubscriptions(): Promise<WebhookSubscription[]> {
		const now = Date.now();
		const listed = await this.kv.list({ prefix: SUB_PREFIX });
		const subs: WebhookSubscription[] = [];
		for (const item of listed.keys) {
			const raw = await this.kv.get(item.name);
			if (!raw) continue;
			try {
				const sub = JSON.parse(raw) as WebhookSubscription;
				if (sub && typeof sub.refreshBefore === "number" && sub.refreshBefore > now) {
					subs.push(sub);
				}
			} catch {
				// Skip malformed entry.
			}
		}
		return subs;
	}

	async getSubscription(key: string): Promise<WebhookSubscription | null> {
		const raw = await this.kv.get(`${SUB_PREFIX}${key}`);
		if (!raw) return null;
		try {
			const sub = JSON.parse(raw) as WebhookSubscription;
			if (!sub || sub.refreshBefore <= Date.now()) return null;
			return sub;
		} catch {
			return null;
		}
	}

	async putSubscription(sub: WebhookSubscription): Promise<void> {
		const ttlSec = Math.max(60, Math.ceil((sub.refreshBefore - Date.now()) / 1000) + 60);
		await this.kv.put(`${SUB_PREFIX}${sub.key}`, JSON.stringify(sub), {
			expirationTtl: ttlSec,
		});
	}

	async deleteSubscription(key: string): Promise<boolean> {
		const existing = await this.kv.get(`${SUB_PREFIX}${key}`);
		if (!existing) return false;
		await this.kv.delete(`${SUB_PREFIX}${key}`);
		await this.kv.delete(`${STATUS_PREFIX}${key}`).catch(() => {});
		return true;
	}

	async getDeliveryStatus(key: string): Promise<DeliveryStatusRecord> {
		const raw = await this.kv.get(`${STATUS_PREFIX}${key}`);
		if (!raw) return { ...DEFAULT_STATUS };
		try {
			const parsed = JSON.parse(raw) as Partial<DeliveryStatusRecord>;
			return {
				active: parsed.active ?? true,
				lastDeliveryAt: typeof parsed.lastDeliveryAt === "number" ? parsed.lastDeliveryAt : null,
				lastError: parsed.lastError ?? null,
				...(typeof parsed.failedSince === "number" ? { failedSince: parsed.failedSince } : {}),
			};
		} catch {
			return { ...DEFAULT_STATUS };
		}
	}

	async putDeliveryStatus(key: string, status: DeliveryStatusRecord, ttlMs: number): Promise<void> {
		const ttlSec = Math.max(60, Math.ceil(ttlMs / 1000));
		await this.kv.put(`${STATUS_PREFIX}${key}`, JSON.stringify(status), {
			expirationTtl: ttlSec,
		});
	}

	async isEndpointVerified(cacheKey: string, now: number): Promise<boolean> {
		const raw = await this.kv.get(`${VERIFIED_PREFIX}${cacheKey}`);
		if (!raw) return false;
		const until = Number(raw);
		return Number.isFinite(until) && until > now;
	}

	async markEndpointVerified(cacheKey: string, untilMs: number): Promise<void> {
		const ttlSec = Math.max(60, Math.ceil((untilMs - Date.now()) / 1000));
		await this.kv.put(`${VERIFIED_PREFIX}${cacheKey}`, String(untilMs), {
			expirationTtl: ttlSec,
		});
	}

	async putPendingRequest(req: PendingRequest): Promise<void> {
		const ttlSec = Math.max(60, Math.ceil((req.expiresAt - Date.now()) / 1000) + 60);
		await this.kv.put(`${REQ_PREFIX}${req.requestId}`, JSON.stringify(req), {
			expirationTtl: ttlSec,
		});
	}

	async getPendingRequest(requestId: string): Promise<PendingRequest | null> {
		const raw = await this.kv.get(`${REQ_PREFIX}${requestId}`);
		if (!raw) return null;
		try {
			const parsed = JSON.parse(raw) as PendingRequest;
			if (!parsed || parsed.expiresAt <= Date.now()) return null;
			return parsed;
		} catch {
			return null;
		}
	}

	async deletePendingRequest(requestId: string): Promise<boolean> {
		const existing = await this.kv.get(`${REQ_PREFIX}${requestId}`);
		if (!existing) return false;
		await this.kv.delete(`${REQ_PREFIX}${requestId}`);
		return true;
	}

	async putReply(reply: StoredReply, ttlMs: number): Promise<void> {
		const ttlSec = Math.max(300, Math.ceil(ttlMs / 1000));
		await this.kv.put(`${REPLY_PREFIX}${reply.requestId}`, JSON.stringify(reply), {
			expirationTtl: ttlSec,
		});
	}

	async getReply(requestId: string): Promise<StoredReply | null> {
		// Check existence via list() first to avoid KV 60s negative-read caching across PoPs.
		const key = `${REPLY_PREFIX}${requestId}`;
		const listed = await this.kv.list({ prefix: key, limit: 1 });
		if (!listed.keys.some((k) => k.name === key)) return null;
		const raw = await this.kv.get(key);
		if (!raw) return null;
		try {
			return JSON.parse(raw) as StoredReply;
		} catch {
			return null;
		}
	}
}

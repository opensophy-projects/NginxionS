// L7 bans → nginxions-edge bridge.
//
// CrowdSec decisions (including bans produced from open-appsec logs via the nginxions/openappsec-prevent
// scenario, manual bans and cluster bans) are projected into the edge nftables set and XDP ban map, so a source
// banned at L7 is dropped at L3/L4 before nginx or any other service sees its packets. The bridge is one-way and
// owns only edge bans whose reason starts with "crowdsec:"; local L4/IDS/manual edge bans are never removed or
// overridden. Everything is local: LAPI on the compose network, edge over its Unix socket.
import { isIP } from "node:net";
import { edgeRequest, edgeSocket } from "../../edge-client.js";

// The backend logger (signale) is loaded lazily so this module can also be imported by a standalone host CLI or a
// test without the whole backend dependency tree; falls back to console when unavailable.
const resolveLog = async (log) => {
	if (log) return log;
	try {
		return (await import("../../../logger.js")).global;
	} catch {
		return console;
	}
};

export const EDGE_BAN_PREFIX = "crowdsec:";
const REFRESH_GRACE_SEC = 15;
const MAX_TTL_SEC = 365 * 24 * 3600;
const MAX_REASON = 200;
const DEFAULT_SKIP_ORIGINS = ["lists", "CAPI"];

/** interval of the background sync; env NGINXIONS_EDGE_SYNC_INTERVAL_MS (seconds not allowed, minimum 1s) */
export const syncIntervalMs = () => {
	const value = Number(process.env.NGINXIONS_EDGE_SYNC_INTERVAL_MS || 10000);
	return Number.isFinite(value) && value >= 1000 ? value : 10000;
};

/** origins excluded by default: bulk blocklists/community lists are handled by their own bouncer */
export const skipOrigins = () => {
	const raw = process.env.NGINXIONS_EDGE_SYNC_SKIP_ORIGINS;
	if (raw === undefined) return DEFAULT_SKIP_ORIGINS;
	return raw
		.split(",")
		.map((s) => s.trim())
		.filter(Boolean);
};

/**
 * Seconds of a CrowdSec/Go duration ("3h59m56.3s", "1m30s", "500ms", "2d", "45s"); 0 for an empty, negative or
 * malformed duration. Fractional seconds are rounded up so a ban is never shortened.
 */
export const parseDurationSeconds = (raw) => {
	if (typeof raw === "number" && Number.isFinite(raw)) return raw > 0 ? Math.ceil(raw) : 0;
	if (typeof raw !== "string") return 0;
	const text = raw.trim();
	if (!text) return 0;
	if (/^\d+$/.test(text)) return Number(text);
	const units = { ms: 0.001, s: 1, m: 60, h: 3600, d: 86400 };
	const re = /(\d+(?:\.\d+)?)(ms|s|m|h|d)/g;
	let total = 0;
	let end = 0;
	for (const match of text.matchAll(re)) {
		if (match.index !== end) return 0;
		total += Number(match[1]) * units[match[2]];
		end = match.index + match[0].length;
	}
	if (end !== text.length || total <= 0) return 0;
	return Math.ceil(total);
};

export const isCIDR = (value) => {
	const slash = value.indexOf("/");
	if (slash <= 0 || slash !== value.lastIndexOf("/")) return false;
	const ip = value.slice(0, slash);
	const rawPrefix = value.slice(slash + 1);
	if (!/^\d{1,3}$/.test(rawPrefix)) return false;
	const family = isIP(ip);
	const prefix = Number(rawPrefix);
	if (family === 4) return prefix >= 0 && prefix <= 32;
	if (family === 6) return prefix >= 0 && prefix <= 128;
	return false;
};

/** target accepted by the edge ban API: single IP or CIDR for CrowdSec scope Ip/Range */
export const decisionTarget = (decision) => {
	const value = String(decision?.value ?? "").trim();
	if (!value || value.length > 64) return null;
	const scope = String(decision?.scope ?? "").toLowerCase();
	if (scope === "ip") return isIP(value) ? value : null;
	if (scope === "range") return isCIDR(value) ? value : null;
	return null;
};

const reasonOf = (decision) => {
	const origin = String(decision?.origin || "crowdsec").trim() || "crowdsec";
	const scenario = String(decision?.scenario || "decision").trim() || "decision";
	return `${EDGE_BAN_PREFIX}${origin}:${scenario}`.slice(0, MAX_REASON);
};

/**
 * Active CrowdSec decisions → desired edge bans (Map by target) plus counters of skipped entries.
 * Only type "ban" and scopes Ip/Range are representable as an edge ban; simulated, captcha and bulk origins are
 * skipped. For duplicate targets the longest TTL wins.
 */
export const desiredEdgeBans = (decisions = [], { now = Date.now(), skip = skipOrigins() } = {}) => {
	const bans = new Map();
	const skipped = { simulated: 0, type: 0, scope: 0, duration: 0, origin: 0, capped: 0 };
	const skippedOrigins = new Set(skip);
	for (const d of decisions ?? []) {
		if (!d || d.simulated === true) {
			skipped.simulated++;
			continue;
		}
		if (skippedOrigins.has(String(d.origin ?? ""))) {
			skipped.origin++;
			continue;
		}
		if (String(d.type ?? "ban").toLowerCase() !== "ban") {
			skipped.type++;
			continue;
		}
		const target = decisionTarget(d);
		if (!target) {
			skipped.scope++;
			continue;
		}
		let ttl = parseDurationSeconds(d.duration);
		if (!ttl && d.until) {
			const until = Date.parse(d.until);
			if (Number.isFinite(until)) ttl = Math.ceil((until - now) / 1000);
		}
		if (!ttl) {
			skipped.duration++;
			continue;
		}
		if (ttl > MAX_TTL_SEC) {
			ttl = MAX_TTL_SEC;
			skipped.capped++;
		}
		const reason = reasonOf(d);
		const current = bans.get(target);
		if (!current || ttl > current.ttlSeconds) bans.set(target, { ip: target, ttlSeconds: ttl, reason });
	}
	return { bans, skipped };
};

/**
 * Diff desired bans against the bans currently reported by edge. Returns adds (new or extended managed bans) and
 * removes (managed bans that are no longer desired). Bans whose reason is not "crowdsec:*" are left untouched.
 */
export const planEdgeSync = ({ decisions = [], edgeBans = {}, now = Date.now(), skip = skipOrigins() } = {}) => {
	const { bans, skipped } = desiredEdgeBans(decisions, { now, skip });
	const adds = [];
	const removes = [];
	for (const [target, want] of bans) {
		const have = edgeBans?.[target];
		const haveUntil = have?.expiresAt ? Date.parse(have.expiresAt) : 0;
		const haveActive = haveUntil > now;
		const managed = String(have?.reason ?? "").startsWith(EDGE_BAN_PREFIX);
		// An active ban owned by another component (L4/IDS/manual) already blocks the target: do not touch it.
		if (haveActive && !managed) continue;
		const remaining = haveActive ? (haveUntil - now) / 1000 : 0;
		if (!haveActive || remaining < want.ttlSeconds - REFRESH_GRACE_SEC) adds.push(want);
	}
	for (const [target, have] of Object.entries(edgeBans ?? {})) {
		if (!String(have?.reason ?? "").startsWith(EDGE_BAN_PREFIX)) continue;
		if (!bans.has(target)) removes.push(target);
	}
	return { adds, removes, desired: bans.size, skipped };
};

const state = {
	running: false,
	timer: null,
	lastSync: null,
	lastError: null,
	lastResult: null,
};

export const edgeSyncStatus = () => ({ ...state, timer: undefined });

const edgeError = (res) => res?.data?.error?.message || `HTTP ${res?.status}`;

/**
 * One sync round: read LAPI decisions and edge bans, apply the diff through the edge Unix socket.
 * Dependencies are injectable for tests (fetchDecisions, request, socketPath, now, log).
 */
export const syncEdgeOnce = async ({
	request = edgeRequest,
	socketPath = edgeSocket(),
	fetchDecisions = async () => (await import("../../crowdsec/lapi.js")).decisions(),
	now = () => Date.now(),
	skip = skipOrigins(),
	log,
} = {}) => {
	const out = await resolveLog(log);
	const at = now();
	const [decisions, listed] = await Promise.all([
		fetchDecisions(),
		request("GET", "/bans", undefined, { socketPath }),
	]);
	if (!listed || listed.status < 200 || listed.status >= 300) {
		throw new Error(`edge GET /bans: ${edgeError(listed)}`);
	}
	const plan = planEdgeSync({ decisions, edgeBans: listed.data?.bans || {}, now: at, skip });
	const result = { desired: plan.desired, added: 0, removed: 0, failed: 0, skipped: plan.skipped };
	for (const ban of plan.adds) {
		let res;
		try {
			res = await request(
				"POST",
				"/bans",
				{ ip: ban.ip, ttlSeconds: ban.ttlSeconds, reason: ban.reason },
				{ socketPath },
			);
		} catch (err) {
			result.failed++;
			out?.warn?.(`NginxionS edge sync: ban ${ban.ip}: ${err.message}`);
			continue;
		}
		if (res.status === 200 || res.status === 201) result.added++;
		else {
			result.failed++;
			out?.warn?.(`NginxionS edge sync: ban ${ban.ip}: ${edgeError(res)}`);
		}
	}
	for (const ip of plan.removes) {
		let res;
		try {
			res = await request("DELETE", `/bans/${encodeURIComponent(ip)}`, undefined, { socketPath });
		} catch (err) {
			result.failed++;
			out?.warn?.(`NginxionS edge sync: unban ${ip}: ${err.message}`);
			continue;
		}
		// 404: the ban already expired in edge between the list and delete calls — still removed.
		if ((res.status >= 200 && res.status < 300) || res.status === 404) result.removed++;
		else {
			result.failed++;
			out?.warn?.(`NginxionS edge sync: unban ${ip}: ${edgeError(res)}`);
		}
	}
	state.lastSync = new Date(at).toISOString();
	state.lastError = null;
	state.lastResult = result;
	if (result.added || result.removed || result.failed) {
		out?.info?.(
			`NginxionS edge sync: desired=${result.desired} added=${result.added} removed=${result.removed} failed=${result.failed}`,
		);
	}
	return result;
};

/** Start the periodic bridge (one round at a time, unref'd timer so it never keeps the process alive). */
export const startEdgeSync = ({ intervalMs = syncIntervalMs(), initialDelayMs = 5000, ...deps } = {}) => {
	if (state.running) return;
	state.running = true;
	const round = async () => {
		try {
			const log = await resolveLog(deps.log);
			await syncEdgeOnce({ ...deps, log });
		} catch (err) {
			if (state.lastError !== err.message) {
				const log = await resolveLog(deps.log);
				log?.warn?.(`NginxionS edge sync: ${err.message}`);
			}
			state.lastError = err.message;
		} finally {
			if (state.running) {
				state.timer = setTimeout(round, intervalMs);
				state.timer.unref?.();
			}
		}
	};
	state.timer = setTimeout(round, initialDelayMs);
	state.timer.unref?.();
};

export const stopEdgeSync = () => {
	state.running = false;
	if (state.timer) clearTimeout(state.timer);
	state.timer = null;
};

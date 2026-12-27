// Core L7 → edge bans from our open-appsec agent.
//
// When the agent's own source ban (WAF policy) triggers, it appends one JSON line per ban to the shared appsec-logs
// volume (openappsec/agent/.../SourceBan.cc). This module runs in the backend core, tails that file and projects
// bans to the host nginxions-edge over its Unix socket, so a client banned by open-appsec is dropped at L3/L4
// before nginx or any proxied service. No CrowdSec/Suricata/ClamAV is involved.
import { statSync } from "node:fs";
import { open } from "node:fs/promises";
import { isIP } from "node:net";
import path from "node:path";
import { edgeRequest, edgeSocket } from "../edge-client.js";

// Backend logger is optional so the module can also be used by a standalone host test/CLI without backend deps.
const resolveLog = async (log) => {
	if (log) return log;
	try {
		return (await import("../../logger.js")).global;
	} catch {
		return console;
	}
};

export const OPENAPPSEC_BAN_PREFIX = "openappsec:";
const MAX_TTL_SEC = 7 * 24 * 3600;
const REFRESH_GRACE_SEC = 15;
const MAX_PENDING_BYTES = 64 * 1024;

export const eventsFilePath = () => {
	if (process.env.NGINXIONS_SOURCE_BAN_EVENTS_FILE) return process.env.NGINXIONS_SOURCE_BAN_EVENTS_FILE;
	const logDir = process.env.NGINXIONS_APPSEC_LOG_DIR || "/ext/appsec-logs";
	return path.join(logDir, "nginxions-source-bans.jsonl");
};

/** Parse one agent ban event line; only valid IP literals and positive TTLs are accepted. */
export const parseBanEvent = (line) => {
	let obj;
	if (line && typeof line === "object") {
		obj = line;
	} else {
		try {
			obj = JSON.parse(String(line).trim());
		} catch {
			return null;
		}
	}
	if (!obj || typeof obj !== "object") return null;
	const src = String(obj.src ?? "").trim();
	if (isIP(src) !== 4 && isIP(src) !== 6) return null;
	const ttl = Number(obj.ttlSeconds);
	if (!Number.isFinite(ttl) || ttl <= 0) return null;
	return {
		src,
		ttlSeconds: Math.min(Math.ceil(ttl), MAX_TTL_SEC),
		source: String(obj.source ?? "openappsec").slice(0, 32),
	};
};

/** Deduplicate events by source (longest TTL wins). */
export const collectBanEvents = (lines) => {
	const out = new Map();
	for (const line of lines) {
		const ev = parseBanEvent(line);
		if (!ev) continue;
		const prev = out.get(ev.src);
		if (!prev || ev.ttlSeconds > prev.ttlSeconds) out.set(ev.src, ev);
	}
	return [...out.values()];
};

/**
 * Plan edge ban additions for open-appsec source bans. There are no removals: the edge TTL expires bans on its own.
 * Foreign bans (L4/IDS/manual/CrowdSec) are never overwritten; an active open-appsec ban is only extended when the
 * new TTL exceeds what remains by more than the grace window.
 */
export const planSourceBans = (events, edgeBans = {}, now = Date.now()) => {
	const desired = new Map();
	for (const ev of collectBanEvents(events)) desired.set(ev.src, ev);
	const adds = [];
	for (const [src, ev] of desired) {
		const have = edgeBans?.[src];
		const until = have?.expiresAt ? Date.parse(have.expiresAt) : 0;
		const active = until > now;
		const managed = String(have?.reason ?? "").startsWith(OPENAPPSEC_BAN_PREFIX);
		if (active && !managed) continue;
		const remaining = active ? (until - now) / 1000 : 0;
		if (!active || remaining < ev.ttlSeconds - REFRESH_GRACE_SEC) {
			adds.push({ ip: src, ttlSeconds: ev.ttlSeconds, reason: `${OPENAPPSEC_BAN_PREFIX}source-ban` });
		}
	}
	return { adds, desired: desired.size };
};

const edgeError = (res) => res?.data?.error?.message || `HTTP ${res?.status}`;

/** Apply a batch of parsed ban events to edge. Empty batches do not touch the edge socket. */
export const syncSourceBans = async (
	events,
	{ request = edgeRequest, socketPath = edgeSocket(), now = Date.now(), log } = {},
) => {
	const out = await resolveLog(log);
	const result = { desired: 0, added: 0, failed: 0 };
	if (!events.length) return result;
	const listed = await request("GET", "/bans", undefined, { socketPath });
	if (!listed || listed.status < 200 || listed.status >= 300) throw new Error(`edge GET /bans: ${edgeError(listed)}`);
	const plan = planSourceBans(events, listed.data?.bans || {}, now);
	result.desired = plan.desired;
	for (const ban of plan.adds) {
		let res;
		try {
			res = await request("POST", "/bans", ban, { socketPath });
		} catch (err) {
			result.failed++;
			out?.warn?.(`NginxionS open-appsec ban sync: ${ban.ip}: ${err.message}`);
			continue;
		}
		if (res.status === 200 || res.status === 201) result.added++;
		else {
			result.failed++;
			out?.warn?.(`NginxionS open-appsec ban sync: ${ban.ip}: ${edgeError(res)}`);
		}
	}
	if (result.added || result.failed) {
		out?.info?.(
			`NginxionS open-appsec ban sync: desired=${result.desired} added=${result.added} failed=${result.failed}`,
		);
	}
	return result;
};

const state = {
	running: false,
	timer: null,
	lastPoll: null,
	lastError: null,
	lastResult: null,
	offset: null,
	pending: null,
};
export const sourceBansStatus = () => ({ ...state, timer: undefined, pending: undefined });

/** Read complete lines appended to the event file since the previous poll. Existing content is not replayed. */
const readNewLines = async (file) => {
	let fh;
	try {
		// Open first and stat the open descriptor: no path stat/open race (CodeQL js/file-system-race).
		fh = await open(file, "r");
	} catch {
		// File removed/not yet created: read from the beginning when it appears.
		state.offset = 0;
		state.pending = null;
		return [];
	}
	const chunks = [];
	try {
		const st = await fh.stat();
		if (!st.isFile()) return [];
		if (st.size < state.offset) {
			state.offset = 0;
			state.pending = null;
		}
		if (st.size === state.offset) return [];
		let remaining = st.size - state.offset;
		while (remaining > 0) {
			const size = Math.min(remaining, 64 * 1024);
			const buf = Buffer.alloc(size);
			const { bytesRead } = await fh.read(buf, 0, size, state.offset);
			if (!bytesRead) break;
			state.offset += bytesRead;
			remaining -= bytesRead;
			chunks.push(buf.subarray(0, bytesRead));
		}
	} finally {
		await fh.close();
	}
	if (!chunks.length) return [];
	let data = state.pending ? Buffer.concat([state.pending, ...chunks]) : Buffer.concat(chunks);
	const lines = [];
	let nl = data.indexOf(0x0a);
	while (nl >= 0) {
		lines.push(data.subarray(0, nl).toString("utf8"));
		data = data.subarray(nl + 1);
		nl = data.indexOf(0x0a);
	}
	state.pending = data.length && data.length <= MAX_PENDING_BYTES ? Buffer.from(data) : null;
	return lines;
};

const intervalMs = () => {
	const v = Number(process.env.NGINXIONS_SOURCE_BANS_INTERVAL_MS || 1000);
	return Number.isFinite(v) && v >= 100 ? v : 1000;
};

/** Start the background source-ban forwarder (single serialized poll, unref'd timer). */
export const startSourceBans = ({
	file = eventsFilePath(),
	interval = intervalMs(),
	initialDelayMs = 0,
	request = edgeRequest,
	socketPath,
	now = Date.now,
	log,
} = {}) => {
	if (state.running) return;
	state.running = true;
	state.pending = null;
	// Start at the end of an existing file (old bans are not replayed); a file created later is read from the start.
	try {
		const st = statSync(file);
		state.offset = st.isFile() ? st.size : 0;
	} catch {
		state.offset = 0;
	}
	const poll = async () => {
		try {
			const out = await resolveLog(log);
			const lines = await readNewLines(file);
			const events = collectBanEvents(lines);
			if (events.length) {
				state.lastResult = await syncSourceBans(events, {
					request,
					socketPath: socketPath ?? edgeSocket(),
					now,
					log: out,
				});
			}
			state.lastError = null;
		} catch (err) {
			const out = await resolveLog(log);
			if (state.lastError !== err.message) out?.warn?.(`NginxionS open-appsec ban sync: ${err.message}`);
			state.lastError = err.message;
		} finally {
			state.lastPoll = new Date(now()).toISOString();
			if (state.running) {
				state.timer = setTimeout(poll, interval);
				state.timer.unref?.();
			}
		}
	};
	state.timer = setTimeout(poll, initialDelayMs);
	state.timer.unref?.();
};

export const stopSourceBans = () => {
	state.running = false;
	if (state.timer) clearTimeout(state.timer);
	state.timer = null;
};

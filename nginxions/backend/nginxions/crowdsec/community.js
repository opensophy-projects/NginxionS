// CrowdSec v1.8.3, pkg/apiclient: read the community decision stream independently
// of the local daemon. No Console enrollment, signal upload or additional lists.
import { randomBytes, randomInt } from "node:crypto";
import pjson from "../../package.json" with { type: "json" };
import { decrypt, encrypt } from "../secrets.js";
import { secondsOf } from "./cluster-bans.js";
import { normalizeIpOrCidr } from "./config.js";
import { allowed, MAX_ENTRIES } from "./lists.js";

const INTERVAL = 2 * 3600000;
const RETRY = 15 * 60000;
const SCENARIO = "nginxions/blocklist/community/";
const ORIGIN = "CAPI";

export const communityStatus = ({ enabled, synced_on, error, attempted_on }) => ({
	enabled,
	synced_on,
	error,
	attempted_on,
});

// Match cscli's 64-character alphanumeric passwords. Retry locally until all
// character classes are present instead of risking a registration error (#333).
const registrationPassword = () => {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
	let password;
	do {
		password = Array.from({ length: 64 }, () => alphabet[randomInt(alphabet.length)]).join("");
	} while (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password));
	return password;
};

const request = async (endpoint, body, token) => {
	const response = await fetch(`https://api.crowdsec.net/v3/${endpoint}`, {
		method: body ? "POST" : "GET",
		redirect: "error",
		signal: AbortSignal.timeout(15000),
		headers: {
			"User-Agent": `nginxions/${pjson.version}`,
			"Content-Type": "application/json",
			...(token ? { Authorization: `Bearer ${token}` } : {}),
		},
		body: body ? JSON.stringify(body) : undefined,
	});
	if (!response.ok) {
		await response.body?.cancel();
		throw new Error(`CAPI HTTP ${response.status}`);
	}
	if (endpoint === "watchers") {
		await response.body?.cancel();
		return;
	}
	const chunks = [];
	let size = 0;
	for await (const chunk of response.body) {
		size += chunk.length;
		if (size > 20 * 1024 * 1024) throw new Error("CAPI response too large");
		chunks.push(chunk);
	}
	return JSON.parse(Buffer.concat(chunks).toString("utf8"));
};

// CAPI v3 sends groups of additions and explicit withdrawals. Keep unexpired
// decisions not mentioned by a delta. Never refresh their TTL on an empty pull.
export function mergeCommunity(current, stream, exceptions, elapsed = 0) {
	const entries = new Map();
	const excluded = (value) =>
		allowed(value, exceptions) || (value.includes("/") && exceptions.some((ip) => allowed(ip, [value])));
	for (const d of current) {
		if (d.origin !== ORIGIN || !d.scenario?.startsWith(SCENARIO)) continue;
		const ttl = secondsOf(d.duration) - elapsed;
		if (ttl > 0 && !excluded(d.value)) entries.set(d.value, ttl);
	}
	if (!stream || typeof stream !== "object" || Array.isArray(stream)) throw new Error("Invalid CAPI response");
	for (const group of stream.deleted ?? []) {
		for (const value of group.decisions) entries.delete(value);
	}
	for (const group of stream.new ?? []) {
		if (!["ip", "range"].includes(String(group.scope).toLowerCase())) continue;
		for (const d of group.decisions) {
			const value = normalizeIpOrCidr(d.value);
			const ttl = secondsOf(d.duration);
			if (!value || !Number.isSafeInteger(ttl)) throw new Error("Invalid CAPI decision");
			if (ttl > 0 && !excluded(value)) entries.set(value, ttl);
			if (entries.size > MAX_ENTRIES) throw new Error("Too many CAPI decisions");
		}
	}
	return [...entries].map(([value, seconds]) => ({
		value,
		scope: value.includes("/") ? "Range" : "Ip",
		type: "ban",
		duration: `${seconds}s`,
	}));
}

const clearSlot = (lapi, slot) => lapi.deleteDecisions({ origin: ORIGIN, scenario: SCENARIO + slot });

// Serialize scheduled refresh, manual retry and opt-out. A failure during import
// leaves the previous slot intact. Persist a pending cleanup across restarts.
export function communitySync({ load, save, lapi, scenarios, allowlist, call = request }) {
	let queue = Promise.resolve();
	const run = async (enabled) => {
		const state = await load();
		const manual = enabled !== undefined;
		if (
			!manual &&
			((!state.enabled && !state.cleanup) ||
				Date.now() - Date.parse(state.attempted_on) < (state.error ? RETRY : INTERVAL))
		)
			return;
		if (manual) {
			state.enabled = enabled;
			state.cleanup = !enabled;
			state.attempted_on = null;
			await save(state);
		}
		let stage = "LAPI";
		try {
			if (!state.enabled) {
				await clearSlot(lapi, 0);
				await clearSlot(lapi, 1);
				state.cleanup = false;
				state.synced_on = null;
			} else {
				const names = await scenarios();
				if (!names.length) throw new Error("No installed scenarios");
				const exceptions = await allowlist();
				const current = await lapi.decisions({ origins: ORIGIN, dedup: false });
				const readAt = Date.now();
				stage = "CAPI registration";
				if (!state.credentials) {
					const credentials = {
						machine_id: randomBytes(24).toString("hex"),
						password: registrationPassword(),
					};
					await call("watchers", credentials);
					state.credentials = encrypt(JSON.stringify(credentials));
					await save(state);
				}
				stage = "CAPI login";
				const { token } = await call("watchers/login", {
					...JSON.parse(decrypt(state.credentials)),
					scenarios: names,
				});
				if (!token || typeof token !== "string") throw new Error("Missing token");
				stage = "CAPI stream";
				const startup = manual || !state.synced_on || state.error;
				const stream = await call(
					`decisions/stream?additional_pull=false${startup ? "&startup=true" : ""}`,
					undefined,
					token,
				);
				// An interrupted import may have left an incomplete, inactive slot.
				const active = current.filter((d) => d.scenario === SCENARIO + state.slot);
				const elapsed = Math.ceil((Date.now() - readAt) / 1000);
				const list = mergeCommunity(active, stream, exceptions, elapsed);
				stage = "LAPI import";
				const slot = 1 - state.slot;
				await clearSlot(lapi, slot);
				try {
					for (let i = 0; i < list.length; i += 1000) {
						await lapi.pushDecisions({
							origin: ORIGIN,
							scenario: SCENARIO + slot,
							message: "CrowdSec Community Blocklist",
							decisions: list.slice(i, i + 1000),
						});
					}
				} catch (err) {
					await clearSlot(lapi, slot).catch(() => {});
					throw err;
				}
				const previous = state.slot;
				state.slot = slot;
				await save(state);
				await clearSlot(lapi, previous);
				state.synced_on = new Date().toISOString();
			}
			state.error = "";
		} catch (err) {
			// Neither remote response content nor credentials belong in the panel/logs.
			state.error = stage + (/^CAPI HTTP \d{3}$/.test(err.message) ? ` (HTTP ${err.message.slice(-3)})` : "");
		}
		state.attempted_on = new Date().toISOString();
		await save(state);
		return communityStatus(state);
	};
	return (enabled = undefined) => {
		const next = queue.then(() => run(enabled));
		queue = next.catch(() => {});
		return next;
	};
}

import assert from "node:assert/strict";
import { test } from "node:test";
import {
	EDGE_BAN_PREFIX,
	decisionTarget,
	desiredEdgeBans,
	edgeSyncStatus,
	isCIDR,
	parseDurationSeconds,
	planEdgeSync,
	startEdgeSync,
	stopEdgeSync,
	syncEdgeOnce,
} from "./edge-sync.js";

const silent = { warn() {}, info() {} };

test("parseDurationSeconds handles CrowdSec/Go durations and rejects garbage", () => {
	assert.equal(parseDurationSeconds("3h59m56.3s"), 3 * 3600 + 59 * 60 + 57);
	assert.equal(parseDurationSeconds("1m30s"), 90);
	assert.equal(parseDurationSeconds("500ms"), 1);
	assert.equal(parseDurationSeconds("2d"), 172800);
	assert.equal(parseDurationSeconds(45), 45);
	for (const bad of ["", "-1s", "abc", "1m30", "1h junk", null, undefined, 0, -5, "0s"]) {
		assert.equal(parseDurationSeconds(bad), 0, String(bad));
	}
});

test("decisionTarget accepts IP and CIDR scopes only", () => {
	assert.equal(decisionTarget({ scope: "Ip", value: "203.0.113.9" }), "203.0.113.9");
	assert.equal(decisionTarget({ scope: "Ip", value: "2001:db8::1" }), "2001:db8::1");
	assert.equal(decisionTarget({ scope: "Range", value: "203.0.113.0/24" }), "203.0.113.0/24");
	assert.equal(decisionTarget({ scope: "Range", value: "2001:db8::/32" }), "2001:db8::/32");
	assert.equal(decisionTarget({ scope: "Country", value: "DE" }), null);
	assert.equal(decisionTarget({ scope: "Ip", value: "not-an-ip" }), null);
	assert.equal(decisionTarget({ scope: "Range", value: "203.0.113.0/33" }), null);
	assert.equal(decisionTarget({ scope: "Range", value: "203.0.113.0/24/8" }), null);
	assert.equal(decisionTarget({ scope: "Ip", value: "203.0.113.9/24" }), null);
	assert.equal(isCIDR("10.0.0.0/8"), true);
	assert.equal(isCIDR("10.0.0.0/33"), false);
});

test("desiredEdgeBans filters, deduplicates and picks the longest TTL", () => {
	const now = Date.parse("2026-12-26T12:00:00Z");
	const decisions = [
		{
			origin: "crowdsec",
			scenario: "nginxions/openappsec-prevent",
			type: "ban",
			scope: "Ip",
			value: "203.0.113.9",
			duration: "10m",
			simulated: false,
		},
		{
			origin: "crowdsec",
			scenario: "crowdsec/http-probing",
			type: "ban",
			scope: "Ip",
			value: "203.0.113.9",
			duration: "1h",
		},
		{
			origin: "cscli",
			scenario: "nginxions/manual",
			type: "ban",
			scope: "Range",
			value: "198.51.100.0/24",
			duration: "30m",
		},
		{
			origin: "cscli",
			scenario: "nginxions/manual",
			type: "captcha",
			scope: "Ip",
			value: "203.0.113.10",
			duration: "30m",
		},
		{
			origin: "crowdsec",
			scenario: "x",
			type: "ban",
			scope: "Ip",
			value: "203.0.113.11",
			duration: "1m",
			simulated: true,
		},
		{
			origin: "lists",
			scenario: "nginxions/blocklist/1",
			type: "ban",
			scope: "Ip",
			value: "203.0.113.12",
			duration: "24h",
		},
		{ origin: "crowdsec", scenario: "x", type: "ban", scope: "Country", value: "DE", duration: "24h" },
		{ origin: "crowdsec", scenario: "x", type: "ban", scope: "Ip", value: "203.0.113.13", duration: "broken" },
		{
			origin: "crowdsec",
			scenario: "x",
			type: "ban",
			scope: "Ip",
			value: "203.0.113.14",
			until: new Date(now + 120000).toISOString(),
		},
	];
	const { bans, skipped } = desiredEdgeBans(decisions, { now });
	assert.equal(bans.get("203.0.113.9").ttlSeconds, 3600);
	assert.equal(bans.get("203.0.113.9").reason, `${EDGE_BAN_PREFIX}crowdsec:crowdsec/http-probing`);
	assert.equal(bans.get("198.51.100.0/24").ttlSeconds, 1800);
	assert.equal(bans.get("203.0.113.14").ttlSeconds, 120);
	assert.equal(bans.has("203.0.113.12"), false);
	assert.deepEqual(skipped, { simulated: 1, type: 1, scope: 1, duration: 1, origin: 1, capped: 0 });

	// skip override: empty list includes bulk origins
	const all = desiredEdgeBans(decisions, { now, skip: [] }).bans;
	assert.equal(all.has("203.0.113.12"), true);
	assert.equal(all.has("203.0.113.9"), true);
});

test("planEdgeSync adds new/extended managed bans, leaves foreign bans and removes ended ones", () => {
	const now = Date.parse("2026-12-26T12:00:00Z");
	const decisions = [
		{ origin: "crowdsec", scenario: "s", type: "ban", scope: "Ip", value: "203.0.113.1", duration: "600s" }, // new
		{ origin: "crowdsec", scenario: "s", type: "ban", scope: "Ip", value: "203.0.113.2", duration: "300s" }, // covered
		{ origin: "crowdsec", scenario: "s", type: "ban", scope: "Ip", value: "203.0.113.3", duration: "600s" }, // extend
		{ origin: "crowdsec", scenario: "s", type: "ban", scope: "Ip", value: "203.0.113.4", duration: "600s" }, // foreign ban active
	];
	const future = (sec) => new Date(now + sec * 1000).toISOString();
	const edgeBans = {
		"203.0.113.2": { ip: "203.0.113.2", reason: `${EDGE_BAN_PREFIX}crowdsec:s`, expiresAt: future(295) },
		"203.0.113.3": { ip: "203.0.113.3", reason: `${EDGE_BAN_PREFIX}crowdsec:old`, expiresAt: future(100) },
		"203.0.113.4": { ip: "203.0.113.4", reason: "l4-flow/port_scan", expiresAt: future(100) },
		"203.0.113.5": { ip: "203.0.113.5", reason: `${EDGE_BAN_PREFIX}crowdsec:gone`, expiresAt: future(100) },
		"203.0.113.6": { ip: "203.0.113.6", reason: "IDS/ids:manual", expiresAt: future(100) },
	};
	const plan = planEdgeSync({ decisions, edgeBans, now, skip: [] });
	assert.deepEqual(plan.adds.map((a) => a.ip).sort(), ["203.0.113.1", "203.0.113.3"]);
	assert.deepEqual(plan.removes, ["203.0.113.5"]);
	assert.equal(plan.desired, 4);
});

test("syncEdgeOnce applies adds/removes through the edge API and counts failures", async () => {
	const now = Date.parse("2026-12-26T12:00:00Z");
	const calls = [];
	const existing = {
		"203.0.113.5": {
			ip: "203.0.113.5",
			reason: "crowdsec:crowdsec:gone",
			expiresAt: new Date(now + 60000).toISOString(),
		},
	};
	const request = async (method, path, body) => {
		calls.push({ method, path, body });
		if (method === "GET" && path === "/bans") return { status: 200, data: { bans: existing } };
		if (method === "POST" && path === "/bans") {
			if (body.ip === "203.0.113.8") return { status: 400, data: { error: { message: "nft ban failed" } } };
			return { status: 201, data: { ip: body.ip, ...body } };
		}
		if (method === "DELETE") return { status: 200, data: { ok: true } };
		return { status: 404, data: {} };
	};
	const decisions = [
		{ origin: "crowdsec", scenario: "s1", type: "ban", scope: "Ip", value: "203.0.113.1", duration: "600s" },
		{ origin: "crowdsec", scenario: "s2", type: "ban", scope: "Range", value: "198.51.100.0/24", duration: "600s" },
		{ origin: "crowdsec", scenario: "s3", type: "ban", scope: "Ip", value: "203.0.113.8", duration: "600s" },
	];
	const result = await syncEdgeOnce({
		request,
		socketPath: "/tmp/edge.sock",
		fetchDecisions: async () => decisions,
		now: () => now,
		skip: [],
		log: silent,
	});
	assert.equal(result.desired, 3);
	assert.equal(result.added, 2);
	assert.equal(result.removed, 1);
	assert.equal(result.failed, 1);
	const post = calls.find((c) => c.method === "POST" && c.body.ip === "203.0.113.1");
	assert.deepEqual(post.body, { ip: "203.0.113.1", ttlSeconds: 600, reason: "crowdsec:crowdsec:s1" });
	assert.ok(calls.some((c) => c.method === "DELETE" && c.path === "/bans/203.0.113.5"));
	const rangeDelete = calls.find((c) => c.method === "POST" && c.body.ip === "198.51.100.0/24");
	assert.equal(rangeDelete.body.ttlSeconds, 600);
});

test("syncEdgeOnce treats 404 on remove as already gone and keeps state on listing failure", async () => {
	const now = Date.now();
	const calls = [];
	const request = async (method, path) => {
		calls.push({ method, path });
		if (method === "GET") {
			return {
				status: 200,
				data: {
					bans: {
						"203.0.113.7": {
							ip: "203.0.113.7",
							reason: "crowdsec:x",
							expiresAt: new Date(now + 60000).toISOString(),
						},
					},
				},
			};
		}
		if (method === "DELETE") return { status: 404, data: { error: { message: "no ban" } } };
		return { status: 200, data: {} };
	};
	const res = await syncEdgeOnce({ request, fetchDecisions: async () => [], now: () => now, log: silent });
	assert.equal(res.removed, 1);
	assert.equal(res.failed, 0);

	await assert.rejects(
		() =>
			syncEdgeOnce({
				request: async () => ({ status: 503, data: {} }),
				fetchDecisions: async () => [],
				log: silent,
			}),
		/edge GET \/bans/,
	);
	assert.equal(edgeSyncStatus().lastResult.removed, 1);
});

test("startEdgeSync polls the edge socket and stopEdgeSync stops the timer", async () => {
	let listCalls = 0;
	const request = async (method) => {
		if (method === "GET") {
			listCalls++;
			return { status: 200, data: { bans: {} } };
		}
		return { status: 201, data: { ok: true } };
	};
	startEdgeSync({
		intervalMs: 20,
		initialDelayMs: 0,
		request,
		fetchDecisions: async () => [],
		now: () => Date.now(),
		log: silent,
	});
	try {
		const deadline = Date.now() + 2000;
		while (listCalls < 2 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
		assert.ok(listCalls >= 2, `expected periodic sync, got ${listCalls} calls`);
		assert.equal(edgeSyncStatus().running, true);
	} finally {
		stopEdgeSync();
	}
	assert.equal(edgeSyncStatus().running, false);
});

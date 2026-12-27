import assert from "node:assert/strict";
import { appendFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
	OPENAPPSEC_BAN_PREFIX,
	collectBanEvents,
	parseBanEvent,
	planSourceBans,
	sourceBansStatus,
	startSourceBans,
	stopSourceBans,
	syncSourceBans,
} from "./source-bans.js";

const silent = { warn() {}, info() {} };
const line = (src, ttlSeconds) => JSON.stringify({ src, ttlSeconds, source: "openappsec" });

test("parseBanEvent accepts only valid IP source bans with positive TTL", () => {
	assert.deepEqual(parseBanEvent(line("203.0.113.9", 600)), {
		src: "203.0.113.9",
		ttlSeconds: 600,
		source: "openappsec",
	});
	assert.equal(parseBanEvent(line("2001:db8::1", 30.2)).ttlSeconds, 31);
	assert.equal(parseBanEvent(line("203.0.113.9", 999999999)).ttlSeconds, 7 * 24 * 3600);
	for (const bad of [
		"",
		"{",
		"null",
		line("not-ip", 60),
		line("203.0.113.9", 0),
		line("203.0.113.9", -5),
		JSON.stringify({ src: "203.0.113.9", ttlSeconds: "x" }),
	]) {
		assert.equal(parseBanEvent(bad), null, bad);
	}
});

test("collectBanEvents deduplicates by source and keeps the longest TTL", () => {
	const events = collectBanEvents([
		line("203.0.113.9", 60),
		"{bad",
		line("203.0.113.9", 300),
		line("203.0.113.10", 120),
	]);
	assert.deepEqual(events.map((e) => [e.src, e.ttlSeconds]).sort(), [
		["203.0.113.10", 120],
		["203.0.113.9", 300],
	]);
});

test("planSourceBans adds new bans, extends managed ones and never touches foreign bans", () => {
	const now = Date.parse("2026-12-27T10:00:00Z");
	const future = (sec) => new Date(now + sec * 1000).toISOString();
	const events = [
		{ src: "203.0.113.1", ttlSeconds: 600 }, // new
		{ src: "203.0.113.2", ttlSeconds: 300 }, // covered by managed ban
		{ src: "203.0.113.3", ttlSeconds: 600 }, // managed ban too short -> extend
		{ src: "203.0.113.4", ttlSeconds: 600 }, // foreign active ban -> leave alone
	];
	const edgeBans = {
		"203.0.113.2": { reason: `${OPENAPPSEC_BAN_PREFIX}source-ban`, expiresAt: future(295) },
		"203.0.113.3": { reason: `${OPENAPPSEC_BAN_PREFIX}source-ban`, expiresAt: future(100) },
		"203.0.113.4": { reason: "l4-flow/port_scan", expiresAt: future(100) },
	};
	const plan = planSourceBans(events, edgeBans, now);
	assert.deepEqual(plan.adds.map((a) => a.ip).sort(), ["203.0.113.1", "203.0.113.3"]);
	assert.equal(plan.adds[0].reason, `${OPENAPPSEC_BAN_PREFIX}source-ban`);
	assert.equal(plan.desired, 4);
});

test("syncSourceBans sends POST /bans for planned adds and skips empty batches", async () => {
	let calls = 0;
	const empty = await syncSourceBans([], {
		request: async () => {
			calls++;
			return { status: 200, data: { bans: {} } };
		},
		log: silent,
	});
	assert.equal(empty.added, 0);
	assert.equal(calls, 0);

	const posts = [];
	const request = async (method, path, body) => {
		if (method === "GET" && path === "/bans") {
			return {
				status: 200,
				data: {
					bans: {
						"203.0.113.5": { reason: "manual", expiresAt: new Date(Date.now() + 60000).toISOString() },
					},
				},
			};
		}
		posts.push({ method, path, body });
		if (body.ip === "203.0.113.8") return { status: 400, data: { error: { message: "bad" } } };
		return { status: 201, data: { ip: body.ip } };
	};
	const res = await syncSourceBans(
		[
			{ src: "203.0.113.1", ttlSeconds: 600 },
			{ src: "203.0.113.5", ttlSeconds: 600 },
			{ src: "203.0.113.8", ttlSeconds: 600 },
		],
		{ request, socketPath: "/tmp/x.sock", log: silent },
	);
	assert.equal(res.added, 1);
	assert.equal(res.failed, 1);
	assert.deepEqual(posts, [
		{
			method: "POST",
			path: "/bans",
			body: { ip: "203.0.113.1", ttlSeconds: 600, reason: "openappsec:source-ban" },
		},
		{
			method: "POST",
			path: "/bans",
			body: { ip: "203.0.113.8", ttlSeconds: 600, reason: "openappsec:source-ban" },
		},
	]);
});

test("startSourceBans reads a ban file created after startup from its first line", async () => {
	const dir = await mkdtemp(join(tmpdir(), "nginxions-source-bans-new-"));
	const file = join(dir, "bans.jsonl");
	const posts = [];
	try {
		const request = async (method, path, body) => {
			if (method === "GET" && path === "/bans") return { status: 200, data: { bans: {} } };
			posts.push(body);
			return { status: 201, data: { ip: body.ip } };
		};
		startSourceBans({ file, interval: 20, initialDelayMs: 0, request, socketPath: "/tmp/x.sock", log: silent });
		try {
			await new Promise((r) => setTimeout(r, 80));
			await writeFile(file, `${line("203.0.113.6", 90)}\n`, "utf8");
			const deadline = Date.now() + 2000;
			while (!posts.length && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
			assert.deepEqual(posts, [{ ip: "203.0.113.6", ttlSeconds: 90, reason: "openappsec:source-ban" }]);
		} finally {
			stopSourceBans();
		}
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("startSourceBans tails new agent bans and ignores existing lines", async () => {
	const dir = await mkdtemp(join(tmpdir(), "nginxions-source-bans-"));
	const file = join(dir, "bans.jsonl");
	try {
		await writeFile(file, `${line("203.0.113.99", 60)}\n`, "utf8");
		const posts = [];
		const request = async (method, path, body) => {
			if (method === "GET" && path === "/bans") return { status: 200, data: { bans: {} } };
			posts.push(body);
			return { status: 201, data: { ip: body.ip } };
		};
		startSourceBans({ file, interval: 20, initialDelayMs: 0, request, socketPath: "/tmp/x.sock", log: silent });
		try {
			await new Promise((r) => setTimeout(r, 80));
			assert.equal(posts.length, 0, "existing lines must not be replayed");
			await appendFile(file, `${line("203.0.113.7", 120)}\n`, "utf8");
			const deadline = Date.now() + 2000;
			while (!posts.length && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
			assert.deepEqual(posts, [{ ip: "203.0.113.7", ttlSeconds: 120, reason: "openappsec:source-ban" }]);
			assert.equal(sourceBansStatus().running, true);
		} finally {
			stopSourceBans();
		}
		assert.equal(sourceBansStatus().running, false);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

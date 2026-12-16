import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { exportText } from "./lists.js";

const dir = mkdtempSync(path.join(os.tmpdir(), "community-"));
process.env.NGINXIONS_SECRET_KEY_FILE = path.join(dir, "key");
after(() => rmSync(dir, { recursive: true, force: true }));

const ip = "203.0.113.2";
const scenario = "nginxions/blocklist/community/0";
const ban = { origin: "CAPI", scenario, value: ip, duration: "2h1m0s", type: "ban", scope: "Ip" };

test("community stream: deltas, expiry, IP and subnet exceptions and export isolation", async () => {
	const { mergeCommunity } = await import("./community.js");
	assert.deepEqual(mergeCommunity([ban], {}, []), [{ value: ip, duration: "7260s", scope: "Ip", type: "ban" }]);
	assert.deepEqual(mergeCommunity([ban], { deleted: [{ scope: "Ip", decisions: [ip] }] }, []), []);
	assert.deepEqual(mergeCommunity([ban], {}, ["203.0.113.0/24"]), []);
	assert.deepEqual(mergeCommunity([ban], {}, [], 7261), []);
	assert.deepEqual(
		mergeCommunity([], { new: [{ scope: "Range", decisions: [{ value: "203.0.113.0/24", duration: "24h" }] }] }, [
			ip,
		]),
		[],
	);
	assert.deepEqual(
		mergeCommunity(
			[
				{ ...ban, duration: "-1s" },
				{ ...ban, origin: "lists" },
			],
			{},
			[],
		),
		[],
	);
	assert.throws(() =>
		mergeCommunity([], { new: [{ scope: "Ip", decisions: [{ value: "oops", duration: "4h" }] }] }, []),
	);
	assert.ok(!exportText([{ ...ban, scenario: "other" }]).includes(ip));
});

test("opt-in registers once, keeps secrets private, preserves local decisions and retries cleanup offline", async (t) => {
	const { communitySync } = await import("./community.js");
	let state = { enabled: false, cleanup: false, slot: 0 };
	const local = { ...ban, origin: "lists", scenario: "nginxions/blocklist/1" };
	let rows = [local];
	let fail = false;
	let offline = false;
	let partial = false;
	const urls = [];
	t.mock.method(globalThis, "fetch", async (url, options) => {
		urls.push(url);
		assert.equal(options.redirect, "error");
		if (offline) throw new Error("sensitive");
		if (url.endsWith("/watchers")) return new Response(null, { status: 201 });
		if (url.endsWith("/login")) {
			assert.deepEqual(JSON.parse(options.body).scenarios, ["crowdsecurity/test"]);
			return Response.json({ token: "testtoken" });
		}
		assert.equal(options.headers.Authorization, "Bearer testtoken");
		assert.ok(url.includes("decisions/stream?additional_pull=false"));
		return Response.json({ new: [{ scope: "Ip", decisions: [{ value: ip, duration: "4h" }] }] });
	});
	const sync = communitySync({
		load: async () => structuredClone(state),
		save: async (s) => {
			state = structuredClone(s);
		},
		allowlist: async () => [],
		scenarios: async () => ["crowdsecurity/test"],
		lapi: {
			decisions: async () => rows,
			deleteDecisions: async (filter) => {
				if (fail) throw new Error("unavailable");
				assert.equal(filter.origin, "CAPI");
				rows = rows.filter((d) => d.origin !== filter.origin || d.scenario !== filter.scenario);
			},
			pushDecisions: async ({ origin, scenario, decisions }) => {
				rows.push(...decisions.map((d) => ({ ...d, origin, scenario })));
				if (partial) throw new Error("interrupted");
			},
		},
	});
	await sync();
	assert.equal(urls.length, 0);
	const result = await sync(true);
	assert.equal(result.error, "");
	assert.match(state.credentials, /^enc:v1:/);
	assert.ok(!("credentials" in result));
	assert.equal(rows.length, 2);
	await sync();
	assert.equal(urls.length, 3);
	offline = true;
	assert.equal((await sync(true)).error, "CAPI login");
	assert.equal(rows.length, 2);
	assert.equal(urls.length, 4);
	offline = false;
	partial = true;
	const previous = structuredClone(rows);
	assert.equal((await sync(true)).error, "LAPI import");
	assert.deepEqual(rows, previous);
	fail = true;
	assert.ok((await sync(false)).error);
	assert.equal(state.enabled, false);
	fail = false;
	state.attempted_on = null;
	await sync();
	assert.deepEqual(rows, [local]);
	assert.equal(urls.length, 6);
});

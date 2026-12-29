import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { renderNftables } from "./nftables.js";
import {
	ModuleError,
	applyProfile,
	buildConfig,
	describeConfig,
	loadConfig,
	packSummary,
	saveConfig,
	setPackMode,
	setPackSettings,
	validateConfig,
} from "./store.js";

const CLI = fileURLToPath(new URL("../cli.js", import.meta.url));
const run = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });

test("default l7-only config enables analytics, WAF and learning, leaves network layers off", () => {
	const config = buildConfig("l7-only");
	assert.equal(config.profile, "l7-only");
	assert.equal(config.packs.analytics.mode, "monitor");
	assert.equal(config.packs["l7-waf"].mode, "prevent");
	assert.equal(config.packs.crowdsec.mode, "monitor");
	assert.equal(config.packs["file-security"].mode, "monitor");
	assert.equal(config.packs.learning.mode, "learn");
	for (const id of ["l2-guard", "l3-guard", "l4-flow", "l5-tls", "l6-guard", "ids-ips", "dns-guard"]) {
		assert.equal(config.packs[id].mode, "off", id);
	}
	assert.equal(packSummary("analytics", config).available, true);
	assert.equal(packSummary("l4-flow", config).available, true);
	assert.equal(packSummary("l2-guard", config).available, false);
});

test("profiles compose layers and preserve settings", () => {
	const base = buildConfig("l7-only");
	const withL4 = setPackSettings(base, "l4-flow", { synFloodPps: 30000 });
	const edge = applyProfile(withL4, "edge");
	assert.equal(edge.profile, "edge");
	assert.equal(edge.packs["l2-guard"].mode, "prevent");
	assert.equal(edge.packs["l4-flow"].mode, "prevent");
	assert.equal(edge.packs["l4-flow"].settings.synFloodPps, 30000);
	assert.equal(edge.packs["l7-waf"].mode, "prevent");
	assert.equal(edge.packs.crowdsec.mode, "monitor");
	assert.equal(edge.packs["file-security"].mode, "prevent");
	assert.equal(edge.packs["ids-ips"].mode, "off");
	assert.ok(describeConfig(edge).warnings.some((w) => w.includes("l2-guard")));
	assert.ok(!describeConfig(edge).warnings.some((w) => w.includes("l4-flow")));
	assert.ok(!describeConfig(edge).warnings.some((w) => w.includes("ids-ips")));
	assert.equal(packSummary("ids-ips", edge).available, true);
});

test("validation rejects unknown modules, disallowed modes, bad settings and broken dependencies", () => {
	assert.throws(() => validateConfig({ packs: { nope: { mode: "prevent" } } }), ModuleError);
	assert.throws(() => validateConfig({ packs: { analytics: { mode: "prevent" } } }), ModuleError);
	assert.throws(
		() => validateConfig({ packs: { "l4-flow": { mode: "prevent", settings: { synFloodPps: 0 } } } }),
		ModuleError,
	);
	const config = buildConfig("l7-only");
	assert.throws(() => setPackMode(setPackMode(config, "l7-waf", "off"), "file-security", "prevent"), ModuleError);
	assert.throws(() => setPackMode(config, "l4-flow", "invalid"), ModuleError);
});

test("save/load roundtrip and broken JSON are reported", async () => {
	const dir = await mkdtemp(join(tmpdir(), "nginxions-modules-"));
	try {
		const file = join(dir, "modules.json");
		const config = applyProfile(buildConfig("l7-only"), "net-guard");
		await saveConfig(file, config);
		const loaded = await loadConfig(file);
		assert.equal(loaded.profile, "net-guard");
		assert.equal(loaded.packs["l3-guard"].mode, "prevent");
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("nftables preview renders enabled L3/L4 packs and never drops in learn mode", () => {
	const l7 = buildConfig("l7-only");
	assert.match(renderNftables(l7), /No network guard packs are enabled/);
	assert.doesNotMatch(renderNftables(l7), /table inet nginxions_l[34]/);

	const net = applyProfile(l7, "net-guard");
	const prevent = renderNftables(net);
	assert.match(prevent, /table inet nginxions_l3/);
	assert.match(prevent, /table inet nginxions_l4/);
	assert.match(prevent, /limit rate over 20000\/second/);
	assert.match(prevent, /limit rate over 200\/second/);
	assert.match(prevent, /counter drop/);
	assert.match(prevent, /timeout 10m/);
	assert.match(prevent, /rp_filter=1/);

	const learning = setPackMode(
		setPackMode(setPackSettings(net, "l4-flow", { banDurationMinutes: 30 }), "l4-flow", "learn"),
		"l3-guard",
		"learn",
	);
	const preview = renderNftables(learning);
	assert.match(preview, /mode learn \(no drop\)/);
	assert.match(preview, /timeout 30m/);
	assert.doesNotMatch(preview, /counter drop/);

	const inline = setPackMode(
		setPackSettings(applyProfile(l7, "edge-full"), "ids-ips", { inline: true }),
		"ids-ips",
		"prevent",
	);
	const idsPreview = renderNftables(inline);
	assert.match(idsPreview, /table inet nginxions_ids/);
	assert.match(idsPreview, /queue num 4 bypass/);
	assert.doesNotMatch(renderNftables(l7), /nginxions_ids/);
});

test("CLI toggles analytics, network pack mode and settings, and prints JSON", async () => {
	const dir = await mkdtemp(join(tmpdir(), "nginxions-cli-"));
	try {
		const file = join(dir, "modules.json");
		let result = run(["--config", file, "analytics", "off", "--json"]);
		assert.equal(result.status, 0, result.stderr);
		assert.equal(JSON.parse(result.stdout).config.packs.analytics.mode, "off");

		result = run(["--config", file, "module", "enable", "l4-flow"]);
		assert.equal(result.status, 0, result.stderr);
		assert.doesNotMatch(result.stderr, /l4-flow: режим .* сохранён/);

		result = run(["--config", file, "module", "enable", "l2-guard"]);
		assert.equal(result.status, 0, result.stderr);
		assert.match(result.stderr, /l2-guard: режим .* сохранён/);

		result = run(["--config", file, "module", "mode", "l4-flow", "learn"]);
		assert.equal(result.status, 0, result.stderr);
		result = run(["--config", file, "module", "set", "l4-flow", "synFloodPps=50000", "banDurationMinutes=30"]);
		assert.equal(result.status, 0, result.stderr);
		const config = await loadConfig(file);
		assert.equal(config.packs["l4-flow"].mode, "learn");
		assert.equal(config.packs["l4-flow"].settings.synFloodPps, 50000);
		assert.equal(config.packs["l4-flow"].settings.banDurationMinutes, 30);

		result = run(["--config", file, "profile", "apply", "edge", "--dry-run", "--json"]);
		assert.equal(result.status, 0, result.stderr);
		assert.equal((await loadConfig(file)).profile, "custom");

		result = run(["--config", file, "learning", "set", "shadowDays=14", "--json"]);
		assert.equal(result.status, 0, result.stderr);
		assert.equal(JSON.parse(result.stdout).config.packs.learning.settings.shadowDays, 14);

		result = run(["--config", file, "module", "set", "l4-flow", "synFloodPps=abc"]);
		assert.equal(result.status, 1);
		assert.match(result.stderr, /integer/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

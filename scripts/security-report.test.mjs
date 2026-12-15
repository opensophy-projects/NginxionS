import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./security-report.mjs", import.meta.url));
const layer = { Digest: "sha256:39ba784e3d180083233da124577029087c20132e1a967746371bc34124e17c12" };
const advisory = "CVE-2025-47273";
const setuptools = { PURL: "pkg:pypi/setuptools@70.3.0" };
const vendored = { identifier: { ...setuptools, UID: "vendored" }, analyzedBy: "sbom", layer };
const installed = {
	identifier: { ...setuptools, UID: "installed" },
	analyzedBy: "python-pkg",
	path: "usr/local/lib/python3.14/site-packages/setuptools-70.3.0.dist-info/METADATA",
	layer,
};
const python = (name, version, layer) => ({
	Name: name,
	Identifier: { PURL: `pkg:pypi/${name}@${version}`, UID: name },
	AnalyzedBy: "python-pkg",
	FilePath: `usr/local/lib/python3.14/site-packages/${name}-${version}.dist-info/METADATA`,
	Layer: layer,
});

function trivy(...packages) {
	return {
		SchemaVersion: 2,
		Results: [
			{
				Target: "Python",
				Packages: packages.map((pkg) => ({
					Identifier: pkg.identifier,
					AnalyzedBy: pkg.analyzedBy,
					FilePath: pkg.path,
				})),
				Vulnerabilities: packages.map((pkg) => ({
					VulnerabilityID: advisory,
					Severity: "HIGH",
					PkgName: "setuptools",
					InstalledVersion: "70.3.0",
					FixedVersion: "78.1.1",
					PkgIdentifier: pkg.identifier,
					Layer: pkg.layer,
				})),
			},
		],
	};
}

function runReport(t, scans, { now = "2026-11-24", scope = "published" } = {}) {
	const input = mkdtempSync(join(tmpdir(), "nginxions-scans-"));
	const output = mkdtempSync(join(tmpdir(), "nginxions-security-"));
	t.after(() => {
		rmSync(input, { recursive: true, force: true });
		rmSync(output, { recursive: true, force: true });
	});
	for (const [file, scan] of Object.entries(scans)) writeFileSync(join(input, file), JSON.stringify(scan));
	const result = spawnSync(
		process.execPath,
		[
			"--input-type=module",
			"--eval",
			`import { mock } from "node:test";
			 mock.timers.enable({ apis: ["Date"], now: Date.parse(${JSON.stringify(now)}) });
			 await import(${JSON.stringify(new URL("./security-report.mjs", import.meta.url).href)});`,
			"--",
			script,
			"--in",
			input,
			"--out",
			output,
			"--summary",
			join(output, "summary.md"),
			"--expect",
			scope === "published" ? "published" : "",
			"--scope",
			scope,
		],
		{ encoding: "utf8" },
	);
	assert.ifError(result.error);
	assert.equal(result.signal, null, result.stderr);
	return { ...result, output, findings: JSON.parse(readFileSync(join(output, "findings.json"), "utf8")) };
}

const grype = {
	matches: [
		{
			artifact: { name: "other-package", version: "1.0.0" },
			vulnerability: { id: "CVE-2000-0000", severity: "High", fix: { versions: ["2.0.0"] } },
		},
	],
};
const scans = (scan) => ({
	"trivy-published-nginxions-develop.json": scan,
	"grype-published-nginxions-develop.json": grype,
});

test("ZAP SQL injection is classified as a false positive only for the reviewed instances", (t) => {
	const reviewed = {
		method: "PUT",
		uri: "https://nginxions:81/api/nginx/proxy-hosts/42",
		param: "advanced_config",
		evidence: "",
	};
	const scan = (instances) => ({
		"zap-api.json": {
			site: [{ alerts: [{ pluginid: "40018", name: "SQL Injection", riskcode: "3", confidence: "2", instances }] }],
		},
	});
	const run = (instances, now = "2026-11-30") => runReport(t, scan(instances), { scope: "dast", now });
	const accepted = run([reviewed]);
	assert.equal(accepted.status, 0, accepted.stdout);
	assert.deepEqual(accepted.findings.map(({ verdict }) => verdict), ["false-positive"]);

	for (const unreviewed of [
		{ ...reviewed, param: "forward_host" },
		{ ...reviewed, method: "POST" },
		{ ...reviewed, uri: "https://nginxions:81/api/nginx/proxy-hosts/42/enable" },
		{ ...reviewed, evidence: "unexpected database evidence" },
	]) {
		const report = run([reviewed, unreviewed]);
		assert.equal(report.status, 1, report.stdout);
		assert.deepEqual(report.findings.map(({ verdict }) => verdict), ["blocking"]);
	}

	assert.equal(run([reviewed], "2027-02-02").status, 1);
});

test("Grype exceptions match only the reviewed advisory, exact Alpine package and version without a fix", (t) => {
	// python3/Certbot of Alpine 3.24 has no fixed package: the entry is "unfixed" and matches one package and version
	const python = (id, name = "python3", version = "3.14.10-r2", versions = []) => ({
		artifact: { name, version, type: "apk" },
		vulnerability: { id, severity: "High", fix: { versions } },
	});
	const known = "CVE-2026-119170";
	const report = runReport(t, {
		"grype-nginxions.json": {
			matches: [
				python(known),
				python("CVE-2026-999999"),
				python(known, "other-python3"),
				python(known, "python3", "3.14.9-r0"),
				python("CVE-2026-103995", "python3", "3.14.10-r2", ["3.14.11-r0"]),
			],
		},
	}, { scope: "images" });
	assert.equal(report.status, 0, report.stdout);
	assert.deepEqual(report.findings.map(({ verdict }) => verdict), ["accepted", "open", "open", "open", "open"]);
});

test("Docker socket runtime findings stay visible on every service", (t) => {
	const finding = (container, severity) => ({ rule: "docker-socket", container, severity, title: "Docker socket" });
	const report = runReport(t, {
		"runtime.json": [finding("control", "info"), finding("control-copy", "high"), finding("control", "high")],
	}, { scope: "extended" });
	assert.equal(report.status, 1, report.stdout);
	assert.deepEqual(report.findings.map(({ verdict }) => verdict), ["blocking", "blocking", "open"]);
});

test("sensitive host mounts remain visible in IaC results", (t) => {
	const file = (search_key, path) => ({
		file_name: "deploy/compose.yaml",
		search_key,
		actual_value: `There is a sensitive directory (${path}) mounted as a volume`,
	});
	const report = runReport(t, {
		"results.json": { queries: [{
			query_id: "1c1325ff-831d-43a1-973e-839ae57dfcc0",
			query_name: "Volume Has Sensitive Host Directory",
			severity: "HIGH",
			files: [
				file("services.control.volumes", "/var/run/docker.sock"),
				file("services.openappsec.volumes", "/var/run/docker.sock"),
				file("services.control.volumes", "/etc"),
			],
		}] },
	}, { scope: "source" });
	assert.equal(report.status, 0, report.stdout);
	assert.deepEqual(report.findings.map(({ verdict }) => verdict), ["open", "open", "open"]);
});

function pinnedPython(scan) {
	scan.Results[0].Packages.push(python("pip", "26.3", layer), python("setuptools", "84.2.1", layer));
	return scan;
}

test("published scans retain Grype results and narrowly classify the inspected Trivy SBOM entry", (t) => {
	const report = runReport(t, scans(pinnedPython(trivy(vendored))));
	assert.equal(report.status, 0, report.stdout);
	assert.deepEqual(
		report.findings.map(({ check, rule, verdict }) => ({ check, rule, verdict })),
		[
			{ check: "published", rule: advisory, verdict: "false-positive" },
			{ check: "grype-published", rule: "CVE-2000-0000", verdict: "open" },
		],
	);
});

test("the same advisory from an installed distribution or a layer without the pinned packages still blocks", (t) => {
	const unknownLayer = { ...vendored, layer: { Digest: `sha256:${"1".repeat(64)}` } };
	const report = runReport(t, scans(pinnedPython(trivy(vendored, installed, unknownLayer))));
	assert.equal(report.status, 1, report.stdout);
	assert.deepEqual(
		report.findings.filter(({ check }) => check === "published").map(({ verdict }) => verdict),
		["blocking", "blocking", "false-positive"],
	);
});

test("the SBOM exception expires and missing or empty published scanner reports fail", (t) => {
	const expired = runReport(t, scans(pinnedPython(trivy(vendored))), { now: "2027-02-02" });
	assert.equal(expired.status, 1, expired.stdout);
	assert.equal(expired.findings[0]?.verdict, "blocking");
	const missing = runReport(t, { ...scans(trivy()), "trivy-published-nginxions-latest.json": trivy() });
	assert.equal(missing.status, 1, missing.stdout);
	assert.match(missing.stdout, /Grype results missing for trivy-published-nginxions-latest/);
	const invalid = runReport(t, { ...scans(trivy()), "grype-published-nginxions-develop.json": null });
	assert.equal(invalid.status, 1, invalid.stdout);
	assert.match(invalid.stdout, /invalid Grype scan/);
});

test("a newly built image needs evidence from the pinned distributions in the same layer", (t) => {
	const builtLayer = { Digest: `sha256:${"2".repeat(64)}` };
	const image = trivy({ ...vendored, layer: builtLayer });
	const run = () => runReport(t, { "trivy-nginxions.json": image }, { scope: "images" });
	const packages = image.Results[0].Packages;
	assert.equal(run().findings[0]?.verdict, "blocking");
	packages.push(python("pip", "26.3", builtLayer), python("setuptools", "84.2.1", layer));
	assert.equal(run().findings[0]?.verdict, "blocking");
	packages[2].Layer = builtLayer;
	assert.equal(run().findings[0]?.verdict, "false-positive");
	const published = runReport(t, scans(image));
	assert.equal(published.status, 0, published.stdout);
	assert.equal(published.findings[0]?.verdict, "false-positive");
	const existingInstall = trivy(installed).Results[0];
	packages.push(...existingInstall.Packages);
	image.Results[0].Vulnerabilities.push(...existingInstall.Vulnerabilities);
	const report = run();
	assert.equal(report.status, 1, report.stdout);
	assert.deepEqual(report.findings.map(({ verdict }) => verdict), ["blocking", "false-positive"]);
});

test("Trivy upload removes only proven false positives and preserves the full input report", (t) => {
	const unknownLayer = { ...vendored, layer: { Digest: `sha256:${"3".repeat(64)}` } };
	const scan = pinnedPython(trivy(vendored, installed, unknownLayer));
	const result = scan.Results[0];
	for (const id of ["CVE-2026-59890", "GHSA-xmj3-9gf7-h52w", "CVE-2026-999999"]) {
		result.Vulnerabilities.push({ ...result.Vulnerabilities[0], VulnerabilityID: id });
	}
	result.Secrets = [{ RuleID: "example-rule" }];
	const dir = mkdtempSync(join(tmpdir(), "nginxions-trivy-upload-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const input = join(dir, "trivy.json");
	const output = join(dir, "for-upload.json");
	const raw = JSON.stringify(scan);
	writeFileSync(input, raw);
	const prepare = (date) => {
		const run = spawnSync(process.execPath, [
			"--input-type=module",
			"--eval",
			`import { mock } from "node:test";
			 mock.timers.enable({ apis: ["Date"], now: Date.parse(${JSON.stringify(date)}) });
			 await import(${JSON.stringify(new URL("./security-report.mjs", import.meta.url).href)});`,
			"--", script, "--trivy-upload", "trivy-nginxions", "--in", input, "--out", output,
		], { encoding: "utf8" });
		assert.equal(run.status, 0, run.stderr);
		return JSON.parse(readFileSync(output, "utf8")).Results[0];
	};
	const filtered = prepare("2026-11-27");
	assert.deepEqual(filtered.Vulnerabilities, [
		result.Vulnerabilities[1],
		result.Vulnerabilities[2],
		result.Vulnerabilities[5],
	]);
	assert.deepEqual(filtered.Secrets, result.Secrets);
	assert.deepEqual(prepare("2027-05-02").Vulnerabilities, result.Vulnerabilities);
	assert.equal(readFileSync(input, "utf8"), raw);
});

test("template write triage applies only to its reviewed source line", (t) => {
	const uri = "nginxions/backend/nginxions/response-pages.js";
	const results = [82, 820].map((startLine) => ({
		ruleId: "js/http-to-file-access",
		message: { text: uri + ":82" },
		locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine } } }],
	}));
	const report = runReport(t, { "codeql-javascript-typescript.sarif": { runs: [{ results }] } }, { scope: "source" });
	assert.deepEqual(report.findings.map(({ verdict }) => verdict), ["false-positive", "open"]);
});

test("weekly reports keep every blocker in the artifact and only counts in the Actions summary", (t) => {
	const results = Array.from({ length: 264 }, (_, i) => ({
		ruleId: "example",
		message: { text: "redacted finding" },
		locations: [{ physicalLocation: { artifactLocation: { uri: "example.txt" }, region: { startLine: i + 1 } } }],
	}));
	const report = runReport(t, { "gitleaks.sarif": { runs: [{ results }] } }, { scope: "source" });
	assert.equal(report.status, 1);
	assert.equal(report.findings.filter((f) => f.verdict === "blocking").length, results.length);
	const read = (file) => readFileSync(join(report.output, file), "utf8");
	const summary = read("summary.md");
	assert.match(summary, /блокирующих находок: 264/);
	assert.match(summary, /security-report.html/);
	assert.doesNotMatch(summary, /example\.txt|redacted finding/);
	const blockers = read("security-report.md").split("## Блокирующие находки")[1].split("\n## ")[0];
	assert.equal(blockers.match(/example\.txt:/g)?.length, results.length);
	assert.match(read("security-report.html"), /example\.txt:264/);
});

test("C++ quality counts keep test and external results and exclude security queries", (t) => {
	const rules = ["quality", "security"].map((id) => ({ id, properties: { tags: [id] } }));
	const results = ["src/main.cc", "core/logging_ut/logging_ut.cc", "external/vendor/test/a.cc", "core/file.cc"].map(
		(uri, i) => ({
			ruleId: i === 3 ? "security" : "quality",
			locations: [{ physicalLocation: { artifactLocation: { uri } } }],
		}),
	);
	const scan = { runs: [{ tool: { driver: { rules } }, results }] };
	const report = runReport(t, { "codeql-c-cpp.sarif": scan }, { scope: "source" });
	assert.equal(report.findings.length, 4);
	assert.ok(readFileSync(join(report.output, "security-report.md"), "utf8").includes("| quality | 1 | 1 | 1 |"));
	assert.ok(readFileSync(join(report.output, "security-report.html"), "utf8").includes("<td>quality</td><td>1</td><td>1</td><td>1</td>"));
});

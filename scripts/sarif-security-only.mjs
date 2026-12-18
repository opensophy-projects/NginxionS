#!/usr/bin/env node
// Leaves out of a SARIF file, before it is uploaded to code scanning, the results of the queries that are not about
// security. The extended run of CodeQL (.github/workflows/security.yml) uses the query pack "security-and-quality",
// whose quality queries (cpp/large-parameter, cpp/poorly-documented-function, cpp/unused-static-variable,
// js/useless-assignment-in-return, the metrics of the code) describe style and size, not a vulnerability. The policy
// of scripts/security-report.mjs counts them apart and never blocks on them (they are "quality", see its header);
// uploaded, they become hundreds of open alerts in Security → Code scanning after every extended run that no gate
// acts on, and they bury the alerts that do matter. The report and the artifacts keep them.
//
// A result whose rule the SARIF does not describe stays: an unknown result is not dropped.
//
//   node scripts/sarif-security-only.mjs <in.sarif> [out.sarif]   (out: in place)
import { readFileSync, writeFileSync } from "node:fs";

const [input, output = input] = process.argv.slice(2);
if (!input) {
	console.error("usage: sarif-security-only.mjs <in.sarif> [out.sarif]");
	process.exit(2);
}

const doc = JSON.parse(readFileSync(input, "utf8"));
let kept = 0;
let quality = 0;
for (const run of doc.runs ?? []) {
	// CodeQL describes its rules in the extensions of the tool component, not in the driver
	const tags = new Map();
	for (const component of [run.tool?.driver, ...(run.tool?.extensions ?? [])]) {
		for (const rule of component?.rules ?? []) tags.set(rule.id, rule?.properties?.tags ?? []);
	}
	run.results = (run.results ?? []).filter((result) => {
		const id = result.ruleId ?? result.rule?.id ?? "";
		const known = tags.get(id);
		if (known && !known.includes("security")) {
			quality++;
			return false;
		}
		kept++;
		return true;
	});
}
writeFileSync(output, JSON.stringify(doc));
console.log(`${input}: ${kept} kept, ${quality} quality queries left out`);

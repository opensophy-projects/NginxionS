// Reject an empty C/C++ extraction before publishing it as the branch's new analysis.
import { readFileSync } from "node:fs";

const report = JSON.parse(readFileSync(process.argv[2], "utf8"));
if (report.runs?.length !== 1) throw new Error("Expected one CodeQL C/C++ analysis");
const run = report.runs[0];
const extracted = (run.invocations ?? []).flatMap((job) => job.toolExecutionNotifications ?? [])
	.filter((notice) => notice.descriptor?.id === "cpp/diagnostics/successfully-extracted-files").length;
const calls = run.properties?.metricResults?.find((metric) =>
	metric.ruleId === "cpp/telemetry/extraction-information" && metric.message?.text === "Number of calls with call target"
)?.value;
if (!extracted || !(calls > 0)) {
	throw new Error(`Incomplete CodeQL C/C++ extraction: files=${extracted}, resolved calls=${calls ?? "missing"}`);
}
console.log(`CodeQL C/C++ extraction: ${extracted} file diagnostics, ${calls} resolved calls`);

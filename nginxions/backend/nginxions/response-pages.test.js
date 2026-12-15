import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { pageFiles, pageIds, savePage } from "./response-pages.js";

test("each named page has a shipped template or the generated 403; clients cannot choose filesystem paths", async () => {
	for (const id of pageIds) {
		const { original } = pageFiles(id);
		if (id === "403") assert.equal(original, null);
		else
			assert.match(
				await readFile(new URL(`../../rootfs${original}`, import.meta.url), "utf8"),
				/<!doctype html>/i,
			);
	}
	for (const id of ["../default", "499", "444", "__proto__"]) assert.throws(() => pageFiles(id));
});

test("incomplete CAPTCHA templates are rejected before changing the active page", async () => {
	await assert.rejects(savePage("captcha", "<main>Verify</main>"), /CAPTCHA placeholders/);
});

test("the CSP permits only the shipped inline scripts on the default site", async () => {
	const read = (file) => readFile(new URL(file, import.meta.url), "utf8");
	const conf = await read("../templates/default.conf");
	const directive = conf.match(/script-src ([^;]+)/)[1];
	const scripts = new Set();
	for (const name of ["default", "dead", "nginxions-error", "nginxions-mtls-denied"]) {
		const html = await read(`../../rootfs/usr/local/nginx/html/${name}.html`);
		const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
		scripts.add(`'sha256-${createHash("sha256").update(script).digest("base64")}'`);
	}
	assert.deepEqual(new Set(directive.split(" ")), scripts);
});

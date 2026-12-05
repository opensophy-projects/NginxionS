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
				await readFile(new URL("../../rootfs" + original, import.meta.url), "utf8"),
				/<!doctype html>/i,
			);
	}
	for (const id of ["../default", "499", "444", "__proto__"]) assert.throws(() => pageFiles(id));
});

test("incomplete CAPTCHA templates are rejected before changing the active page", async () => {
	await assert.rejects(savePage("captcha", "<main>Verify</main>"), /CAPTCHA placeholders/);
});

import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import errs from "../lib/error.js";

const errors = ["400", "401", "404", "405", "408", "413", "414", "429", "500", "502", "503", "504", "4xx", "5xx"];
const stock = "/usr/local/nginx/html";
const overrides = "/data/nginxions/pages";

const templates = new Map([
	...errors.map((id) => [id, "nginxions-error.html"]),
	["dead", "dead.html"],
	["mtls", "nginxions-mtls-denied.html"],
	["welcome", "default.html"],
	["403", null],
	["ban", "/etc/nginxions/crowdsec-ban.html"],
	["captcha", "/etc/nginxions/crowdsec-captcha.html"],
]);

const files = new Map(
	Array.from(templates, ([id, name]) => {
		const bouncer = id === "ban" || id === "captcha";
		return [
			id,
			Object.freeze({
				file: join(bouncer ? "/data/crowdsec" : overrides, id + ".html"),
				original: bouncer ? name : name && join(stock, name),
				bouncer,
			}),
		];
	}),
);

export const pageIds = [...files.keys()];
export function pageFiles(id) {
	const entry = files.get(id);
	if (!entry) throw new errs.ItemNotFoundError();
	return entry;
}

export async function readPage(id) {
	const { file, original, bouncer } = pageFiles(id);
	let variables;
	if (errors.includes(id)) {
		const labels = JSON.parse(await readFile(join(stock, "nginxions-error-texts.json"), "utf8"))[id];
		const code = id === "4xx" ? "418" : id === "5xx" ? "501" : id;
		const [en_title, en_text, ru_title, ru_text] = labels;
		variables = { code, title: code + " · " + en_title, en_title, en_text, ru_title, ru_text };
	}
	let fallback;
	if (original) fallback = await readFile(original, "utf8");
	else {
		const { render } = await import("./block-page.js");
		const { getSetting } = await import("./settings.js");
		fallback = render(await getSetting("block.page"));
	}
	try {
		const html = await readFile(file, "utf8");
		return { html, variables, custom: !bouncer || html !== fallback };
	} catch (err) {
		if (err.code !== "ENOENT") throw err;
		return { html: fallback, variables, custom: false };
	}
}

export async function savePage(id, html) {
	const { file, original, bouncer } = pageFiles(id);
	if (html === null && !bouncer) await rm(file, { force: true });
	else {
		const content = html ?? (await readFile(original, "utf8"));
		if (
			id === "captcha" &&
			!["captcha_frontend_js", "captcha_frontend_key", "captcha_site_key"].every((key) =>
				content.includes("{{" + key + "}}"),
			)
		) {
			throw new errs.ValidationError("Missing CrowdSec CAPTCHA placeholders");
		}
		await mkdir(dirname(file), { recursive: true });
		const tmp = file + "." + randomUUID();
		try {
			await writeFile(tmp, content, { flag: "wx", mode: 0o644 });
			await rename(tmp, file);
		} finally {
			await rm(tmp, { force: true });
		}
	}
	if (bouncer) await (await import("../internal/nginx.js")).default.reload();
	return readPage(id);
}

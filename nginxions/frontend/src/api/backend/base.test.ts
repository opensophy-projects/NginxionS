// The names of the answers of the API: the interface of NPMplus reads them camelized (the columns of the database are
// in snake case), but a few names of NginxionS the interface reads as the server sent them. Camelizing them broke
// the placeholders of the pages ({{en_title}}, {{ru_text}}), the switch of the online updates of ClamAV and the
// answer of the hub of CrowdSec.
import { afterEach, expect, test, vi } from "vitest";
import { get } from "./base";

afterEach(() => {
	vi.unstubAllGlobals();
});

const answer = (payload: unknown) => {
	vi.stubGlobal(
		"fetch",
		vi.fn(
			async () =>
				new Response(JSON.stringify(payload), { status: 200, headers: { "Content-Type": "application/json" } }),
		),
	);
};

test("the names of the pages and of the settings of NginxionS stay as the server sent them", async () => {
	answer({
		variables: {
			en_title: "Bad request",
			en_text: "The server could not understand it.",
			ru_title: "Ошибка",
			ru_text: "Текст.",
		},
		html: "<main>403</main>",
		custom: false,
	});
	const page = await get({ url: "/nginxions/response-pages/413" });
	expect(page.variables).toEqual({
		en_title: "Bad request",
		en_text: "The server could not understand it.",
		ru_title: "Ошибка",
		ru_text: "Текст.",
	});
});

test("the names of the columns of the database are camelized as the interface of NPMplus reads them", async () => {
	answer({ domain_names: ["app.example.com"], created_on: "2026-11-18T10:00:00Z" });
	const host = await get({ url: "/nginxions/hosts/1" });
	expect(host.domainNames).toEqual(["app.example.com"]);
	expect(host.createdOn).toBe("2026-11-18T10:00:00Z");
});

test("the settings of the online updates of ClamAV keep their name", async () => {
	answer({ settings: { online_updates: false } });
	const files = await get({ url: "/nginxions/waf/files" });
	expect(files.settings.online_updates).toBe(false);
});

test("the answer of the hub of CrowdSec keeps the name of the data files", async () => {
	answer({ items: 3, data_files: 2 });
	const hub = await get({ url: "/nginxions/crowdsec/hub/upload" });
	expect(hub.data_files).toBe(2);
});

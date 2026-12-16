import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (file) => JSON.parse(readFileSync(new URL(`../schema/${file}`, import.meta.url), "utf8"));

test("names that go into the config of nginx refuse its syntax", () => {
	const domain = new RegExp(read("common.json").properties.domain_names.items.pattern, "u");
	const forwardHost = new RegExp(read("components/proxy-host-object.json").properties.forward_host.pattern, "u");
	const forwardDomain = new RegExp(
		read("components/redirection-host-object.json").properties.forward_domain_name.pattern,
	);
	assert.ok(!domain.test("~domain\u0008"));
	for (const ok of ["example.com", "*.example.com", "пример.рф", "xn--e1afmkfd.xn--p1ai", "a_b.local", "example.*"]) {
		assert.ok(domain.test(ok), ok);
	}
	for (const bad of ["test.example.com AND 1=1 -- ", "x.com;return 418", "a.com{", "a.com#", "$host", "a b", "a'b"]) {
		assert.ok(!domain.test(bad), bad);
		assert.ok(!forwardHost.test(bad), bad);
		assert.ok(!forwardDomain.test(bad), bad);
	}
	for (const ok of ["127.0.0.1", "app", "[::1]", "backend.internal"]) assert.ok(forwardHost.test(ok), ok);
	assert.ok(!forwardHost.test("app/path"));
	assert.ok(forwardDomain.test("example.com/path"));
});

test("an id stays within the integer of Postgres (a bigger one made the query fail with 500)", () => {
	const id = read("common.json").properties.id;
	assert.equal(id.minimum, 1);
	assert.equal(id.maximum, 2147483647);
	assert.equal(read("common.json").properties.certificate_id.anyOf[0].maximum, id.maximum);
});

test("host and stream forms preserve numeric certificate IDs, including zero for no TLS", async () => {
	const { getCompiledSchema, getValidationSchema } = await import("../schema/index.js");
	const { default: validate } = await import("../lib/validator/api.js");
	await getCompiledSchema();
	const domain_names = ["site.example.org"];
	const fixtures = {
		"proxy-hosts": { domain_names, forward_scheme: "http", forward_host: "upstream", forward_port: 80 },
		"redirection-hosts": {
			domain_names,
			forward_scheme: "https",
			forward_domain_name: "target.example.org",
			forward_http_code: 302,
		},
		"dead-hosts": { domain_names },
		streams: { incoming_port: 2333, forwarding_host: "upstream", forwarding_port: 80, domain_names },
	};
	for (const [kind, fixture] of Object.entries(fixtures)) {
		const path = `/nginx/${kind}`;
		for (const schema of [
			getValidationSchema(path, "post"),
			getValidationSchema(path + (kind === "streams" ? "/{streamID}" : "/{hostID}"), "put"),
		]) {
			for (const id of [0, 42, "new"]) {
				const result = await validate(schema, { ...fixture, certificate_id: id });
				assert.equal(result.certificate_id, id, kind);
			}
			await assert.rejects(validate(schema, { ...fixture, certificate_id: "unknown" }));
		}
	}
});

test("proxy host create and edit preserve independent AppSec restoration settings", async () => {
	const { getCompiledSchema, getValidationSchema } = await import("../schema/index.js");
	const { default: validate } = await import("../lib/validator/api.js");
	await getCompiledSchema();
	const upstream = { forward_scheme: "http", forward_host: "upstream", forward_port: 80 };
	for (const [path, method] of [
		["/nginx/proxy-hosts", "post"],
		["/nginx/proxy-hosts/{hostID}", "put"],
	]) {
		const result = await validate(getValidationSchema(path, method), {
			...upstream,
			domain_names: ["site.example.org"],
			meta: { nginxions_restore_appsec: false },
			locations: [
				{
					...upstream,
					path: "/stream",
					npmplus_access_list_ids: [],
					npmplus_access_list_type: "global",
					npmplus_proxy_request_buffering: true,
					npmplus_crowdsec_appsec: true,
					nginxions_restore_appsec: true,
				},
			],
		});
		assert.equal(result.meta.nginxions_restore_appsec, false);
		assert.equal(result.locations[0].nginxions_restore_appsec, true);
	}
});

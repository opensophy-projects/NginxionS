import assert from "node:assert/strict";
import test from "node:test";
import { expandClient, parseList, publicAddress, resolveSource, prepareClients } from "./access-sources.js";
import { freshDatabase, postgres } from "./test/postgres.js";

test("DNS and HTTPS sources expand in place with the original directive", async () => {
	const meta = await resolveSource("office.example", async (host) => {
		assert.equal(host, "office.example");
		return ["10.0.0.1", "2001:db8::1"];
	});
	assert.deepEqual(expandClient({ directive: "deny", address: "office.example", meta }), [
		{ directive: "deny", address: "10.0.0.1" },
		{ directive: "deny", address: "2001:db8::1" },
	]);
	assert.deepEqual(
		await resolveSource(
			"https://example.org/list",
			undefined,
			async () => "# IPs\r\n192.0.2.0/24 # office\n192.0.2.0/24\n::1",
		),
		{ resolved: ["192.0.2.0/24", "::1"] },
	);
	const clients = [{ address: " 10.1.1.1 " }, { address: "all" }];
	await prepareClients(clients);
	assert.deepEqual(clients, [
		{ address: "10.1.1.1", meta: {} },
		{ address: "all", meta: {} },
	]);
});

test("reject empty, malformed and non-public feeds before changing the ACL", async () => {
	for (const bad of ["# empty", "all", "::1/129", "1.2.3.4/33", "::1\ninvalid", "192.0.2.1;", "fe80::1%eth0"])
		assert.throws(() => parseList(bad));
	for (const ip of ["127.0.0.1", "169.254.169.254", "10.0.0.1", "::ffff:127.0.0.1", "::1", "fc00::2"])
		assert.equal(publicAddress(ip), false);
	assert.ok(publicAddress("1.1.1.1"));
	assert.ok(publicAddress("2606:4700:4700::1111"));
	for (const bad of [
		"https://127.0.0.1/list",
		"http://example.org",
		"https://user:pass@example.org",
		"invalid;",
		"invalid/24",
	])
		await assert.rejects(resolveSource(bad));
	assert.throws(() => expandClient({ directive: "allow", address: "office.example", meta: { resolved: ["all"] } }));
});

test("refresh preserves last good ACL and rule order on PostgreSQL", { skip: !postgres }, async (t) => {
	const db = await freshDatabase("access_sources");
	t.after(() => db.destroy());
	await import("./routes.js");
	const { default: lists } = await import("../internal/access-list.js");
	const { default: proxy } = await import("../internal/proxy-host-access-list.js");
	const now = { created_on: new Date(), modified_on: new Date() };
	const [{ id }] = await db("access_list")
		.insert({ ...now, owner_user_id: 1, is_deleted: 0, name: "staff", meta: "{}" })
		.returning("id");
	const base = { ...now, access_list_id: id, meta: "{}" };
	await db("access_list_client").insert([
		{ ...base, directive: "deny", address: "office.example", meta: JSON.stringify({ resolved: ["10.0.0.1"] }) },
		{ ...base, directive: "allow", address: "all" },
	]);
	const rules = async () => proxy.buildAclFile([{ clients: await db("access_list_client").orderBy("id") }]).clients;
	await lists.refreshSources(async () => {
		throw new Error("offline");
	});
	assert.equal((await rules())[0].address, "10.0.0.1");
	await lists.refreshSources(async () => ({ resolved: ["10.0.0.2", "::1"] }));
	assert.deepEqual(await rules(), [
		{ directive: "deny", address: "10.0.0.2" },
		{ directive: "deny", address: "::1" },
		{ directive: "allow", address: "all" },
	]);
	assert.equal((await db("access_list_client").orderBy("id").first()).meta.pending, undefined);
});

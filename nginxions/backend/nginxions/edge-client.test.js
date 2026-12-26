import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { DEFAULT_EDGE_SOCKET, edgeRequest, edgeSocket } from "./edge-client.js";

const CLI = fileURLToPath(new URL("cli.js", import.meta.url));

const serve = async (handler) => {
	const dir = await mkdtemp(join(tmpdir(), "nginxions-edge-cli-"));
	const socketPath = join(dir, "edge.sock");
	const server = http.createServer(handler);
	return new Promise((resolve) => server.listen(socketPath, () => resolve({ server, dir, socketPath })));
};

const close = (s) =>
	new Promise((resolve) => {
		s.server.close(() => rm(s.dir, { recursive: true, force: true }).then(resolve));
	});

const runCli = (args) =>
	new Promise((resolve) => {
		const child = spawn(process.execPath, [CLI, ...args], { encoding: "utf8" });
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (d) => {
			stdout += d;
		});
		child.stderr.on("data", (d) => {
			stderr += d;
		});
		child.on("close", (code) => resolve({ code, stdout, stderr }));
	});

test("edgeSocket prefers flag, then environment, then default", () => {
	assert.equal(edgeSocket({}), DEFAULT_EDGE_SOCKET);
	assert.equal(edgeSocket({ socket: "/tmp/a.sock" }), "/tmp/a.sock");
	const old = process.env.NGINXIONS_EDGE_SOCKET;
	process.env.NGINXIONS_EDGE_SOCKET = "/tmp/env.sock";
	assert.equal(edgeSocket({}), "/tmp/env.sock");
	if (old === undefined) delete process.env.NGINXIONS_EDGE_SOCKET;
	else process.env.NGINXIONS_EDGE_SOCKET = old;
});

test("edgeRequest sends JSON and returns status/data", async () => {
	const s = await serve((req, res) => {
		let body = "";
		req.on("data", (c) => {
			body += c;
		});
		req.on("end", () => {
			res.setHeader("Content-Type", "application/json");
			res.end(JSON.stringify({ method: req.method, path: req.url, body: body ? JSON.parse(body) : null }));
		});
	});
	try {
		const res = await edgeRequest("POST", "/bans", { ip: "203.0.113.5" }, { socketPath: s.socketPath });
		assert.equal(res.status, 200);
		assert.deepEqual(res.data, { method: "POST", path: "/bans", body: { ip: "203.0.113.5" } });
	} finally {
		await close(s);
	}
});

test("CLI edge status/apply/ban/rollback talk to the edge socket", async () => {
	const calls = [];
	const s = await serve((req, res) => {
		let body = "";
		req.on("data", (c) => {
			body += c;
		});
		req.on("end", () => {
			calls.push({ method: req.method, path: req.url, body: body ? JSON.parse(body) : null });
			res.setHeader("Content-Type", "application/json");
			if (req.url === "/status") {
				res.end(
					JSON.stringify({ current: { revision: "abc123" }, pending: null, bans: { "203.0.113.5": {} } }),
				);
			} else if (req.url === "/plan") {
				res.end(JSON.stringify({ revision: "rev9", nftables: "table inet test {}\n" }));
			} else if (req.url === "/apply") {
				res.end(JSON.stringify({ ruleset: { revision: "rev9" }, pendingUntil: "2026-12-26T12:00:00Z" }));
			} else if (req.url === "/bans" && req.method === "POST") {
				res.end(JSON.stringify({ ip: "203.0.113.9" }));
			} else if (req.url.startsWith("/bans/") && req.method === "DELETE") {
				res.end(JSON.stringify({ ok: true }));
			} else {
				res.end(JSON.stringify({ ok: true }));
			}
		});
	});
	try {
		const args = ["--json", "--socket", s.socketPath, "edge"];
		let r = await runCli([...args, "status"]);
		assert.equal(r.code, 0, r.stderr);
		assert.equal(JSON.parse(r.stdout).current.revision, "abc123");

		r = await runCli([...args, "apply"]);
		assert.equal(r.code, 0, r.stderr);
		assert.equal(JSON.parse(r.stdout).ruleset.revision, "rev9");

		r = await runCli([...args, "ban", "203.0.113.9", "--ttl", "60", "--reason", "test ban"]);
		assert.equal(r.code, 0, r.stderr);
		const ban = calls.find((c) => c.path === "/bans" && c.method === "POST");
		assert.deepEqual(ban.body, { ip: "203.0.113.9", ttlSeconds: 60, reason: "test ban" });

		r = await runCli([...args, "unban", "203.0.113.9"]);
		assert.equal(r.code, 0, r.stderr);
		assert.ok(calls.some((c) => c.method === "DELETE" && c.path === "/bans/203.0.113.9"));

		r = await runCli([...args, "plan"]);
		assert.equal(r.code, 0, r.stderr);
		assert.equal(JSON.parse(r.stdout).nftables, "table inet test {}\n");

		r = await runCli([...args, "confirm"]);
		assert.equal(r.code, 0, r.stderr);
		r = await runCli([...args, "rollback"]);
		assert.equal(r.code, 0, r.stderr);
		r = await runCli([...args, "rollback-pending"]);
		assert.equal(r.code, 0, r.stderr);
	} finally {
		await close(s);
	}
});

test("CLI edge reports API errors on stderr with non-zero exit", async () => {
	const s = await serve((_req, res) => {
		res.statusCode = 409;
		res.setHeader("Content-Type", "application/json");
		res.end(JSON.stringify({ error: { code: 409, message: "no pending ruleset" } }));
	});
	try {
		const r = await runCli(["--socket", s.socketPath, "edge", "confirm"]);
		assert.notEqual(r.code, 0);
		assert.match(r.stderr, /no pending ruleset/);
	} finally {
		await close(s);
	}
});

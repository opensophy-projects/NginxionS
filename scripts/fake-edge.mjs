// Minimal fake of the nginxions-edge Unix-socket HTTP API for stack tests (scripts/test-airgap.sh).
//
// It implements GET /bans, POST /bans and DELETE /bans/{ip}, keeps bans in memory and appends every mutation to a
// JSONL log that the smoke test reads from the shared directory. It proves the backend core forwards open-appsec
// source bans to edge; real nftables/XDP enforcement is covered by scripts/test-edge-privileged.sh.
import { appendFileSync, mkdirSync, unlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";

const [socketPath, logPath] = process.argv.slice(2);
if (!socketPath || !logPath) {
	console.error("usage: fake-edge.mjs <socket> <requests.jsonl>");
	process.exit(2);
}
mkdirSync(path.dirname(socketPath), { recursive: true });
mkdirSync(path.dirname(logPath), { recursive: true });
writeFileSync(logPath, "");
try {
	unlinkSync(socketPath);
} catch {}

const bans = new Map();
const record = (entry) => appendFileSync(logPath, `${JSON.stringify(entry)}\n`);

const server = http.createServer((req, res) => {
	let body = "";
	req.on("data", (chunk) => {
		body += chunk;
	});
	req.on("end", () => {
		const json = (status, data) => {
			res.writeHead(status, { "Content-Type": "application/json" });
			res.end(JSON.stringify(data));
		};
		const now = Date.now();
		for (const [ip, ban] of bans) if (Date.parse(ban.expiresAt) <= now) bans.delete(ip);
		const url = new URL(req.url, "http://edge");
		if (req.method === "GET" && url.pathname === "/bans") {
			json(200, { bans: Object.fromEntries(bans) });
			return;
		}
		if (req.method === "POST" && url.pathname === "/bans") {
			let data;
			try {
				data = JSON.parse(body || "{}");
			} catch {
				json(400, { error: { code: 400, message: "invalid JSON" } });
				return;
			}
			const ip = String(data.ip || "");
			const ttl = Number(data.ttlSeconds);
			if (!ip || !Number.isInteger(ttl) || ttl <= 0) {
				json(400, { error: { code: 400, message: "ip and positive ttlSeconds are required" } });
				return;
			}
			const ban = { ip, reason: String(data.reason || ""), expiresAt: new Date(now + ttl * 1000).toISOString() };
			bans.set(ip, ban);
			record({ method: "POST", path: "/bans", body: data, at: new Date(now).toISOString() });
			json(201, ban);
			return;
		}
		if (req.method === "DELETE" && url.pathname.startsWith("/bans/")) {
			const ip = decodeURIComponent(url.pathname.slice("/bans/".length));
			bans.delete(ip);
			record({ method: "DELETE", path: `/bans/${ip}`, at: new Date(now).toISOString() });
			json(200, { ok: true });
			return;
		}
		json(404, { error: { code: 404, message: "not found" } });
	});
});

server.listen(socketPath, () => console.log(`fake-edge listening on ${socketPath}`));
const stop = () => {
	server.close(() => {
		try {
			unlinkSync(socketPath);
		} catch {}
		process.exit(0);
	});
	setTimeout(() => process.exit(0), 500).unref();
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);

// Client for the local nginxions-edge HTTP API over its Unix socket. Used by `nginxions edge ...`; no GUI or
// network access is required, and edge lives on the host while the CLI can run on the host or in a container with
// the socket mounted.
import http from "node:http";

export const DEFAULT_EDGE_SOCKET = "/run/nginxions-edge/edge.sock";

export const edgeSocket = (flags = {}) => flags.socket || process.env.NGINXIONS_EDGE_SOCKET || DEFAULT_EDGE_SOCKET;

export const edgeRequest = (method, path, body, { socketPath = DEFAULT_EDGE_SOCKET, timeoutMs = 10000 } = {}) =>
	new Promise((resolve, reject) => {
		const payload = body === undefined ? null : JSON.stringify(body);
		const req = http.request(
			{
				socketPath,
				path,
				method,
				headers: payload
					? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
					: {},
				timeout: timeoutMs,
			},
			(res) => {
				let text = "";
				res.setEncoding("utf8");
				res.on("data", (chunk) => {
					text += chunk;
				});
				res.on("end", () => {
					let data = text.trim();
					if (data) {
						try {
							data = JSON.parse(text);
						} catch {
							// Non-JSON body: keep the raw text for diagnostics.
						}
					} else {
						data = null;
					}
					resolve({ status: res.statusCode ?? 0, data });
				});
			},
		);
		req.on("timeout", () => req.destroy(new Error(`timeout after ${timeoutMs}ms`)));
		req.on("error", reject);
		if (payload) req.write(payload);
		req.end();
	});

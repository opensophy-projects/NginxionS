// A limit of requests per client address for routes that hand out secrets or act as another user: the download of a
// certificate with its private key, the login as another user. Both need the token of an allowed user already; the
// limit stops a stolen or scripted session from pulling them in bulk. The model of the agent a node downloads from
// its manager (a large file read for each request) has it too. The login itself has its own (routes/tokens.js).
import { rateLimit } from "express-rate-limit";

const perClient = {
	windowMs: 60 * 1000,
	message: { error: { message: "Too many requests, please try again later." } },
	standardHeaders: "draft-8",
	legacyHeaders: false,
	ipv6Subnet: 48,
	validate: { trustProxy: false },
};

// Panel and service API routes share a ceiling before reaching session or token authorization.
// NginxionS: a request without any credential must still answer 401 under the limit (not 429): DAST,
// Schemathesis ignored_auth expects 401/403 and saw the limit answer for a PUT without a session.
const noCredential = (req) => !req.signedCookies?.["__Host-Http-token"] && !req.get("authorization");

export const panelLimiter = rateLimit({
	...perClient,
	limit: 1200,
	handler: (req, res, _next, options) => {
		if (noCredential(req)) {
			return res.status(401).json({ error: { code: 401, message: "Unauthorized" } });
		}
		return res.status(options.statusCode).send(options.message);
	},
});

export const sensitiveLimiter = rateLimit({ ...perClient, limit: 30 });

// A node can send multiple batches of requests and events per heartbeat. Its agent also reads and writes
// learning files for every protected site. Give that traffic its own budget so it cannot starve heartbeats.
export const nodeLimiter = rateLimit({ ...perClient, limit: 300 });
export const nodeLearningLimiter = rateLimit({ ...perClient, limit: 6000 });

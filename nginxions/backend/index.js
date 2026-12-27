#!/usr/bin/env node

// NginxionS: the socket of a backend that crashed (see app.listen below)
import { rmSync } from "node:fs";
// NginxionS: the coverage of the tests of the stack (see SIGUSR2 below)
import { takeCoverage } from "node:v8";
import app from "./app.js";
import internalAccessList from "./internal/access-list.js";
import internalNginx from "./internal/nginx.js";
import internalCertificate from "./internal/certificate.js";
import internalIpRanges from "./internal/ip_ranges.js";
import { global as logger } from "./logger.js";
import { migrateUp } from "./migrate.js";
// NginxionS: ACME servers, open-appsec policy and agent settings from the database, security events of the agent, CRLs of
// the PKI, snapshots of what the agent learned
import { bootstrap as bootstrapAcmeServers } from "./nginxions/acme/servers.js";
import { bootstrap as bootstrapBlockPage } from "./nginxions/block-page.js";
import { bootstrap as bootstrapCrowdsec } from "./nginxions/crowdsec/index.js";
import { bootstrap as bootstrapGeo } from "./nginxions/geo/index.js";
import { start as startEventIngest } from "./nginxions/events/ingest.js";
import { start as startLearning } from "./nginxions/learning/index.js";
import { start as startLearningSnapshots } from "./nginxions/learning/snapshots.js";
// NginxionS: this server as a node of a manager (docs/adr/0012-nodes.md): its heartbeat
import { start as startClusterMember } from "./nginxions/nodes/member.js";
// NginxionS: findings of File Security of the WAF policy (ClamAV) → security events
import { startFilesLog } from "./nginxions/waf/files.js";
// NginxionS: source bans of our open-appsec agent are projected to the host edge (core L7 → L3/L4, no CrowdSec)
import { start as startSourceBans } from "./nginxions/waf/source-bans.js";
import { start as startNotifications } from "./nginxions/notifications/index.js";
import { bootstrap as bootstrapPki } from "./nginxions/pki/index.js";
import { currentConfig as currentModuleConfig } from "./nginxions/modules/store.js";
import { bootstrap as bootstrapWafAgent } from "./nginxions/waf/agent-settings.js";
import { startAgentMetrics } from "./nginxions/waf/metrics.js";
import { bootstrap as bootstrapWafPolicy } from "./nginxions/waf/policy.js";
import { start as startWafTrials } from "./nginxions/waf/trial.js";
import { getCompiledSchema } from "./schema/index.js";
import setup from "./setup.js";

// NginxionS: a promise nobody awaited (a route of NPMplus answered before its work, see routes/nginx/dead_hosts.js) must
// not stop the backend for every user: Node ends the process on an unhandled rejection by default
process.on("unhandledRejection", (err) => {
	logger.error(`Unhandled rejection: ${err?.message || err}`);
});

// NginxionS: the coverage of the tests of the stack (scripts/test-airgap.sh): with NODE_V8_COVERAGE set (only in the test
// overlay deploy/test/compose.airgap.yaml), SIGUSR2 writes what the backend ran so far; the backend keeps running
if (process.env.NODE_V8_COVERAGE) {
	process.on("SIGUSR2", () => takeCoverage());
}

async function appStart() {
	const modules = await currentModuleConfig().catch((err) => {
		logger.warn(`Modules configuration: ${err.message}`);
		return null;
	});
	const moduleActive = (id) => modules?.packs?.[id]?.mode !== "off";
	return (
		migrateUp()
			.then(setup)
			// NginxionS: never fails the start (errors are logged and shown in the GUI)
			.then(bootstrapAcmeServers)
			.then(bootstrapWafPolicy)
			.then(bootstrapWafAgent)
			.then(bootstrapPki)
			.then(bootstrapBlockPage)
			.then(bootstrapCrowdsec)
			.then(bootstrapGeo)
			.then(() => moduleActive("analytics") && startAgentMetrics())
			.then(startEventIngest)
			.then(() => moduleActive("learning") && startLearning())
			.then(() => moduleActive("learning") && startLearningSnapshots())
			.then(() => moduleActive("file-security") && startFilesLog())
			.then(() => moduleActive("l7-waf") && startWafTrials())
			.then(() => moduleActive("l7-waf") && startSourceBans())
			.then(() => moduleActive("notifications") && startNotifications())
			.then(
				() =>
					// NginxionS: optional CrowdSec → edge ban projection, explicitly opt-in (not part of the core stack).
					moduleActive("crowdsec") &&
					process.env.NGINXIONS_INTEGRATION_CROWDSEC_EDGE === "1" &&
					import("./nginxions/integrations/crowdsec/edge-sync.js").then((m) => m.start()),
			)
			.then(startClusterMember)
			.then(getCompiledSchema)
			.then(() => {
				if (process.env.TRUST_CLOUDFLARE === "false") {
					logger.info("Cloudflares IPs are NOT trusted");
					return;
				}
				logger.info("Cloudflares IPs are trusted");
				internalIpRanges.initTimer();
				return internalIpRanges.fetch();
			})
			.then(() => {
				internalCertificate.initTimer();
				internalAccessList.startRefresh();
				internalNginx.reload();

				// NginxionS: a backend killed (out of memory, kill -9) leaves its socket behind: the next one, started by
				// launch.sh, failed to listen (EADDRINUSE) again and again, and the interface never came back
				// (scripts/test-chaos.sh). Only one backend runs in the container: the file is no live socket.
				rmSync("/run/npmplus.sock", { force: true });
				const server = app.listen("/run/npmplus.sock", () => {
					logger.info(`Backend PID ${process.pid} listening on unix socket...`);

					process.on("SIGTERM", () => {
						logger.info(`PID ${process.pid} received SIGTERM`);
						server.close(() => {
							logger.info("Stopping.");
							process.exit(0);
						});
					});
				});
				// NginxionS: nginx keeps idle connections to the backend up to 60 s; Node closed them after 5 s,
				// and a request nginx sent on a connection just being closed failed with 502 (Broken pipe)
				// NginxionS: a failure to listen ends the process, launch.sh starts the backend again
				server.on("error", (err) => {
					logger.error(`Backend could not listen on unix socket: ${err.message}`);
					process.exit(1);
				});
				server.keepAliveTimeout = 65000;
				server.headersTimeout = 66000;
			})
			.catch((err) => {
				logger.error(`Startup Error: ${err.message}`, err);
				setTimeout(appStart, 1000);
			})
	);
}

try {
	appStart();
} catch (err) {
	logger.fatal(err);
	process.exit(1);
}

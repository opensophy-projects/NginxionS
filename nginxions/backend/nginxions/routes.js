// NginxionS API: /api/nginxions/*
import { createReadStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import express from "express";
import db from "../db.js";
import internalAuditLog from "../internal/audit-log.js";
import errs from "../lib/error.js";
import jwtdecode from "../lib/express/jwt-decode.js";
import { MAX_ID, validId } from "../lib/row-id.js";
import validator from "../lib/validator/api.js";
import { debug, express as logger } from "../logger.js";
import { dnsProviderHelp, dnsProviders } from "./acme/lego.js";
import acmeServers from "./acme/servers.js";
import { lastFailureLog } from "./acme.js";
import internalAcmeCsr from "./acme-csr.js";
import internalAudit from "./audit/index.js";
import internalBlockPage from "./block-page.js";
import { certificateTerms } from "./cert-terms.js";
import internalCertificates from "./certificates.js";
import internalCrowdsec from "./crowdsec/index.js";
import internalAnalytics from "./events/analytics.js";
import internalEvents from "./events/index.js";
import internalTraffic from "./events/traffic.js";
import { geoAvailable, writeGeoConf } from "./geo/index.js";
import internalGeoip from "./geoip/index.js";
import internalHosts, { HOST_OBJECTS } from "./hosts.js";
import internalLearning from "./learning/index.js";
import internalLearningProfiles from "./learning/profiles.js";
import internalLearningSnapshots from "./learning/snapshots.js";
import internalMigration from "./migration/index.js";
import internalClusterSettings from "./nodes/cluster-settings.js";
import internalNodes, { NODE_COMMANDS } from "./nodes/index.js";
import { MAX_LEARNING_BODY } from "./nodes/learning-model.js";
import internalMember from "./nodes/member.js";
import { MANAGER_FINGERPRINT } from "./nodes/model.js";
import internalNotifications from "./notifications/index.js";
import { RULE_TYPES } from "./notifications/rules.js";
import internalPki from "./pki/index.js";
import internalMtls, { detachCas, usage as mtlsUsage, usedBy as mtlsUsedBy, protectedHosts } from "./pki/mtls.js";
import { nodeLearningLimiter, nodeLimiter, panelLimiter, sensitiveLimiter } from "./rate-limit.js";
import internalRbac from "./rbac/index.js";
import { assertGlobalAccess } from "./rbac/scope.js";
import internalServiceTokens from "./rbac/service-tokens.js";
import { pageIds, readPage, savePage } from "./response-pages.js";
import internalServices from "./services.js";
import internalSystem from "./system/index.js";
import { releaseService } from "./system/releases.js";
import internalWafAgent from "./waf/agent-settings.js";
import internalWafExpert from "./waf/expert.js";
import internalWafFiles, { MAX_SIGNATURE_BYTES } from "./waf/files.js";
import internalWafHosts from "./waf/hosts.js";
import internalWafHostCode from "./waf/hosts-code.js";
import internalWaf from "./waf/index.js";
import { getAgentMetrics } from "./waf/metrics.js";
import internalWafObjects, { simulateHostMode } from "./waf/objects/api.js";
import internalWafSchemas from "./waf/schemas.js";
import internalWafTrial from "./waf/trial.js";
import {
	currentConfig as currentModuleConfig,
	describeConfig as describeModuleConfig,
	saveConfig as saveModuleConfig,
	validateConfig as validateModuleConfig,
} from "./modules/store.js";

const router = express.Router({
	caseSensitive: true,
	strict: true,
	mergeParams: true,
});

/**
 * The bytes of a raw request body (express.raw) as a new Buffer over the same memory, or null when the body is
 * not bytes. Handlers get this, never req.body itself: a parser could leave a string or an object there.
 * @param {import("express").Request} req
 */
const rawBytes = (req) => {
	const body = req.body;
	if (typeof body === "string" || Array.isArray(body) || !Buffer.isBuffer(body)) return null;
	return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
};

const serviceAuth = jwtdecode({ serviceTokens: true });

const SERVICE_NAME = /^[a-z0-9][a-z0-9_.-]{0,63}$/;

/**
 * Wraps a handler: JSON result, errors to the common error handler
 * @param {(req: express.Request, res: express.Response) => Promise<any>} handler
 * @param {number} [status]
 */
const handle =
	(handler, status = 200) =>
	async (req, res, next) => {
		try {
			res.status(status).send(await handler(req, res));
		} catch (err) {
			debug(logger, `${req.method.toUpperCase()} ${req.originalUrl}: ${err}`);
			next(err);
		}
	};

for (const param of ["role_id", "user_id", "token_id"]) {
	router.param(param, (req, _res, next, id) => {
		if (!validId(id)) return next(new errs.ValidationError("Invalid ID"));
		req.params[param] = Number(id);
		next();
	});
}

router.param("host_id", (req, res, next, id) => {
	if (!validId(id)) {
		return res.status(400).send({ error: { code: 400, message: "Invalid host id" } });
	}
	req.params.host_id = Number.parseInt(id, 10);
	next();
});

router.param("object_id", (req, res, next, id) => {
	if (!validId(id)) {
		return res.status(400).send({ error: { code: 400, message: "Invalid object id" } });
	}
	req.params.object_id = Number.parseInt(id, 10);
	next();
});

router.param("version_id", (req, res, next, id) => {
	if (!validId(id)) {
		return res.status(400).send({ error: { code: 400, message: "Invalid version id" } });
	}
	req.params.version_id = Number.parseInt(id, 10);
	next();
});

for (const name of [
	"role_id",
	"user_id",
	"channel_id",
	"rule_id",
	"ca_id",
	"cert_id",
	"link_id",
	"blocklist_id",
	"label_id",
]) {
	router.param(name, (req, res, next, id) => {
		if (!validId(id)) {
			return res.status(400).send({ error: { code: 400, message: `Invalid ${name}` } });
		}
		req.params[name] = Number.parseInt(id, 10);
		next();
	});
}

router.param("event_id", (_req, res, next, id) => {
	if (!/^[1-9][0-9]{0,17}$/.test(id)) {
		return res.status(400).send({ error: { code: 400, message: "Invalid event id" } });
	}
	next();
});

router.param("object_type", (_req, res, next, type) => {
	if (!Object.hasOwn(HOST_OBJECTS, type)) {
		return res.status(400).send({ error: { code: 400, message: "Invalid host type" } });
	}
	next();
});

router.param("service", (_req, res, next, service) => {
	if (!SERVICE_NAME.test(service)) {
		return res.status(400).send({ error: { code: 400, message: "Invalid service name" } });
	}
	next();
});

/**
 * GET /api/nginxions/services
 */
router
	.route("/services")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalServices.list(res.locals.access)));

/**
 * GET  /api/nginxions/modules — protection packs, profiles and the current module configuration
 * PUT  /api/nginxions/modules — replace the configuration (validated before writing modules.json)
 * POST /api/nginxions/modules/validate — validate a configuration without saving it
 */
router
	.route("/modules")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle(async (_, res) => {
			await assertGlobalAccess(res.locals.access, "settings:view");
			const config = await currentModuleConfig();
			return describeModuleConfig(config);
		}),
	)
	.put(
		handle(async (req, res) => {
			await assertGlobalAccess(res.locals.access, "settings:manage");
			const input = req.body?.config ?? req.body;
			const config = validateModuleConfig(input);
			const saved = await saveModuleConfig(undefined, config);
			await internalAuditLog.add(res.locals.access, {
				action: "updated",
				object_type: "setting",
				meta: { name: "modules", profile: saved.profile },
			});
			return describeModuleConfig(saved);
		}),
	);

router
	.route("/modules/validate")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(async (req, res) => {
			await assertGlobalAccess(res.locals.access, "settings:view");
			const config = validateModuleConfig(req.body?.config ?? req.body);
			return { ok: true, config, description: describeModuleConfig(config) };
		}),
	);

/**
 * GET /api/nginxions/apps — containers outside the stack in a network of nginxions: name, image, addresses, ports
 */
router
	.route("/apps")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalServices.apps(res.locals.access)));

/**
 * GET /api/nginxions/services/:service
 */
router
	.route("/services/:service")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((req, res) => internalServices.get(res.locals.access, req.params.service)));

/**
 * GET /api/nginxions/services/:service/logs?tail=200&since=<unix seconds>
 */
router
	.route("/services/:service/logs")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle((req, res) =>
			internalServices.logs(res.locals.access, req.params.service, {
				tail: Number.parseInt(req.query.tail, 10) || 200,
				since: Number.parseInt(req.query.since, 10) || 0,
			}),
		),
	);

/**
 * POST /api/nginxions/services/:service/restart
 */
router
	.route("/services/:service/restart")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(handle((req, res) => internalServices.restart(res.locals.access, req.params.service), 202));

const roleSchema = {
	type: "object",
	additionalProperties: false,
	required: ["name", "scope", "permissions"],
	properties: {
		name: { type: "string", minLength: 1, maxLength: 100 },
		description: { type: "string", maxLength: 500 },
		scope: { enum: ["all", "own", "hosts"] },
		hosts: {
			type: "array",
			maxItems: 1000,
			items: {
				type: "object",
				additionalProperties: false,
				required: ["host_type", "host_id"],
				properties: {
					host_type: { enum: ["proxy_host", "redirection_host", "dead_host", "stream"] },
					host_id: { type: "integer", minimum: 1 },
				},
			},
		},
		oidc_groups: { type: "array", maxItems: 50, items: { type: "string", maxLength: 200 } },
		permissions: { type: "array", maxItems: 200, items: { type: "string", pattern: "^[a-z_]+:[a-z_]+$" } },
	},
};

/**
 * GET /api/nginxions/rbac/model — resources, actions and built-in roles
 * GET /api/nginxions/rbac/me — permissions of the current user
 */
router
	.route("/rbac/model")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle(() => internalRbac.model()));

router
	.route("/rbac/me")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalRbac.me(res.locals.access)));

/**
 * GET  /api/nginxions/rbac/roles
 * POST /api/nginxions/rbac/roles — {name, description, scope, oidc_groups, permissions: ["resource:action"]}
 */
router
	.route("/rbac/roles")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalRbac.list(res.locals.access)))
	.post(
		handle(async (req, res) => internalRbac.create(res.locals.access, await validator(roleSchema, req.body)), 201),
	);

/**
 * GET/PUT/DELETE /api/nginxions/rbac/roles/:role_id (built-in roles: only oidc_groups change)
 */
router
	.route("/rbac/roles/:role_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((req, res) => internalRbac.get(res.locals.access, req.params.role_id)))
	.put(
		handle(async (req, res) =>
			internalRbac.update(res.locals.access, req.params.role_id, await validator(roleSchema, req.body)),
		),
	)
	.delete(handle((req, res) => internalRbac.delete(res.locals.access, req.params.role_id)));

/**
 * GET /api/nginxions/rbac/users — {user id: [{id, name, builtin}]}
 * PUT /api/nginxions/rbac/users/:user_id — {roles: [role ids]}
 */
router
	.route("/rbac/users")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalRbac.assignments(res.locals.access)));

router
	.route("/rbac/users/:user_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["roles"],
					properties: { roles: { type: "array", maxItems: 100, items: { type: "integer", minimum: 1 } } },
				},
				req.body,
			);
			return internalRbac.setUserRoles(res.locals.access, req.params.user_id, data.roles);
		}),
	);

/**
 * GET/PUT /api/nginxions/rbac/oidc — {claim, request_scope}: OIDC groups → roles
 */
router
	.route("/rbac/oidc")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalRbac.getOidc(res.locals.access)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["claim"],
					oneOf: [{ required: ["request_scope"] }, { required: ["requestScope"] }],
					properties: {
						claim: { type: "string", minLength: 1, maxLength: 100 },
						request_scope: { type: "boolean" },
						requestScope: { type: "boolean" },
					},
				},
				req.body,
			);
			return internalRbac.setOidc(res.locals.access, {
				claim: data.claim,
				requestScope: data.request_scope ?? data.requestScope,
			});
		}),
	);

const tokenRoles = {
	type: "array",
	minItems: 1,
	maxItems: 100,
	uniqueItems: true,
	items: { type: "integer", minimum: 1, maximum: MAX_ID },
};
const serviceTokenSchema = {
	type: "object",
	additionalProperties: false,
	required: ["name", "roles", "expires_in_days"],
	properties: {
		name: { type: "string", minLength: 1, maxLength: 100 },
		roles: tokenRoles,
		expires_in_days: { type: "integer", minimum: 1, maximum: 365 },
	},
};
const serviceTokenRolesSchema = {
	type: "object",
	additionalProperties: false,
	required: ["roles"],
	properties: { roles: tokenRoles },
};

router
	.route("/rbac/service-tokens")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalServiceTokens.list(res.locals.access)))
	.post(
		handle(async (req, res) => {
			const data = await validator(serviceTokenSchema, req.body);
			return internalServiceTokens.create(res.locals.access, data);
		}, 201),
	);

router
	.route("/rbac/service-tokens/:token_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			const { roles } = await validator(serviceTokenRolesSchema, req.body);
			return internalServiceTokens.updateRoles(res.locals.access, req.params.token_id, roles);
		}),
	)
	.delete(handle((req, res) => internalServiceTokens.revoke(res.locals.access, req.params.token_id)));

/**
 * GET /api/nginxions/hosts/changes — the last change of every visible host (audit log)
 */
router
	.route("/hosts/changes")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalHosts.changes(res.locals.access)));

/**
 * GET /api/nginxions/hosts/changes/:object_type/:host_id — changes of one host, newest first
 */
router
	.route("/hosts/changes/:object_type/:host_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalHosts.history(res.locals.access, req.params.object_type, req.params.host_id)));

/**
 * GET /api/nginxions/hosts/upstreams — whether the upstreams of proxy hosts and TCP streams accept connections
 */
router
	.route("/hosts/upstreams")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalHosts.upstreams(res.locals.access)));

/**
 * GET /api/nginxions/waf — {enabled, active, restartRequired}
 * PUT /api/nginxions/waf — {enabled: boolean, apply?: boolean}
 */
router
	.route("/waf")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalWaf.getStatus(res.locals.access)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					required: ["enabled"],
					additionalProperties: false,
					properties: { enabled: { type: "boolean" }, apply: { type: "boolean" } },
				},
				req.body,
			);
			return internalWaf.setEnabled(res.locals.access, data.enabled, data.apply ?? true);
		}),
	);

const wafSettings = {
	type: "object",
	required: ["enabled", "mode", "minimum_confidence"],
	properties: {
		enabled: { type: "boolean" },
		mode: { type: "string" },
		minimum_confidence: { type: "string" },
	},
};

const ids = { type: "array", maxItems: 100, items: { type: "integer", minimum: 1 } };
const id = { type: ["integer", "null"], minimum: 1 };
/** references of a rule to objects of the policy (WAF → Policy) */
const ruleRefs = {
	threatPreventionPractices: ids,
	accessControlPractices: ids,
	triggers: ids,
	exceptions: ids,
	customResponse: id,
	sourceIdentifiers: id,
	trustedSources: id,
};
const wafHostObjects = {
	type: ["object", "null"],
	additionalProperties: false,
	// also snake_case: the API client of the GUI converts the keys of the WAF settings of hosts
	properties: {
		template: { type: "string", maxLength: 50 },
		...ruleRefs,
		...Object.fromEntries(
			Object.entries(ruleRefs).map(([key, schema]) => [
				key.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`),
				schema,
			]),
		),
	},
};
const wafDefaultPolicy = {
	type: "object",
	additionalProperties: false,
	required: ["mode"],
	properties: { mode: { type: "string" }, ...ruleRefs },
};
const wafObject = {
	type: "object",
	additionalProperties: false,
	required: ["kind", "name", "spec"],
	properties: {
		kind: { type: "string", maxLength: 32 },
		name: { type: "string", maxLength: 100 },
		description: { type: "string", maxLength: 500 },
		spec: { type: "object" },
	},
};

/**
 * GET /api/nginxions/waf/hosts — {<proxy host id>: {enabled, mode, minimum_confidence, template}}
 */
router
	.route("/waf/hosts")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalWafHosts.list(res.locals.access)));

/**
 * GET /api/nginxions/waf/hosts/:host_id
 * PUT /api/nginxions/waf/hosts/:host_id — {enabled, mode, minimum_confidence, locations?: [{path, inherit, objects?, ...}]}
 */
router
	.route("/waf/hosts/:host_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalWafHosts.get(res.locals.access, req.params.host_id)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: wafSettings.required,
					properties: {
						...wafSettings.properties,
						objects: wafHostObjects,
						locations: {
							type: "array",
							items: {
								type: "object",
								additionalProperties: false,
								required: ["path", "inherit"],
								properties: {
									path: { type: "string" },
									inherit: { type: "boolean" },
									...wafSettings.properties,
									// own objects of the location; null: those of the host
									objects: wafHostObjects,
								},
							},
						},
					},
				},
				req.body,
			);
			return internalWafHosts.set(res.locals.access, req.params.host_id, data);
		}),
	);

/**
 * GET /api/nginxions/waf/hosts/:host_id/simulate?mode=prevent-learn&period=7d — what the WAF events of the host of
 * the period would have become in that mode (dry run, nothing is saved)
 */
router
	.route("/waf/hosts/:host_id/simulate")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle(async (req, res) => {
			const query = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["mode"],
					properties: {
						mode: {
							type: "string",
							enum: ["prevent-learn", "detect-learn", "prevent", "detect", "inactive"],
						},
						period: { type: "string", enum: ["1h", "24h", "7d"] },
					},
				},
				req.query,
			);
			return simulateHostMode(res.locals.access, Number(req.params.host_id), query.mode, query.period);
		}),
	);

/**
 * GET  /api/nginxions/waf/hosts/:host_id/trial — the open trial of blocking of the host and its report
 * POST /api/nginxions/waf/hosts/:host_id/trial — {hours}: blocking is tried on the log only for that long
 * PUT  /api/nginxions/waf/hosts/:host_id/trial — {enable}: closes it, switching the host to blocking or not
 */
router
	.route("/waf/hosts/:host_id/trial")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalWafTrial.get(res.locals.access, Number(req.params.host_id))))
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["hours"],
					properties: { hours: { type: "integer", minimum: 1, maximum: 168 } },
				},
				req.body,
			);
			return internalWafTrial.start(res.locals.access, Number(req.params.host_id), data);
		}),
	)
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["enable"],
					properties: { enable: { type: "boolean" } },
				},
				req.body,
			);
			return internalWafTrial.finish(res.locals.access, Number(req.params.host_id), data);
		}),
	);

/**
 * GET /api/nginxions/waf/hosts/:host_id/code — the WAF policy of a host as YAML (objects by name)
 * PUT /api/nginxions/waf/hosts/:host_id/code — {content, dry_run?}: checked, or applied as the GUI does
 */
router
	.route("/waf/hosts/:host_id/code")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle(async (req, res) =>
			internalWafHostCode.get(res.locals.access, req.params.host_id, await hostLabel(req.params.host_id)),
		),
	)
	.put(
		handle(async (req, res) =>
			internalWafHostCode.set(res.locals.access, req.params.host_id, {
				...(await validator(
					{
						type: "object",
						additionalProperties: false,
						required: ["content"],
						properties: { content: { type: "string", maxLength: 262144 }, dry_run: { type: "boolean" } },
					},
					req.body,
				)),
				name: await hostLabel(req.params.host_id),
			}),
		),
	);

/** the domains of a proxy host, for the head of its code */
const hostLabel = async (id) => {
	const host = await db()("proxy_host").select("domain_names").where({ id }).first();
	const names = typeof host?.domain_names === "string" ? JSON.parse(host.domain_names) : (host?.domain_names ?? []);
	return names.join(", ") || `#${id}`;
};

/**
 * GET  /api/nginxions/waf/policy — generated local_policy.yaml (text) and its state
 * POST /api/nginxions/waf/policy/apply — regenerate and make the agent apply it now
 */
router
	.route("/waf/policy")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalWaf.getPolicy(res.locals.access)));

router
	.route("/waf/policy/apply")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((_, res) => internalWaf.applyPolicy(res.locals.access)));

/**
 * GET /api/nginxions/waf/agent — agent settings, restartRequired, advanced model
 * PUT /api/nginxions/waf/agent — {fail_open: {enabled, timeout_ms}, source_ban?: {enabled, events, minutes, durationMinutes}, apply?: boolean}
 */
router
	.route("/waf/agent")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalWafAgent.get(res.locals.access)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["fail_open"],
					properties: {
						fail_open: {
							type: "object",
							additionalProperties: false,
							required: ["enabled", "timeout_ms"],
							properties: {
								enabled: { type: "boolean" },
								timeout_ms: { type: "integer", minimum: 10, maximum: 10000 },
							},
						},
						source_ban: {
							type: "object",
							additionalProperties: false,
							properties: {
								enabled: { type: "boolean" },
								events: { type: "integer", minimum: 1, maximum: 1000 },
								minutes: { type: "integer", minimum: 1, maximum: 1440 },
								durationMinutes: { type: "integer", minimum: 1, maximum: 1440 },
							},
						},
						apply: { type: "boolean" },
					},
				},
				req.body,
			);
			return internalWafAgent.set(res.locals.access, data, data.apply !== false);
		}),
	);

/**
 * PUT /api/nginxions/waf/agent/model?apply=false — body: open-appsec-advanced-model.tgz (application/octet-stream)
 * nginx lets up to 1 GB through for this path only (npmplus.conf)
 * DELETE /api/nginxions/waf/agent/model?apply=false — back to the basic model of the image
 */
router
	.route("/waf/agent/model")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(handle((req, res) => internalWafAgent.uploadModel(res.locals.access, req, req.query.apply !== "false")))
	.delete(handle((req, res) => internalWafAgent.removeModel(res.locals.access, req.query.apply !== "false")));

/**
 * POST /api/nginxions/waf/agent/model/previous?apply=false — back to the model before the last upload or removal (on a
 * manager its nodes follow with their next package)
 */
router
	.route("/waf/agent/model/previous")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(handle((req, res) => internalWafAgent.previousModel(res.locals.access, req.query.apply !== "false")));

/**
 * GET /api/nginxions/waf/agent/metrics — metrics of the agent (its prometheus nano service), parsed
 */
router
	.route("/waf/agent/metrics")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle(async (_, res) => {
			await assertGlobalAccess(res.locals.access, "waf_policy:view");
			return getAgentMetrics();
		}),
	);

const language = { enum: ["ru", "en"] };
/** config of a channel by type (secrets: omitted or null keeps the stored one) */
const CHANNEL_CONFIG = {
	email: {
		type: "object",
		additionalProperties: false,
		required: ["host", "port", "security", "from", "to"],
		properties: {
			host: { type: "string", minLength: 1, maxLength: 255, pattern: "^[A-Za-z0-9.:\\[\\]_-]+$" },
			port: { type: "integer", minimum: 1, maximum: 65535 },
			security: { enum: ["none", "starttls", "tls"] },
			verify_tls: { type: "boolean" },
			username: { type: "string", maxLength: 255 },
			password: { type: ["string", "null"], maxLength: 1024 },
			from: { type: "string", minLength: 3, maxLength: 255 },
			to: {
				type: "array",
				minItems: 1,
				maxItems: 20,
				items: { type: "string", pattern: "^[^\\s@,]+@[^\\s@,]+$", maxLength: 255 },
			},
			language,
		},
	},
	webhook: {
		type: "object",
		additionalProperties: false,
		required: ["url"],
		properties: {
			url: { type: "string", pattern: "^https?://", maxLength: 2048 },
			secret: { type: ["string", "null"], maxLength: 1024 },
			language,
		},
	},
	telegram: {
		type: "object",
		additionalProperties: false,
		required: ["chat_id"],
		properties: {
			token: { type: ["string", "null"], pattern: "^[0-9]+:[A-Za-z0-9_-]+$", maxLength: 255 },
			chat_id: { type: "string", pattern: "^-?[0-9]+$|^@[A-Za-z0-9_]{4,}$", maxLength: 64 },
			api_url: { type: "string", pattern: "^(https?://.+)?$", maxLength: 2048 },
			language,
		},
	},
};

/** a channel body; `create`: type and config are required */
const channelBody = async (body, create, type) => {
	const data = await validator(
		{
			type: "object",
			additionalProperties: false,
			required: create ? ["name", "type", "config"] : [],
			properties: {
				name: { type: "string", minLength: 1, maxLength: 100 },
				type: { enum: Object.keys(CHANNEL_CONFIG) },
				enabled: { type: "boolean" },
				config: { type: "object" },
			},
		},
		body,
	);
	const channelType = data.type || type;
	if (data.config) {
		data.config = await validator(CHANNEL_CONFIG[channelType], data.config);
		if (create && channelType === "telegram" && !data.config.token) {
			throw new errs.ValidationError("The bot token is required");
		}
	}
	return data;
};

export const ruleSchema = (create) => ({
	type: "object",
	additionalProperties: false,
	required: create ? ["name", "type", "channel_ids"] : [],
	properties: {
		name: { type: "string", minLength: 1, maxLength: 100 },
		type: {
			enum: Object.keys(RULE_TYPES),
		},
		enabled: { type: "boolean" },
		params: { type: "object", maxProperties: 10 },
		channel_ids: { type: "array", maxItems: 20, items: { type: "integer", minimum: 1 } },
		repeat_minutes: { type: "integer", minimum: 0, maximum: 10080 },
		notify_resolved: { type: "boolean" },
	},
});

/**
 * GET /api/nginxions/notifications — channels (no secrets), rules, last deliveries, types
 */
router
	.route("/notifications")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalNotifications.get(res.locals.access)));

/**
 * POST /api/nginxions/notifications/channels — {name, type: email|webhook|telegram, enabled?, config}
 * PUT/DELETE /api/nginxions/notifications/channels/:channel_id; POST .../test — a test message now
 */
router
	.route("/notifications/channels")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(
			async (req, res) =>
				internalNotifications.createChannel(res.locals.access, await channelBody(req.body, true)),
			201,
		),
	);

router
	.route("/notifications/channels/:channel_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			await res.locals.access.can("notifications:manage");
			const channel = await db()("nginxions_notification_channel").where("id", req.params.channel_id).first();
			if (!channel) throw new errs.ItemNotFoundError(req.params.channel_id);
			return internalNotifications.updateChannel(
				res.locals.access,
				req.params.channel_id,
				await channelBody(req.body, false, channel.type),
			);
		}),
	)
	.delete(handle((req, res) => internalNotifications.deleteChannel(res.locals.access, req.params.channel_id)));

router
	.route("/notifications/channels/:channel_id/test")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(handle((req, res) => internalNotifications.testChannel(res.locals.access, req.params.channel_id)));

/**
 * POST /api/nginxions/notifications/rules — {name, type, params?, channel_ids, repeat_minutes?, notify_resolved?}
 * PUT/DELETE /api/nginxions/notifications/rules/:rule_id
 */
router
	.route("/notifications/rules")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(
			async (req, res) =>
				internalNotifications.createRule(res.locals.access, await validator(ruleSchema(true), req.body)),
			201,
		),
	);

router
	.route("/notifications/rules/:rule_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) =>
			internalNotifications.updateRule(
				res.locals.access,
				req.params.rule_id,
				await validator(ruleSchema(false), req.body),
			),
		),
	)
	.delete(handle((req, res) => internalNotifications.deleteRule(res.locals.access, req.params.rule_id)));

// A version check contacts GitHub only when requested. Changes apply to the whole deployment.
router
	.route("/system/release")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle(async (_, res) => {
			await assertGlobalAccess(res.locals.access, "settings:view");
			return releaseService.status();
		}),
	)
	.put(
		handle(async (req, res) => {
			const access = res.locals.access;
			await assertGlobalAccess(access, "settings:manage");
			const { enabled } = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["enabled"],
					properties: { enabled: { type: "boolean" } },
				},
				req.body,
			);
			if (!(await releaseService.status()).canAutoUpdate)
				throw new errs.ValidationError("Host updater unavailable");
			const result = await releaseService.setAutoUpdate(enabled);
			await internalAuditLog.add(access, {
				action: "updated",
				object_type: "setting",
				meta: { name: "release.auto_update", enabled },
			});
			return result;
		}),
	);

router
	.route("/system/release/install")
	.options((_, res) => res.sendStatus(204))
	.all(sensitiveLimiter, jwtdecode())
	.post(
		handle(async (req, res) => {
			const access = res.locals.access;
			await assertGlobalAccess(access, "settings:manage");
			const { tag } = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["tag"],
					properties: { tag: { type: "string", maxLength: 30 } },
				},
				req.body,
			);
			const result = await releaseService.install(tag);
			if (!result) throw new errs.ValidationError("Update unavailable or already pending");
			await internalAuditLog.add(access, {
				action: "updated",
				object_type: "setting",
				meta: { name: "release.install", tag },
			});
			return result;
		}),
	);

router
	.route("/system/release/check")
	.options((_, res) => res.sendStatus(204))
	.all(sensitiveLimiter, jwtdecode())
	.post(
		handle(async (_, res) => {
			await assertGlobalAccess(res.locals.access, "settings:view");
			return releaseService.check();
		}),
	);

/**
 * GET /api/nginxions/system/settings — env settings of NPMplus: value saved, value running
 * PUT /api/nginxions/system/settings — {values: [{env, value}], apply?}: apply restarts nginxions
 * POST /api/nginxions/system/settings/apply — restart nginxions with what was saved
 */
router
	.route("/system/settings")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalSystem.getSettings(res.locals.access)))
	.put(
		handle(async (req, res) =>
			internalSystem.setSettings(
				res.locals.access,
				await validator(
					{
						type: "object",
						additionalProperties: false,
						required: ["values"],
						properties: {
							values: {
								type: "array",
								maxItems: 50,
								items: {
									type: "object",
									additionalProperties: false,
									required: ["env", "value"],
									properties: {
										env: { type: "string", pattern: "^[A-Z0-9_]{1,64}$" },
										value: { type: ["boolean", "integer", "string"] },
									},
								},
							},
							apply: { type: "boolean" },
						},
					},
					req.body,
				),
			),
		),
	);

/**
 * GET    /api/nginxions/system/geoip — the GeoIP database in use
 * POST   /api/nginxions/system/geoip — body: an .mmdb file, used instead of the one of CrowdSec
 * DELETE /api/nginxions/system/geoip — back to the database of CrowdSec
 */
router
	.route("/system/geoip")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalGeoip.status(res.locals.access)))
	.post(
		express.raw({ type: () => true, limit: "200mb" }),
		handle(async (req, res) => {
			const result = await internalGeoip.upload(res.locals.access, rawBytes(req));
			// nginx tells the countries of the hosts with the same database
			await writeGeoConf();
			return result;
		}),
	)
	.delete(
		handle(async (_, res) => {
			const result = await internalGeoip.remove(res.locals.access);
			await writeGeoConf();
			return result;
		}),
	);

/**
 * GET /api/nginxions/geo — whether nginx can tell countries (Hosts → a host → Countries)
 */
router
	.route("/geo")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle(async () => ({ available: await geoAvailable() })));

/**
 * Migration from NPM / NPMplus / open-appsec-npm (nginxions/migration)
 * GET    /api/nginxions/system/migration         — state and analysis
 * POST   /api/nginxions/system/migration/upload  — body: .tar.gz / .tar of the old /data, or database.sqlite
 * POST   /api/nginxions/system/migration/connect — the MySQL/MariaDB/Postgres database of the old installation
 * POST   /api/nginxions/system/migration/apply   — starts the import
 * DELETE /api/nginxions/system/migration         — removes the work files
 */
router
	.route("/system/migration")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalMigration.status(res.locals.access)))
	.delete(handle((_, res) => internalMigration.discard(res.locals.access)));

router
	.route("/system/migration/upload")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	// streamed to disk, no body parser
	.post(handle((req, res) => internalMigration.upload(res.locals.access, req)));

router
	.route("/system/migration/connect")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(async (req, res) =>
			internalMigration.connect(
				res.locals.access,
				await validator(
					{
						type: "object",
						additionalProperties: false,
						required: ["engine", "host", "user", "database"],
						properties: {
							engine: { type: "string", enum: ["mysql", "mariadb", "postgres"] },
							host: { type: "string", minLength: 1, maxLength: 255 },
							port: { type: "integer", minimum: 1, maximum: 65535 },
							user: { type: "string", minLength: 1, maxLength: 255 },
							password: { type: "string", maxLength: 1024 },
							database: { type: "string", minLength: 1, maxLength: 255 },
						},
					},
					req.body,
				),
			),
		),
	);

router
	.route("/system/migration/apply")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(async (req, res) =>
			internalMigration.apply(
				res.locals.access,
				await validator(
					{
						type: "object",
						additionalProperties: false,
						properties: { history: { type: "boolean" }, custom_nginx: { type: "boolean" } },
					},
					req.body ?? {},
				),
			),
		),
	);

router
	.route("/system/settings/apply")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(handle((_, res) => internalSystem.apply(res.locals.access), 202));

// NginxionS: a disabled protection pack hides its API routes (the CLI/API module configuration switches them off).
const requireModule = (id) => async (_req, res, next) => {
	try {
		const config = await currentModuleConfig();
		if (config.packs[id]?.mode !== "off") return next();
		return res.status(404).json({ error: { code: 404, message: `Module "${id}" is disabled` } });
	} catch (err) {
		return next(err);
	}
};
router.use("/analytics", requireModule("analytics"));
router.use("/waf/files", requireModule("file-security"));
router.use("/waf", requireModule("l7-waf"));
router.use("/crowdsec", requireModule("crowdsec"));
router.use("/learning", requireModule("learning"));
router.use("/notifications", requireModule("notifications"));

/**
 * GET /api/nginxions/analytics?period=1h|24h|7d|30d&host=<domain> — KPI, timeline, top lists
 */
router
	.route("/analytics")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalAnalytics.get(res.locals.access, req.query)));

/**
 * GET /api/nginxions/analytics/traffic?tab=requests|visitors|performance|security|cache|origin&period=live|1h|24h|7d|30d
 *   &host,country,ip,method,browser,os,device,protocol,tls,cache,content_type,origin (comma-separated, exact)
 *   &referer,port&status=404,4xx&originStatus=502,5xx&path=<start>&q=<part of host, path, IP, agent, referer>
 *   &minMs,maxMs,minBytes,maxBytes&unknown=1 (hosts not in NginxionS)&mitigated=1|0 — one tab of Analytics
 */
router
	.route("/analytics/traffic")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle((req, res) => {
			res.set("Cache-Control", "private, no-store");
			return internalTraffic.get(res.locals.access, req.query);
		}),
	);

/**
 * GET /api/nginxions/analytics/requests?from,to (ISO, default the last 24 h)&limit (≤ 200)&before=<cursor>&<filters of
 *   /analytics/traffic> — the requests of the hosts, newest first
 */
router
	.route("/analytics/requests")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalTraffic.list(res.locals.access, req.query)));

const REQUEST_CSV_COLUMNS = [
	"time",
	"host",
	"known",
	"port",
	"ip",
	"country",
	"method",
	"path",
	"status",
	"bytes",
	"requestBytes",
	"durationMs",
	"upstreamAddr",
	"upstreamStatus",
	"upstreamMs",
	"cache",
	"protocol",
	"tls",
	"contentType",
	"refererHost",
	"userAgent",
	"browser",
	"os",
	"device",
	"client",
	"mitigated",
	"id",
];

/**
 * GET /api/nginxions/analytics/requests/export?format=csv|json&<filters of /analytics/requests> — up to 100 000 requests
 */
router
	.route("/analytics/requests/export")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(async (req, res, next) => {
		try {
			const { rows, capped } = await internalTraffic.export(res.locals.access, req.query);
			const name = `nginxions-requests-${new Date().toISOString().slice(0, 19).replaceAll(":", "-")}`;
			res.set("X-NginxionS-Export-Capped", String(capped));
			if (req.query.format === "json") {
				res.set("Content-Disposition", `attachment; filename="${name}.json"`);
				res.type("application/json").send(JSON.stringify(rows, null, 2));
				return;
			}
			const lines = [
				REQUEST_CSV_COLUMNS.join(","),
				...rows.map((r) => REQUEST_CSV_COLUMNS.map((c) => csvCell(r[c])).join(",")),
			];
			res.set("Content-Disposition", `attachment; filename="${name}.csv"`);
			res.type("text/csv").send(`\ufeff${lines.join("\r\n")}\r\n`);
		} catch (err) {
			debug(logger, `${req.method.toUpperCase()} ${req.originalUrl}: ${err}`);
			next(err);
		}
	});

/**
 * GET /api/nginxions/analytics/hosts — attacks per host and hour of the last 24 h
 */
router
	.route("/analytics/hosts")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalAnalytics.hosts(res.locals.access)));

/**
 * GET /api/nginxions/events — security events of the agent, newest first. Filters: from, to (ISO, default
 * the last 24 h), kind=agents (open-appsec with its notices and CrowdSec, default)|security|crowdsec|mtls|system|all, agent
 * (open-appsec, crowdsec, mtls), important=true, host, ip, action, severity, type
 * (comma-separated), min_score, max_score, q (text); limit (≤ 500), before (cursor: next of a page)
 */
router
	.route("/events")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalEvents.list(res.locals.access, req.query)));

const CSV_COLUMNS = [
	"time",
	"severity",
	"action",
	"incident_type",
	"source_ip",
	"source_country",
	"host",
	"method",
	"uri",
	"query",
	"response_code",
	"location",
	"parameter",
	"sample",
	"indicators",
	"score",
	"rule",
	"name",
	"kind",
	"id",
];

const csvCell = (value) => {
	if (value === null || value === undefined) return "";
	let s = String(value);
	// a cell starting with = + - @ would be a formula in a spreadsheet
	if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
	return /[",\n\r]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
};

/**
 * GET /api/nginxions/events/export?format=csv|json&<filters of /events> — up to 100 000 events
 */
router
	.route("/events/export")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(async (req, res, next) => {
		try {
			const { rows, capped } = await internalEvents.export(res.locals.access, req.query);
			const name = `nginxions-events-${new Date().toISOString().slice(0, 19).replaceAll(":", "-")}`;
			res.set("X-NginxionS-Export-Capped", String(capped));
			if (req.query.format === "json") {
				res.set("Content-Disposition", `attachment; filename="${name}.json"`);
				res.type("application/json").send(JSON.stringify(rows, null, 2));
				return;
			}
			const lines = [CSV_COLUMNS.join(","), ...rows.map((r) => CSV_COLUMNS.map((c) => csvCell(r[c])).join(","))];
			res.set("Content-Disposition", `attachment; filename="${name}.csv"`);
			res.type("text/csv").send(`\ufeff${lines.join("\r\n")}\r\n`);
		} catch (err) {
			debug(logger, `${req.method.toUpperCase()} ${req.originalUrl}: ${err}`);
			next(err);
		}
	});

router.get(
	"/response-pages",
	panelLimiter,
	jwtdecode(),
	handle(async (_, res) => {
		await assertGlobalAccess(res.locals.access, "settings:view");
		return pageIds;
	}),
);
router
	.route("/response-pages/:page")
	.all(panelLimiter, jwtdecode())
	.get(
		handle(async (req, res) => {
			await assertGlobalAccess(res.locals.access, "settings:view");
			return readPage(req.params.page);
		}),
	)
	.put(
		handle(async (req, res) => {
			const access = res.locals.access;
			await assertGlobalAccess(access, "settings:manage");
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["html"],
					properties: { html: { type: ["string", "null"], minLength: 1, maxLength: 24000 } },
				},
				req.body,
			);
			const result = await savePage(req.params.page, data.html);
			await internalAuditLog.add(access, {
				action: "updated",
				object_type: "setting",
				meta: { name: "response-page", page: req.params.page },
			});
			return result;
		}),
	);

const blockPageSchema = {
	type: "object",
	additionalProperties: false,
	required: ["enabled", "title", "text", "contact", "details", "accent"],
	properties: {
		enabled: { type: "boolean" },
		title: { type: "string", maxLength: 200 },
		text: { type: "string", maxLength: 2000 },
		contact: { type: "string", maxLength: 500 },
		details: { type: "boolean" },
		accent: { type: "string", pattern: "^#[0-9a-fA-F]{6}$" },
		language: { type: "string", enum: ["en", "ru"] },
	},
};

/**
 * GET  /api/nginxions/block-page — settings of the block page and its HTML
 * PUT  /api/nginxions/block-page — {enabled, title, text, contact, details, accent}
 * POST /api/nginxions/block-page/preview — the HTML of settings not saved
 */
router
	.route("/block-page")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalBlockPage.get(res.locals.access)))
	.put(
		handle(async (req, res) =>
			internalBlockPage.set(res.locals.access, await validator(blockPageSchema, req.body)),
		),
	);

/**
 * GET /api/nginxions/block-page/code — the settings as YAML
 * PUT /api/nginxions/block-page/code — {content, dry_run?}: checked, or saved
 */
router
	.route("/block-page/code")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalBlockPage.getCode(res.locals.access)))
	.put(
		handle(async (req, res) =>
			internalBlockPage.setCode(
				res.locals.access,
				await validator(
					{
						type: "object",
						additionalProperties: false,
						required: ["content"],
						properties: { content: { type: "string", maxLength: 65536 }, dry_run: { type: "boolean" } },
					},
					req.body,
				),
				(doc) => validator(blockPageSchema, doc),
			),
		),
	);

router
	.route("/block-page/preview")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(async (req, res) =>
			internalBlockPage.preview(res.locals.access, await validator(blockPageSchema, req.body)),
		),
	);

/**
 * GET /api/nginxions/certificates — all certificates of the system: TLS of the hosts, CAs and issued certificates of
 * the PKI, certificate files on disk no record describes. Filters: source, status, kind (comma-separated),
 * used=yes|no, q; sort=expires|-expires|name|-created; limit (≤ 200), offset
 */
/**
 * GET /api/nginxions/acme/last-log — the full log of the last failed ACME request (certbot output and debug log,
 * secrets masked): {log, time} or {log: null}
 */
router
	.route("/acme/last-log")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle(async (_, res) => {
			await res.locals.access.can("certificates:list");
			return lastFailureLog() ?? { log: null };
		}),
	);

/**
 * ACME servers (Settings -> ACME; nginxions/acme/servers.js). GET: the servers (secrets masked), the presets and the
 * clients — for everyone who can see certificates (the certificate form chooses one). POST, PUT /:id, DELETE /:id,
 * POST /:id/default: settings:manage.
 */
const acmeServerSchema = {
	type: "object",
	additionalProperties: false,
	properties: {
		name: { type: "string", maxLength: 100 },
		preset: { type: "string", maxLength: 40 },
		directory: { type: "string", maxLength: 500 },
		client: { type: "string", enum: ["certbot", "lego"] },
		email: { type: "string", maxLength: 255 },
		eab_kid: { type: "string", maxLength: 512 },
		eab_hmac_key: { type: "string", maxLength: 512 },
		profile: { type: "string", maxLength: 40 },
		tls_verify: { type: "boolean" },
		is_default: { type: "boolean" },
	},
};

const acmeServerAudit = async (access, action, server) =>
	internalAuditLog
		.add(access, {
			action,
			object_type: "acme-server",
			object_id: server.id,
			meta: { name: server.name, directory: server.directory, client: server.client },
		})
		.catch(() => {});

router
	.route("/acme/servers")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle(async (_, res) => {
			await res.locals.access.can("certificates:list");
			return acmeServers.list();
		}),
	)
	.post(
		handle(async (req, res) => {
			await res.locals.access.can("settings:update");
			const server = await acmeServers.create(await validator(acmeServerSchema, req.body));
			await acmeServerAudit(res.locals.access, "created", server);
			return server;
		}),
	);

router
	.route("/acme/servers/:server_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			await res.locals.access.can("settings:update");
			const server = await acmeServers.update(req.params.server_id, await validator(acmeServerSchema, req.body));
			await acmeServerAudit(res.locals.access, "updated", server);
			return server;
		}),
	)
	.delete(
		handle(async (req, res) => {
			await res.locals.access.can("settings:update");
			const server = await acmeServers.get(req.params.server_id);
			const result = await acmeServers.remove(req.params.server_id);
			if (server) await acmeServerAudit(res.locals.access, "deleted", server);
			return result;
		}),
	);

router
	.route("/acme/servers/:server_id/default")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(async (req, res) => {
			await res.locals.access.can("settings:update");
			const server = await acmeServers.setDefault(req.params.server_id);
			await acmeServerAudit(res.locals.access, "updated", server);
			return server;
		}),
	);

/**
 * GET /api/nginxions/acme/lego/dns-providers — the codes of the DNS providers of lego;
 * GET /api/nginxions/acme/lego/dns-providers/:code — its variables (`lego dnshelp -c <code>`)
 */
router
	.route("/acme/lego/dns-providers")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle(async (_, res) => {
			await res.locals.access.can("certificates:list");
			return { items: await dnsProviders() };
		}),
	);

router
	.route("/acme/lego/dns-providers/:code")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle(async (req, res) => {
			await res.locals.access.can("certificates:list");
			return { code: req.params.code, help: await dnsProviderHelp(req.params.code) };
		}),
	);

/**
 * POST /api/nginxions/acme/csr/check — {csr, key}: names, key type and subject of your own CSR
 * POST /api/nginxions/acme/csr — {csr, key, meta: {dns_challenge?, dns_provider?, dns_provider_credentials?,
 *   propagation_seconds?}}: an ACME certificate for the CSR (nginxions/acme-csr.js)
 */
const csrSchema = {
	type: "object",
	additionalProperties: false,
	required: ["csr", "key"],
	properties: {
		csr: { type: "string", minLength: 1, maxLength: 65536 },
		key: { type: "string", minLength: 1, maxLength: 65536 },
		meta: {
			type: "object",
			additionalProperties: false,
			properties: {
				acme_server_id: { type: "integer", minimum: 1 },
				dns_challenge: { type: "boolean" },
				dns_provider: { type: "string", maxLength: 100 },
				dns_provider_credentials: { type: "string", maxLength: 65536 },
				propagation_seconds: { type: ["integer", "null"], minimum: 0, maximum: 7200 },
			},
		},
	},
};

router
	.route("/acme/csr/check")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(async (req, res) => {
			await res.locals.access.can("certificates:create");
			return internalAcmeCsr.check(res.locals.access, await validator(csrSchema, req.body));
		}),
	);

router
	.route("/acme/csr")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(async (req, res) => {
			await res.locals.access.can("certificates:create");
			return internalAcmeCsr.create(res.locals.access, await validator(csrSchema, req.body));
		}),
	);

router
	.route("/certificates")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((req, res) => internalCertificates.list(res.locals.access, req.query)));

/**
 * GET /api/nginxions/certificates/terms — the TLS certificates of the hosts: {<id>: {not_before, not_after,
 * lifetime_days, auto_renew, renew_from, attention_from}}; attention_from follows the term (nginxions/cert-terms.js)
 */
router
	.route("/certificates/terms")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle(async (_, res) => {
			await res.locals.access.can("certificates:list");
			return certificateTerms();
		}),
	);

/**
 * GET /api/nginxions/audit — a page of the audit log, newest first. Filters: period=24h|7d|30d|90d or from/to (ISO),
 * action, object, user (comma-separated), q (text); limit (≤ 200), offset
 */
router
	.route("/audit")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((req, res) => internalAudit.list(res.locals.access, req.query)));

const AUDIT_CSV_COLUMNS = ["created_on", "user", "action", "object_type", "object_id", "meta", "id"];

/**
 * GET /api/nginxions/audit/export?format=csv|json&<filters of /audit> — up to 100 000 entries
 */
router
	.route("/audit/export")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(async (req, res, next) => {
		try {
			const { rows, capped } = await internalAudit.export(res.locals.access, req.query);
			const name = `nginxions-audit-${new Date().toISOString().slice(0, 19).replaceAll(":", "-")}`;
			res.set("X-NginxionS-Export-Capped", String(capped));
			if (req.query.format === "json") {
				res.set("Content-Disposition", `attachment; filename="${name}.json"`);
				res.type("application/json").send(JSON.stringify(rows, null, 2));
				return;
			}
			const cell = (r, c) => (c === "user" ? r.user?.email : c === "meta" ? JSON.stringify(r.meta ?? {}) : r[c]);
			const lines = [
				AUDIT_CSV_COLUMNS.join(","),
				...rows.map((r) => AUDIT_CSV_COLUMNS.map((c) => csvCell(cell(r, c))).join(",")),
			];
			res.set("Content-Disposition", `attachment; filename="${name}.csv"`);
			res.type("text/csv").send(`\ufeff${lines.join("\r\n")}\r\n`);
		} catch (err) {
			debug(logger, `${req.method.toUpperCase()} ${req.originalUrl}: ${err}`);
			next(err);
		}
	});

/**
 * GET /api/nginxions/events/settings — retention, storage, state of the ingest
 * PUT /api/nginxions/events/settings — {days, aggregate_days, request_days}
 */
router
	.route("/events/settings")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalEvents.getSettings(res.locals.access)))
	.put(
		handle(async (req, res) =>
			internalEvents.setSettings(
				res.locals.access,
				await validator(
					{
						type: "object",
						additionalProperties: false,
						required: ["days", "aggregate_days"],
						properties: {
							days: { type: "integer", minimum: 1, maximum: 365 },
							aggregate_days: { type: "integer", minimum: 1, maximum: 1830 },
							request_days: { type: "integer", minimum: 1, maximum: 90 },
						},
					},
					req.body,
				),
			),
		),
	);

/**
 * GET /api/nginxions/events/:event_id?time=<ISO> — one event with its raw JSON
 */
router
	.route("/events/:event_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalEvents.get(res.locals.access, req.params.event_id, req.query.time)));

/**
 * WAF → Policy (ADR-0008)
 * GET  /api/nginxions/waf/policy/objects — objects, default policy, templates, state of the file
 * POST /api/nginxions/waf/policy/objects — {kind, name, description?, spec}
 */
router
	.route("/waf/policy/objects")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalWafObjects.get(res.locals.access)))
	.post(
		handle(
			async (req, res) => internalWafObjects.create(res.locals.access, await validator(wafObject, req.body)),
			201,
		),
	);

/**
 * PUT    /api/nginxions/waf/policy/objects/:object_id — {kind, name, description?, spec}
 * DELETE /api/nginxions/waf/policy/objects/:object_id
 */
router
	.route("/waf/policy/objects/:object_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		handle(async (req, res) =>
			internalWafObjects.update(res.locals.access, req.params.object_id, await validator(wafObject, req.body)),
		),
	)
	.delete(handle((req, res) => internalWafObjects.delete(res.locals.access, req.params.object_id)));

/**
 * File Security: ClamAV (waf/files.js)
 * GET /api/nginxions/waf/files — clamd, the hosts that check uploads, uploaded signatures, settings
 * PUT /api/nginxions/waf/files — {online_updates}: freshclam (needs the internet) on or off
 * PUT /api/nginxions/waf/files/signatures/:name — body: a signature database of ClamAV (main.cvd, daily.cld...)
 */
router
	.route("/waf/files")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_req, res) => internalWafFiles.status(res.locals.access)))
	.put(handle((req, res) => internalWafFiles.setSettings(res.locals.access, req.body)));

router
	.route("/waf/files/signatures/:name")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		express.raw({ type: () => true, limit: MAX_SIGNATURE_BYTES }),
		handle((req, res) =>
			internalWafFiles.uploadSignatures(res.locals.access, String(req.params.name), rawBytes(req)),
		),
	);

/**
 * OpenAPI files of schemaValidation (waf/schemas.js)
 * GET    /api/nginxions/waf/policy/schemas — the files, with the practices that name them
 * PUT    /api/nginxions/waf/policy/schemas/:name — body: the file (YAML or JSON, up to 5 MB)
 * GET    /api/nginxions/waf/policy/schemas/:name — the file
 * DELETE /api/nginxions/waf/policy/schemas/:name — a file no practice names
 */
router
	.route("/waf/policy/schemas")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_req, res) => internalWafSchemas.list(res.locals.access)));

router
	.route("/waf/policy/schemas/:name")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		express.raw({ type: () => true, limit: "6mb" }),
		handle((req, res) => internalWafSchemas.upload(res.locals.access, String(req.params.name), rawBytes(req))),
	)
	.get(async (req, res, next) => {
		try {
			const name = String(req.params.name);
			const content = await internalWafSchemas.download(res.locals.access, name);
			res.set("Content-Type", name.endsWith(".json") ? "application/json" : "application/yaml");
			res.set("Content-Disposition", `attachment; filename="${name}"`);
			// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- a download (attachment) of a stored OpenAPI file as JSON or YAML, never HTML; the name passed checkName (no quote, slash or "..")
			res.send(content);
		} catch (err) {
			next(err);
		}
	})
	.delete(handle((req, res) => internalWafSchemas.remove(res.locals.access, String(req.params.name))));

/**
 * PUT /api/nginxions/waf/policy/default — {mode, threatPreventionPractices?: [id], ..., customResponse?: id}
 */
router
	.route("/waf/policy/default")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		handle(async (req, res) =>
			internalWafObjects.setPolicy(res.locals.access, await validator(wafDefaultPolicy, req.body)),
		),
	);

/**
 * POST /api/nginxions/waf/policy/preview — one change, nothing saved: validation, diff of local_policy.yaml,
 * format and warnings. {object, id?} | {delete: id} | {policy} | {host: {id, objects}}
 */
router
	.route("/waf/policy/preview")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const change = await validator(
				{
					type: "object",
					additionalProperties: false,
					minProperties: 1,
					properties: {
						object: wafObject,
						id: { type: "integer", minimum: 1 },
						delete: { type: "integer", minimum: 1 },
						policy: wafDefaultPolicy,
						host: {
							type: "object",
							additionalProperties: false,
							required: ["id", "objects"],
							properties: { id: { type: "integer", minimum: 1 }, objects: wafHostObjects },
						},
						// the period of the dry run on recent events
						simulate: { type: "string", enum: ["1h", "24h", "7d"] },
					},
				},
				req.body,
			);
			return internalWafObjects.preview(res.locals.access, change);
		}),
	);

/**
 * GET  /api/nginxions/waf/policy/versions
 * POST /api/nginxions/waf/policy/versions/:version_id/rollback
 */
router
	.route("/waf/policy/versions")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalWafObjects.versions(res.locals.access)));

router
	.route("/waf/policy/versions/:version_id/rollback")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((req, res) => internalWafObjects.rollback(res.locals.access, req.params.version_id)));

/**
 * GET  /api/nginxions/waf/policy/export?format=v1beta2|v1beta1[&section=<v1beta2 section>] — YAML of the objects and the
 *   default policy, or of the objects of one kind
 * POST /api/nginxions/waf/policy/import?dry_run=true — {content}: objects and default policy of a local_policy.yaml
 */
router
	.route("/waf/policy/export")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(async (req, res, next) => {
		try {
			const format = req.query.format === "v1beta1" ? "v1beta1" : "v1beta2";
			// a section is a word (practices, exceptions, ...): it also names the downloaded file
			const section =
				typeof req.query.section === "string" && /^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(req.query.section)
					? req.query.section
					: null;
			const content = await internalWafObjects.export(res.locals.access, format, section);
			res.attachment(`nginxions-waf-policy-${section ?? format}.yaml`);
			res.type("application/yaml").send(content);
		} catch (err) {
			debug(logger, `${req.method.toUpperCase()} ${req.originalUrl}: ${err}`);
			next(err);
		}
	});

router
	.route("/waf/policy/import")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["content"],
					properties: { content: { type: "string", maxLength: 1048576 } },
				},
				req.body,
			);
			return internalWafObjects.import(res.locals.access, data.content, req.query.dry_run === "true");
		}),
	);

/**
 * GET /api/nginxions/waf/policy/custom — expert YAML fragment in force, its versions
 * PUT /api/nginxions/waf/policy/custom — {content, comment?}: new version, applied at once
 */
const customPolicy = {
	type: "object",
	additionalProperties: false,
	required: ["content"],
	properties: {
		content: { type: "string", maxLength: 262144 },
		comment: { type: "string", maxLength: 255 },
	},
};

router
	.route("/waf/policy/custom")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalWafExpert.get(res.locals.access)))
	.put(
		handle(async (req, res) => internalWafExpert.save(res.locals.access, await validator(customPolicy, req.body))),
	);

/**
 * POST /api/nginxions/waf/policy/custom/check — {content}: validation and diff against the file in force
 */
router
	.route("/waf/policy/custom/check")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(customPolicy, req.body);
			return internalWafExpert.check(res.locals.access, data.content);
		}),
	);

/**
 * POST /api/nginxions/waf/policy/custom/:version_id/rollback
 */
router
	.route("/waf/policy/custom/:version_id/rollback")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((req, res) => internalWafExpert.rollback(res.locals.access, req.params.version_id)));

/**
 * POST /api/nginxions/nginx/regenerate
 */
router
	.route("/nginx/regenerate")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(handle((_, res) => internalServices.regenerate(res.locals.access)));

/**
 * GET /api/nginxions/diagnostics — zip archive
 */
router
	.route("/diagnostics")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(async (req, res, next) => {
		try {
			await res.locals.access.can("services:manage");
			res.attachment(`nginxions-diagnostics-${new Date().toISOString().replace(/[:.]/g, "-")}.zip`);
			await internalServices.diagnostics(res.locals.access, res);
		} catch (err) {
			debug(logger, `${req.method.toUpperCase()} ${req.originalUrl}: ${err}`);
			if (res.headersSent) {
				res.destroy(err);
			} else {
				next(err);
			}
		}
	});

// ---------------------------------------------------------------------------------------------
// PKI and mTLS (phase 6)

router.param("host_type", (_req, res, next, value) => {
	if (!["proxy_host", "stream"].includes(value)) {
		return res.status(400).send({ error: { code: 400, message: "host_type: proxy_host or stream" } });
	}
	next();
});

/** a file as JSON (the GUI saves it): {filename, content_type, data_base64} */
const fileJson = ({ filename, type, data }) => ({
	filename,
	content_type: type,
	data_base64: Buffer.from(data).toString("base64"),
});

const subjectSchema = {
	type: "object",
	additionalProperties: false,
	properties: Object.fromEntries(
		["common_name", "organization", "organizational_unit", "country", "state", "locality", "email"].map((k) => [
			k,
			{ type: "string", maxLength: 128 },
		]),
	),
};

const sansSchema = {
	type: "object",
	additionalProperties: false,
	properties: Object.fromEntries(
		["dns", "ip", "email"].map((k) => [
			k,
			{ type: "array", maxItems: 100, items: { type: "string", maxLength: 253 } },
		]),
	),
};

const p12Properties = {
	password: { type: "string", maxLength: 128 },
	compatible: { type: "boolean" },
};

/**
 * GET /api/nginxions/pki — CAs, certificates, settings; hosts of CAs (mTLS) and of server certificates;
 *   protected: hosts with mTLS on; access of a certificate: the hosts it opens
 */
router
	.route("/pki")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle(async (_, res) => {
			const overview = await internalPki.overview(res.locals.access);
			const used = await mtlsUsage();
			for (const ca of overview.cas) ca.hosts = used.cas[ca.id] || [];
			const hosts = await protectedHosts();
			for (const cert of overview.certificates) {
				cert.hosts = cert.certificate_id ? used.certificates[cert.certificate_id] || [] : [];
				cert.access =
					cert.profile === "client"
						? hosts
								.filter((h) => h.accepts.includes(cert.ca_id))
								.map((h) => ({ host_type: h.host_type, host_id: h.host_id, name: h.name }))
						: [];
			}
			overview.protected = hosts.map(({ accepts, ...h }) => h);
			return overview;
		}),
	);

/**
 * PUT /api/nginxions/pki/settings — {public_url, crl_days, client_days, server_days, key_type, p12_compatible, templates}
 */
router
	.route("/pki/settings")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: [
						"public_url",
						"crl_days",
						"client_days",
						"server_days",
						"key_type",
						"p12_compatible",
						"templates",
					],
					properties: {
						public_url: { type: "string", maxLength: 255 },
						crl_days: { type: "integer" },
						client_days: { type: "integer" },
						server_days: { type: "integer" },
						key_type: { type: "string" },
						p12_compatible: { type: "boolean" },
						templates: {
							type: "array",
							maxItems: 100,
							items: {
								type: "object",
								additionalProperties: false,
								required: ["id", "name", "profile", "ca_id", "days", "key_type"],
								properties: {
									id: { type: "string" },
									name: { type: "string" },
									profile: { type: "string" },
									ca_id: { anyOf: [{ type: "integer" }, { type: "null" }] },
									days: { type: "integer" },
									key_type: { type: "string" },
									subject: subjectSchema,
								},
							},
						},
					},
				},
				req.body,
			);
			return internalPki.setSettings(res.locals.access, data);
		}),
	);

/**
 * POST /api/nginxions/pki/cas — new CA: {kind: root|intermediate, name, parent_id?, subject, key_type?, days?}
 */
router
	.route("/pki/cas")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["kind", "name", "subject"],
					properties: {
						kind: { type: "string", enum: ["root", "intermediate"] },
						name: { type: "string", maxLength: 100 },
						parent_id: { type: "integer" },
						subject: subjectSchema,
						key_type: { type: "string" },
						days: { type: "integer" },
					},
				},
				req.body,
			);
			return internalPki.createCa(res.locals.access, data);
		}, 201),
	);

/**
 * POST /api/nginxions/pki/cas/import — {kind: root|external, name, cert_pem, key_pem?, key_password?, crl_pem?}
 */
router
	.route("/pki/cas/import")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["kind", "name", "cert_pem"],
					properties: {
						kind: { type: "string", enum: ["root", "external"] },
						name: { type: "string", maxLength: 100 },
						cert_pem: { type: "string", maxLength: 1000000 },
						key_pem: { type: "string", maxLength: 100000 },
						key_password: { type: "string", maxLength: 1024 },
						crl_pem: { type: "string", maxLength: 10000000 },
					},
				},
				req.body,
			);
			return internalPki.importCa(res.locals.access, data);
		}, 201),
	);

/**
 * GET    /api/nginxions/pki/cas/:ca_id
 * PUT    /api/nginxions/pki/cas/:ca_id — {name?, crl_pem? (external CAs)}
 * DELETE /api/nginxions/pki/cas/:ca_id[?cascade=true[&disable_hosts=true]] — with cascade: its intermediate CAs and
 *   certificates too; with disable_hosts, mTLS goes off on hosts that trust only them
 */
router
	.route("/pki/cas/:ca_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalPki.getCa(res.locals.access, req.params.ca_id)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					properties: {
						name: { type: "string", maxLength: 100 },
						crl_pem: { type: "string", maxLength: 10000000 },
					},
				},
				req.body,
			);
			return internalPki.updateCa(res.locals.access, req.params.ca_id, data);
		}),
	)
	.delete(
		handle((req, res) =>
			internalPki.deleteCa(res.locals.access, req.params.ca_id, mtlsUsedBy, {
				cascade: req.query.cascade === "true",
				disableHosts: req.query.disable_hosts === "true",
				detach: detachCas,
			}),
		),
	);

/**
 * POST /api/nginxions/pki/cas/:ca_id/export — {format: cert|chain|crl|key, password? (key)}
 */
router
	.route("/pki/cas/:ca_id/export")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["format"],
					properties: { format: { type: "string" }, password: { type: "string", maxLength: 128 } },
				},
				req.body,
			);
			return fileJson(
				await internalPki.exportCa(res.locals.access, req.params.ca_id, data.format, data.password),
			);
		}),
	);

/**
 * POST /api/nginxions/pki/cas/:ca_id/revoke — {reason}: an intermediate CA and every certificate it issued
 */
router
	.route("/pki/cas/:ca_id/revoke")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					properties: { reason: { type: "string" } },
				},
				req.body,
			);
			return internalPki.revokeCa(res.locals.access, req.params.ca_id, data.reason || "unspecified");
		}),
	);

const issueProperties = {
	ca_id: { type: "integer" },
	profile: { type: "string", enum: ["client", "server"] },
	subject: subjectSchema,
	sans: sansSchema,
	days: { type: "integer" },
	key_type: { type: "string" },
	csr_pem: { type: "string", maxLength: 100000 },
	template: { type: "string", maxLength: 100 },
	notes: { type: "string", maxLength: 500 },
	store_key: { type: "boolean" },
	include_key_pem: { type: "boolean" },
	link_hours: { type: "integer" },
	install: { type: "boolean" },
	// short-lived certificates renewed by NginxionS: validity in hours, "link" (people) or "token" (services)
	hours: { type: "integer" },
	auto_renew: { type: "string", enum: ["", "link", "token"] },
	// ca_id is a root: a CA of its own is made under it for this certificate (one per person)
	own_ca: { type: "boolean" },
	...p12Properties,
};

/**
 * POST /api/nginxions/pki/certs — issue: {ca_id, profile, subject | csr_pem, sans?, days?, key_type?, template?,
 *   notes?, store_key?, password?, compatible?, include_key_pem?, link_hours?, install?, hours?, auto_renew?}
 *   → {certificate, files: {cert_pem, chain_pem, p12_base64?, password?, key_pem?}, link?, renew_token?}
 */
router
	.route("/pki/certs")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["ca_id", "profile"],
					properties: issueProperties,
				},
				req.body,
			);
			return internalPki.issue(res.locals.access, data);
		}, 201),
	);

/**
 * POST /api/nginxions/pki/certs/revoke — {ids, reason}
 */
router
	.route("/pki/certs/revoke")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["ids", "reason"],
					properties: {
						ids: { type: "array", minItems: 1, maxItems: 1000, items: { type: "integer", minimum: 1 } },
						reason: { type: "string" },
					},
				},
				req.body,
			);
			return internalPki.revoke(res.locals.access, data.ids, data.reason);
		}),
	);

/**
 * POST /api/nginxions/pki/certs/delete — {ids}: still valid ones are revoked, then hidden
 */
router
	.route("/pki/certs/delete")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["ids"],
					properties: {
						ids: { type: "array", minItems: 1, maxItems: 1000, items: { type: "integer", minimum: 1 } },
					},
				},
				req.body,
			);
			return internalPki.deleteCerts(res.locals.access, data.ids);
		}),
	);

/**
 * PUT /api/nginxions/pki/certs/:cert_id — {notes}
 */
router
	.route("/pki/certs/:cert_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["notes"],
					properties: { notes: { type: "string", maxLength: 500 } },
				},
				req.body,
			);
			return internalPki.updateCert(res.locals.access, Number(req.params.cert_id), data);
		}),
	);

/**
 * POST /api/nginxions/pki/certs/:cert_id/renew — {days?, key_type?, csr_pem?, revoke_old?, password?, ...}
 */
router
	.route("/pki/certs/:cert_id/renew")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					properties: {
						days: issueProperties.days,
						key_type: issueProperties.key_type,
						csr_pem: issueProperties.csr_pem,
						store_key: issueProperties.store_key,
						include_key_pem: issueProperties.include_key_pem,
						link_hours: issueProperties.link_hours,
						revoke_old: { type: "boolean" },
						...p12Properties,
					},
				},
				req.body,
			);
			return internalPki.renew(res.locals.access, req.params.cert_id, data);
		}, 201),
	);

/**
 * POST /api/nginxions/pki/certs/:cert_id/download — {format: cert|chain|key|p12, password?, compatible?}
 */
router
	.route("/pki/certs/:cert_id/download")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["format"],
					properties: { format: { type: "string" }, ...p12Properties },
				},
				req.body,
			);
			return fileJson(await internalPki.download(res.locals.access, req.params.cert_id, data.format, data));
		}),
	);

/**
 * GET  /api/nginxions/pki/certs/:cert_id/links — one-time links of a certificate
 * POST /api/nginxions/pki/certs/:cert_id/links — {hours, password?, compatible?} (kept key)
 */
router
	.route("/pki/certs/:cert_id/links")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalPki.links(res.locals.access, req.params.cert_id)))
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["hours"],
					properties: { hours: { type: "integer" }, ...p12Properties },
				},
				req.body,
			);
			return internalPki.createLink(res.locals.access, req.params.cert_id, data);
		}, 201),
	);

/**
 * DELETE /api/nginxions/pki/links/:link_id
 */
router
	.route("/pki/links/:link_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.delete(handle((req, res) => internalPki.deleteLink(res.locals.access, req.params.link_id)));

/**
 * GET /api/nginxions/pki/public/crl/:ca_id.crl — CRL (DER), without login: the distribution point of
 * certificates
 */
router.get("/pki/public/crl/:file", async (req, res, next) => {
	try {
		const match = /^([1-9][0-9]{0,9})\.crl$/.exec(req.params.file);
		if (match && !validId(match[1])) return res.status(404).send({ error: { code: 404, message: "No such CRL" } });
		const der = match ? await internalPki.publicCrl(Number.parseInt(match[1], 10)) : null;
		if (!der) return res.status(404).send({ error: { code: 404, message: "No such CRL" } });
		res.set("Content-Type", "application/pkix-crl");
		res.set("Cache-Control", "max-age=300");
		res.send(der);
	} catch (err) {
		next(err);
	}
});

/**
 * POST /api/nginxions/pki/public/ocsp/:ca_id — OCSP request (DER) → response, without login
 * GET  /api/nginxions/pki/public/ocsp/:ca_id/:request — the request in base64 (RFC 6960, appendix A)
 * ca_id "auto": the CA named by the request, answers valid for a minute (nginx, mTLS with revocation by OCSP)
 */
const ocspAnswer = async (res, caId, der) => {
	const id = validId(caId) ? Number.parseInt(caId, 10) : 0;
	const answer = !der
		? null
		: caId === "auto"
			? await internalPki.ocspAuto(der)
			: id
				? await internalPki.ocsp(id, der)
				: null;
	if (!answer) return res.status(404).send({ error: { code: 404, message: "No such OCSP responder" } });
	res.set("Content-Type", "application/ocsp-response");
	res.set("Cache-Control", "max-age=60");
	res.send(answer);
};
router.post("/pki/public/ocsp/:ca", express.raw({ type: () => true, limit: "16kb" }), async (req, res, next) => {
	try {
		await ocspAnswer(res, req.params.ca, rawBytes(req));
	} catch (err) {
		next(err);
	}
});
router.get("/pki/public/ocsp/:ca/:request", async (req, res, next) => {
	try {
		const b64 = decodeURIComponent(req.params.request).replace(/-/g, "+").replace(/_/g, "/");
		await ocspAnswer(res, req.params.ca, /^[A-Za-z0-9+/=]{1,22000}$/.test(b64) ? Buffer.from(b64, "base64") : null);
	} catch (err) {
		next(err);
	}
});

/**
 * POST /api/nginxions/pki/public/renew — without login: a service renews its short-lived certificate.
 *   Authorization: Bearer <renewal token>; {csr_pem?} → {cert_pem, chain_pem, key_pem?, not_after, renew_token}
 */
router.post("/pki/public/renew", express.json({ limit: "64kb" }), async (req, res, next) => {
	try {
		const token = /^Bearer\s+(\S+)$/i.exec(req.get("authorization") || "")?.[1];
		const csr = typeof req.body?.csr_pem === "string" ? req.body.csr_pem : undefined;
		const answer = await internalPki.renewByToken(token, { csr_pem: csr });
		res.set("Cache-Control", "no-store");
		if (!answer) {
			return res.status(401).send({ error: { code: 401, message: "Unknown, used or expired renewal token" } });
		}
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});

/**
 * GET /api/nginxions/pki/public/download/:token — one-time link, without login
 */
router.get("/pki/public/download/:token", async (req, res, next) => {
	try {
		const file = await internalPki.takeLink(req.params.token);
		res.set("Cache-Control", "no-store");
		if (!file) {
			return res.status(410).send({ error: { code: 410, message: "The link was used or has expired" } });
		}
		res.set("Content-Type", "application/x-pkcs12");
		res.attachment(file.filename);
		res.send(file.data);
	} catch (err) {
		next(err);
	}
});

/**
 * GET /api/nginxions/mtls — mTLS of hosts and streams: {proxy_host: {<id>: {...}}, stream: {...}}
 */
router
	.route("/mtls")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalMtls.list(res.locals.access)));

/**
 * GET /api/nginxions/mtls/:host_type/:host_id
 * PUT /api/nginxions/mtls/:host_type/:host_id — {enabled, ca_ids, mode, depth, send_ca_names, rules, required_paths, headers,
 *   revocation: crl|ocsp, denied_page: certificate|blocked|not_found|close}
 */
router
	.route("/mtls/:host_type/:host_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalMtls.get(res.locals.access, req.params.host_type, req.params.host_id)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["enabled"],
					properties: {
						enabled: { type: "boolean" },
						ca_ids: { type: "array", maxItems: 50, items: { type: "integer", minimum: 1 } },
						mode: { type: "string" },
						depth: { type: "integer" },
						send_ca_names: { type: "boolean" },
						rules: {
							type: "array",
							maxItems: 20,
							items: {
								type: "object",
								additionalProperties: false,
								required: ["field", "op", "values"],
								properties: {
									field: { type: "string" },
									op: { type: "string" },
									values: { type: "array", maxItems: 50, items: { type: "string", maxLength: 200 } },
								},
							},
						},
						required_paths: { type: "array", maxItems: 200, items: { type: "string" } },
						revocation: { type: "string", enum: ["crl", "ocsp"] },
						denied_page: { type: "string", enum: ["certificate", "blocked", "not_found", "close"] },
						headers: { type: "boolean" },
					},
				},
				req.body,
			);
			return internalMtls.set(res.locals.access, req.params.host_type, req.params.host_id, data);
		}),
	);

/**
 * POST /api/nginxions/mtls/:host_type/:host_id/enable — mTLS on in one step: the CAs it had before, or
 *   a trust domain of its own (created with the root when missing)
 */
router
	.route("/mtls/:host_type/:host_id/enable")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle((req, res) => internalMtls.quick(res.locals.access, req.params.host_type, Number(req.params.host_id))),
	);

/**
 * CrowdSec (docs/adr/0010-crowdsec.md)
 * GET /api/nginxions/crowdsec — overview: LAPI, metrics, machines, bouncers, decisions, hub
 */
router
	.route("/crowdsec")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalCrowdsec.overview(res.locals.access)));

/**
 * GET /api/nginxions/crowdsec/settings
 * PUT /api/nginxions/crowdsec/settings — {bouncer, sources, appsec, profiles, allowlist, openappsec_ban, log_level,
 *     online_hub, apply?}: written to CrowdSec and nginx, CrowdSec restarts; a failed start is rolled back
 */
router
	.route("/crowdsec/settings")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalCrowdsec.getSettings(res.locals.access)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					required: [
						"bouncer",
						"sources",
						"appsec",
						"profiles",
						"allowlist",
						"openappsec_ban",
						"log_level",
						"online_hub",
					],
					properties: {
						bouncer: { type: "object" },
						sources: { type: "object" },
						appsec: { type: "object" },
						profiles: { type: "array" },
						allowlist: { type: "object" },
						openappsec_ban: { type: "object" },
						log_level: { type: "string" },
						online_hub: { type: "boolean" },
						apply: { type: "boolean" },
					},
				},
				req.body,
			);
			const { apply, pending: _p, per_host: _h, share_enabled: _s, ...settings } = data;
			return internalCrowdsec.setSettings(res.locals.access, settings, apply !== false);
		}),
	);

/**
 * GET /api/nginxions/crowdsec/settings/code — the settings as YAML
 * PUT /api/nginxions/crowdsec/settings/code — {content, dry_run?}: checked, or applied as PUT /crowdsec/settings
 */
router
	.route("/crowdsec/settings/code")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalCrowdsec.getCode(res.locals.access)))
	.put(
		handle(async (req, res) =>
			internalCrowdsec.setCode(
				res.locals.access,
				await validator(
					{
						type: "object",
						additionalProperties: false,
						required: ["content"],
						properties: { content: { type: "string", maxLength: 262144 }, dry_run: { type: "boolean" } },
					},
					req.body,
				),
			),
		),
	);

/**
 * POST /api/nginxions/crowdsec/apply — writes the files again and restarts CrowdSec
 */
router
	.route("/crowdsec/apply")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((_, res) => internalCrowdsec.apply(res.locals.access)));

/**
 * GET /api/nginxions/crowdsec/alerts?ip=&scenario=&since=&limit=&active=&all=
 */
router
	.route("/crowdsec/alerts")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle((req, res) =>
			internalCrowdsec.alerts(res.locals.access, {
				ip: typeof req.query.ip === "string" ? req.query.ip : undefined,
				scenario: typeof req.query.scenario === "string" ? req.query.scenario : undefined,
				since:
					typeof req.query.since === "string" && /^\d{1,6}[smhd]$/.test(req.query.since)
						? req.query.since
						: undefined,
				limit: req.query.limit,
				active: req.query.active === "true",
				all: req.query.all === "true",
			}),
		),
	);

router
	.route("/crowdsec/alerts/:alert_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle((req, res) => {
			if (!/^[1-9][0-9]{0,12}$/.test(req.params.alert_id)) throw new errs.ValidationError("Invalid alert id");
			return internalCrowdsec.alert(res.locals.access, req.params.alert_id);
		}),
	);

/**
 * GET  /api/nginxions/crowdsec/decisions?q=&type=&origin=&offset=&limit=
 * POST /api/nginxions/crowdsec/decisions — ban: {values, type?, duration?, reason?, replace?}
 */
router
	.route("/crowdsec/decisions")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle((req, res) =>
			internalCrowdsec.decisions(res.locals.access, {
				q: typeof req.query.q === "string" ? req.query.q : "",
				type: typeof req.query.type === "string" ? req.query.type : "",
				origin: typeof req.query.origin === "string" ? req.query.origin : "",
				offset: req.query.offset,
				limit: req.query.limit,
			}),
		),
	)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["values"],
					properties: {
						values: {
							type: "array",
							minItems: 1,
							maxItems: 10000,
							items: { type: "string", maxLength: 64 },
						},
						type: { type: "string", enum: ["ban", "captcha"] },
						duration: { type: "string", pattern: "^[1-9][0-9]{0,5}[mhd]$" },
						reason: { type: "string", maxLength: 200 },
						replace: { type: "boolean" },
					},
				},
				req.body,
			);
			return internalCrowdsec.ban(res.locals.access, data);
		}, 201),
	);

/**
 * POST /api/nginxions/crowdsec/decisions/delete — unban: {ids?, values?}
 */
router
	.route("/crowdsec/decisions/delete")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					properties: {
						ids: { type: "array", maxItems: 10000, items: { type: "integer", minimum: 1 } },
						values: { type: "array", maxItems: 10000, items: { type: "string", maxLength: 64 } },
					},
				},
				req.body,
			);
			return internalCrowdsec.unban(res.locals.access, data);
		}),
	);

/**
 * GET /api/nginxions/crowdsec/registry — machines and bouncers
 * GET /api/nginxions/crowdsec/metrics
 */
router
	.route("/crowdsec/registry")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalCrowdsec.registry(res.locals.access)));

/**
 * DELETE /api/nginxions/crowdsec/registry/:kind/:name — kind: machines or bouncers
 */
router
	.route("/crowdsec/registry/:kind/:name")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.delete(
		handle((req, res) => {
			if (!["machines", "bouncers"].includes(req.params.kind))
				throw new errs.ValidationError("machines or bouncers");
			return internalCrowdsec.deleteRegistered(res.locals.access, req.params.kind, req.params.name);
		}),
	);

router
	.route("/crowdsec/metrics")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalCrowdsec.metrics(res.locals.access)));

/**
 * GET  /api/nginxions/crowdsec/hub?type=&q=&installed=
 * POST /api/nginxions/crowdsec/hub — {type, name, action: install|remove}
 */
router
	.route("/crowdsec/hub")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(
		handle((req, res) =>
			internalCrowdsec.hub(res.locals.access, {
				type: typeof req.query.type === "string" ? req.query.type : "",
				q: typeof req.query.q === "string" ? req.query.q : "",
				installed: req.query.installed,
			}),
		),
	)
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["type", "name", "action"],
					properties: {
						type: { type: "string" },
						name: { type: "string", pattern: "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$" },
						action: { type: "string", enum: ["install", "remove"] },
					},
				},
				req.body,
			);
			return internalCrowdsec.hubItem(res.locals.access, data);
		}),
	);

/**
 * POST /api/nginxions/crowdsec/hub/upgrade — installed items to the version of the index
 * POST /api/nginxions/crowdsec/hub/online — index from the CrowdSec CDN (only if allowed in the settings)
 * POST /api/nginxions/crowdsec/hub/snapshot — body: .index.json or .tar.gz (.index.json + data/)
 */
router
	.route("/crowdsec/hub/upgrade")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((_, res) => internalCrowdsec.hubUpgrade(res.locals.access)));

router
	.route("/crowdsec/hub/online")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((_, res) => internalCrowdsec.hubOnline(res.locals.access)));

router
	.route("/crowdsec/hub/snapshot")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		express.raw({ type: () => true, limit: "200mb" }),
		handle((req, res) => internalCrowdsec.hubUpload(res.locals.access, rawBytes(req))),
	);

const blocklistProperties = {
	name: { type: "string", maxLength: 64 },
	enabled: { type: "boolean" },
	source: { type: "string", enum: ["file", "url"] },
	url: { type: "string", maxLength: 1000 },
	token: { type: "string", maxLength: 500 },
	insecure: { type: "boolean" },
	content: { type: "string" },
	decision: { type: "string", enum: ["ban", "captcha"] },
	duration: { type: "string", pattern: "^[1-9][0-9]{0,5}[mhd]$" },
	refresh_minutes: { type: "integer", minimum: 0, maximum: 43200 },
};

/** a file list as text/plain (up to 20 MB), its other fields in the query string */
const blocklistBody = async (req) => {
	if (typeof req.body === "string") {
		const q = req.query;
		return validator(
			{ type: "object", additionalProperties: false, properties: blocklistProperties },
			{
				...(q.name !== undefined ? { name: String(q.name) } : {}),
				...(q.enabled !== undefined ? { enabled: q.enabled === "true" } : {}),
				source: "file",
				content: req.body,
				...(q.decision !== undefined ? { decision: String(q.decision) } : {}),
				...(q.duration !== undefined ? { duration: String(q.duration) } : {}),
			},
		);
	}
	return validator({ type: "object", additionalProperties: false, properties: blocklistProperties }, req.body);
};

/**
 * GET  /api/nginxions/crowdsec/blocklists
 * POST /api/nginxions/crowdsec/blocklists — JSON, or text/plain (the list) with ?name=&decision=&duration=
 */
router
	.route("/crowdsec/blocklists")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalCrowdsec.blocklists(res.locals.access)))
	.post(
		express.text({ type: "text/plain", limit: "20mb" }),
		handle(async (req, res) => internalCrowdsec.createBlocklist(res.locals.access, await blocklistBody(req)), 201),
	);

/**
 * PUT    /api/nginxions/crowdsec/blocklists/:blocklist_id — JSON, or text/plain (the new list)
 * DELETE /api/nginxions/crowdsec/blocklists/:blocklist_id — also removes its decisions
 */
router
	.route("/crowdsec/blocklists/:blocklist_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		express.text({ type: "text/plain", limit: "20mb" }),
		handle(async (req, res) =>
			internalCrowdsec.updateBlocklist(res.locals.access, req.params.blocklist_id, await blocklistBody(req)),
		),
	)
	.delete(handle((req, res) => internalCrowdsec.deleteBlocklist(res.locals.access, req.params.blocklist_id)));

router
	.route("/crowdsec/blocklists/:blocklist_id/sync")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((req, res) => internalCrowdsec.syncBlocklist(res.locals.access, req.params.blocklist_id)));

// Community Blocklist: interactive administrator opt-in or manual refresh.
router
	.route("/crowdsec/community")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["enabled"],
					properties: { enabled: { type: "boolean" } },
				},
				req.body,
			);
			return internalCrowdsec.setCommunity(res.locals.access, data.enabled);
		}),
	);

/**
 * PUT /api/nginxions/crowdsec/share — {enabled}: export of this node's decisions for other nodes;
 *     answers the new token once
 */
router
	.route("/crowdsec/share")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["enabled"],
					properties: { enabled: { type: "boolean" } },
				},
				req.body,
			);
			return internalCrowdsec.setShare(res.locals.access, data.enabled);
		}),
	);

/**
 * GET /api/nginxions/crowdsec/public/decisions — Authorization: Bearer <token of /crowdsec/share>, no
 *     login: active decisions of this node, one IP or CIDR per line (a blocklist of another node)
 */
router.get("/crowdsec/public/decisions", async (req, res, next) => {
	try {
		const token = /^Bearer (\S+)$/.exec(req.headers.authorization || "")?.[1];
		const text = await internalCrowdsec.exportDecisions(token);
		res.set("Content-Type", "text/plain; charset=utf-8");
		res.set("Cache-Control", "no-store");
		res.send(text);
	} catch (err) {
		next(err);
	}
});

/**
 * GET /api/nginxions/crowdsec/hosts — hosts left out by the bouncer, bans per host (24 h)
 * PUT /api/nginxions/crowdsec/hosts/:type/:host_id — {bouncer}; type: proxy_host, redirection_host, dead_host
 */
router
	.route("/crowdsec/hosts")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_, res) => internalCrowdsec.hosts(res.locals.access)));

router
	.route("/crowdsec/hosts/:type/:host_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["bouncer"],
					properties: { bouncer: { type: "boolean" } },
				},
				req.body,
			);
			return internalCrowdsec.setHost(res.locals.access, req.params.type, req.params.host_id, data.bouncer);
		}),
	);

/**
 * GET /api/nginxions/learning/queue?period=24h|7d|30d&host=&reason=blocked|grey|detected&q=&limit=&offset=&suggestions=0
 *   groups of events the agent is not sure about, and suggestions of the tuning service
 * GET /api/nginxions/learning/groups/:key — a group with its sources
 * GET /api/nginxions/learning/events/:event_id/group — the group of an event
 */
router
	.route("/learning/queue")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalLearning.queue(res.locals.access, req.query)));

router
	.route("/learning/events/:event_id/group")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalLearning.groupOfEvent(res.locals.access, req.params.event_id)));

router
	.route("/learning/groups/:key")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalLearning.group(res.locals.access, String(req.params.key).slice(0, 64))));

/**
 * GET  /api/nginxions/learning/labels?host=&decision=&active=1|0&limit=&offset= — history of labels
 * POST /api/nginxions/learning/labels — {key | suggestion, decision, scopes, exception?, ttl_days?, ban?, ban_duration?, note?}
 * DELETE /api/nginxions/learning/labels/:label_id — undo
 */
router
	.route("/learning/labels")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalLearning.labels(res.locals.access, req.query)))
	.post(handle((req, res) => internalLearning.label(res.locals.access, req.body), 201));

router
	.route("/learning/labels/bulk")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((req, res) => internalLearning.labelQueue(res.locals.access, req.body), 201));

router
	.route("/learning/labels/:label_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.delete(handle((req, res) => internalLearning.undo(res.locals.access, req.params.label_id)));

/**
 * GET /api/nginxions/learning/hosts — readiness of learning per host with WAF, labels, false positives before/after
 */
router
	.route("/learning/hosts")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_req, res) => internalLearning.hosts(res.locals.access)));

/**
 * GET /api/nginxions/learning/hosts/:host_id/learned — what the agent learned on a host (statistics, normal indicators
 * and types of values per parameter)
 */
router
	.route("/learning/hosts/:host_id/learned")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((req, res) => internalLearning.learned(res.locals.access, Number(req.params.host_id))));

/**
 * Snapshots of what the agent learned (learning/snapshots.js)
 * GET    /api/nginxions/learning/snapshots — the snapshots, the newest first, with the shift from the one before
 * POST   /api/nginxions/learning/snapshots — a snapshot now
 * POST   /api/nginxions/learning/snapshots/upload — body: a snapshot file (application/octet-stream), kept as a snapshot
 * POST   /api/nginxions/learning/snapshots/:snapshot_id/restore — the snapshot in place of the learned state (the agent
 *        and nginxions restart)
 * GET    /api/nginxions/learning/snapshots/:snapshot_id/download — the snapshot file
 * DELETE /api/nginxions/learning/snapshots/:snapshot_id
 */
router
	.route("/learning/snapshots")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_req, res) => internalLearningSnapshots.list(res.locals.access)))
	.post(handle((_req, res) => internalLearningSnapshots.take(res.locals.access), 201));

router
	.route("/learning/snapshots/upload")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		express.raw({ type: () => true, limit: "100mb" }),
		handle((req, res) => internalLearningSnapshots.upload(res.locals.access, rawBytes(req)), 201),
	);

router
	.route("/learning/snapshots/:snapshot_id/restore")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(handle((req, res) => internalLearningSnapshots.restore(res.locals.access, String(req.params.snapshot_id))));

router
	.route("/learning/snapshots/:snapshot_id/download")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(async (req, res, next) => {
		try {
			const file = await internalLearningSnapshots.download(res.locals.access, String(req.params.snapshot_id));
			res.set("Content-Type", "application/gzip");
			res.set("Content-Disposition", `attachment; filename="${file.name}"`);
			res.send(file.content);
		} catch (err) {
			next(err);
		}
	});

router
	.route("/learning/snapshots/:snapshot_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.delete(handle((req, res) => internalLearningSnapshots.remove(res.locals.access, String(req.params.snapshot_id))));

/**
 * Learning profiles (learning/profiles.js, step 15.5): what the agent learned of chosen sites, signed, applied here,
 * on another NginxionS (a file) or on new nodes
 * GET    /api/nginxions/learning/profiles — the profiles, the newest first, and the fingerprint of the key of this server
 * POST   /api/nginxions/learning/profiles — {name, host_ids, snapshot_id?, with_policy?}: a profile of these sites, now or of a snapshot
 *        (with_policy: their WAF too, step 15.5)
 * POST   /api/nginxions/learning/profiles/upload — body: a profile file (application/octet-stream), its signature checked
 * POST   /api/nginxions/learning/profiles/:profile_id/apply — {host_ids?, with_policy?}: in place of the learned state of its sites
 *        (with_policy: their WAF too)
 *        (the agent and nginxions restart)
 * GET    /api/nginxions/learning/profiles/:profile_id/download — the signed file
 * PUT    /api/nginxions/learning/profiles/:profile_id — {for_new_nodes}: the profile new nodes start with
 * DELETE /api/nginxions/learning/profiles/:profile_id
 */
const hostIdsSchema = { type: "array", maxItems: 1000, items: { type: "integer", minimum: 1 } };
router
	.route("/learning/profiles")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(handle((_req, res) => internalLearningProfiles.list(res.locals.access)))
	.post(
		handle(
			async (req, res) =>
				internalLearningProfiles.create(
					res.locals.access,
					await validator(
						{
							type: "object",
							additionalProperties: false,
							required: ["name", "host_ids"],
							properties: {
								name: { type: "string", minLength: 1, maxLength: 100 },
								host_ids: { ...hostIdsSchema, minItems: 1 },
								snapshot_id: { type: "string", maxLength: 40 },
								with_policy: { type: "boolean" },
							},
						},
						req.body,
					),
				),
			201,
		),
	);

router
	.route("/learning/profiles/upload")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		express.raw({ type: () => true, limit: "100mb" }),
		handle((req, res) => internalLearningProfiles.upload(res.locals.access, rawBytes(req)), 201),
	);

router
	.route("/learning/profiles/:profile_id/apply")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.post(
		handle(async (req, res) =>
			internalLearningProfiles.apply(
				res.locals.access,
				String(req.params.profile_id),
				await validator(
					{
						type: "object",
						additionalProperties: false,
						properties: { host_ids: hostIdsSchema, with_policy: { type: "boolean" } },
					},
					req.body ?? {},
				),
			),
		),
	);

router
	.route("/learning/profiles/:profile_id/download")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.get(async (req, res, next) => {
		try {
			const file = await internalLearningProfiles.download(res.locals.access, String(req.params.profile_id));
			res.set("Content-Type", "application/gzip");
			res.set("Content-Disposition", `attachment; filename="${file.name}"`);
			res.send(file.content);
		} catch (err) {
			next(err);
		}
	});

router
	.route("/learning/profiles/:profile_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, serviceAuth)
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["for_new_nodes"],
					properties: { for_new_nodes: { type: "boolean" } },
				},
				req.body,
			);
			return internalLearningProfiles.setForNewNodes(
				res.locals.access,
				String(req.params.profile_id),
				data.for_new_nodes,
			);
		}),
	)
	.delete(handle((req, res) => internalLearningProfiles.remove(res.locals.access, String(req.params.profile_id))));

// ------------------------------------------------------------------ servers of NginxionS (docs/adr/0012-nodes.md)

const nodeSchema = {
	type: "object",
	additionalProperties: false,
	properties: {
		name: { type: "string", minLength: 1, maxLength: 100 },
		labels: { type: "array", maxItems: 20, items: { type: "string", maxLength: 32 } },
	},
};
/**
 * How a node proves itself on its channel (docs/adr/0012-nodes.md 5a): its token, and the certificate it showed to
 * nginx (the server of the panel named nginxions-cluster asks for it; the node has proven it holds its key). A client
 * cannot send this header itself: every proxy of the panel sets it (empty unless on that channel).
 */
const nodeAuth = (req) => {
	const token = /^Bearer\s+(\S+)$/i.exec(req.get("authorization") || "")?.[1];
	let cert = null;
	try {
		cert = req.get("x-nginxions-node-cert") ? decodeURIComponent(req.get("x-nginxions-node-cert")) : null;
	} catch {
		cert = null;
	}
	return { token, cert };
};

const nodeId = (req) => {
	const id = Number(req.params.node_id);
	if (!Number.isInteger(id) || id < 1 || id > MAX_ID) throw new errs.ValidationError("invalid node id");
	return id;
};

/**
 * GET  /api/nginxions/nodes — the nodes of this manager with their state
 * POST /api/nginxions/nodes — {name, labels?}: a node to come and its one-time join code
 */
router
	.route("/nodes")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalNodes.list(res.locals.access)))
	.post(
		handle(
			async (req, res) =>
				internalNodes.add(res.locals.access, await validator({ ...nodeSchema, required: ["name"] }, req.body)),
			201,
		),
	);

const unknownNode = (res, message) => res.status(401).send({ error: { code: 401, message } });

/**
 * POST /api/nginxions/nodes/register — without login: a node registers with its join code.
 *   {code, csr_pem, info?} → {uid, name, token, cert_pem, chain_pem}
 */
router.post("/nodes/register", sensitiveLimiter, express.json({ limit: "64kb" }), async (req, res, next) => {
	try {
		res.set("Cache-Control", "no-store");
		const answer = await internalNodes.register(
			{ code: String(req.body?.code ?? ""), csr_pem: req.body?.csr_pem, info: req.body?.info },
			req.ip,
		);
		if (!answer) return unknownNode(res, "Unknown, used or expired join code");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});

/**
 * POST /api/nginxions/nodes/heartbeat — without login: Authorization: Bearer <token of the node>; {info} →
 *   {uid, name, labels, server_time}; 401 for an unknown or disabled node
 */
router.post("/nodes/heartbeat", nodeLimiter, express.json({ limit: "16kb" }), async (req, res, next) => {
	try {
		const token = nodeAuth(req);
		const answer = await internalNodes.heartbeat(token, req.body?.info, req.ip);
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});

/**
 * POST /api/nginxions/nodes/bans — without login: the token and certificate of the node; {bans}: its own bans (step
 *   15.3) → {stored}
 * GET  /api/nginxions/nodes/bans — the bans of the cluster for the node → {bans}
 */
router.post("/nodes/bans", nodeLimiter, express.json({ limit: "4mb" }), async (req, res, next) => {
	try {
		const answer = await internalNodes.shareBans(nodeAuth(req), req.body?.bans);
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});
router.get("/nodes/bans", nodeLimiter, async (req, res, next) => {
	try {
		const answer = await internalNodes.clusterBans(nodeAuth(req));
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});

/**
 * POST /api/nginxions/nodes/requests — without login: the token and certificate of the node; {requests} (at most 1000):
 *   rows of its request log (step 15.3) → {stored}
 */
router.post("/nodes/requests", nodeLimiter, express.json({ limit: "4mb" }), async (req, res, next) => {
	try {
		const answer = await internalNodes.requests(nodeAuth(req), req.body?.requests);
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});

/**
 * POST /api/nginxions/nodes/events — without login: Authorization: Bearer <token of the node>; {events} (at most 500)
 *   → {stored}; 401 for an unknown or disabled node
 */
router.post("/nodes/events", nodeLimiter, express.json({ limit: "4mb" }), async (req, res, next) => {
	try {
		const token = nodeAuth(req);
		const answer = await internalNodes.events(token, req.body?.events);
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});

/**
 * GET /api/nginxions/nodes/package — without login: Authorization: Bearer <token of the node>; the signed package of
 *   the node {schema, version, body, signature}; 401 for an unknown or disabled node
 */
router.get("/nodes/package", nodeLimiter, async (req, res, next) => {
	try {
		const token = nodeAuth(req);
		const answer = await internalNodes.package(token);
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});

/**
 * POST /api/nginxions/nodes/logs — without login: Authorization: Bearer <token of the node>; body (bytes, JSON):
 *   {logs: {service: [{stream, line}]}}: the logs it collected for this manager (command collect_logs); 401 for an
 *   unknown node
 */
router.post("/nodes/logs", nodeLimiter, express.raw({ type: () => true, limit: "4mb" }), async (req, res, next) => {
	try {
		const token = nodeAuth(req);
		let body = null;
		try {
			body = JSON.parse(rawBytes(req)?.toString("utf8") || "null");
		} catch {
			body = null;
		}
		const answer = await internalNodes.storeLogs(token, body?.logs);
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- an object: JSON
		res.send(answer);
	} catch (err) {
		next(err);
	}
});

/**
 * GET /api/nginxions/nodes/model — without login: Authorization: Bearer <token of the node>; the advanced model of the
 *   agent of this manager (step 15.5; its SHA-256 is in the signed package); 404 without one, 401 for an unknown or
 *   disabled node
 */
// a node downloads the model once per change; the limit stops a stolen token from reading the file in a loop
router.get("/nodes/model", sensitiveLimiter, async (req, res, next) => {
	try {
		const token = nodeAuth(req);
		const answer = await internalNodes.wafModel(token);
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		if (answer.none) return res.status(404).send({ error: { code: 404, message: "No model on the manager" } });
		res.type("application/gzip");
		res.set("Content-Length", String(answer.size));
		await pipeline(createReadStream(answer.file), res);
	} catch (err) {
		if (res.headersSent) res.destroy(err);
		else next(err);
	}
});

/**
 * GET /api/nginxions/nodes/learning/profile — without login: Authorization: Bearer <token of the node>; the signed file
 *   of the learning profile for new nodes (step 15.5); 404 when there is none, 401 for an unknown or disabled node
 */
router.get("/nodes/learning/profile", nodeLimiter, async (req, res, next) => {
	try {
		const token = nodeAuth(req);
		const answer = await internalNodes.learningProfile(token);
		res.set("Cache-Control", "no-store");
		if (!answer) return unknownNode(res, "Unknown or disabled node");
		if (answer.none)
			return res.status(404).send({ error: { code: 404, message: "No learning profile for new nodes" } });
		res.type("application/gzip");
		// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- a gzip file for the node, never HTML of the panel
		res.send(answer.bytes);
	} catch (err) {
		next(err);
	}
});

/**
 * GET|PUT /api/nginxions/nodes/learning/storage/<path> — without login: Authorization: Bearer <token of the node>; the
 *   agent of the node (through its relay) reads and writes the shared storage of this manager (step 15.4; what it may:
 *   nodes/learning-model.js); 401 for an unknown or disabled node
 */
const LEARNING_STORAGE = "/nodes/learning/storage";
router.all(
	[LEARNING_STORAGE, `${LEARNING_STORAGE}{/*path}`],
	nodeLearningLimiter,
	express.raw({ type: () => true, limit: MAX_LEARNING_BODY }),
	async (req, res, next) => {
		try {
			const token = nodeAuth(req);
			// the path as the agent sent it, not normalized (an agent without a tenant asks //<asset>/...; "..": the
			// rules of nodes/learning-model.js refuse it): after the prefix of the route
			const [pathname, search = ""] = String(req.originalUrl).split(/\?(.*)/s);
			const rawPath = pathname.slice(pathname.indexOf(LEARNING_STORAGE) + LEARNING_STORAGE.length);
			const answer = await internalNodes.learningStorage(token, {
				method: req.method,
				rawPath,
				query: new URLSearchParams(search),
				body: rawBytes(req),
			});
			res.set("Cache-Control", "no-store");
			if (!answer) return unknownNode(res, "Unknown or disabled node");
			res.status(answer.status).type(answer.type);
			// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- bytes of the storage to the agent, never HTML of the panel
			res.send(answer.body);
		} catch (err) {
			next(err);
		}
	},
);

/**
 * POST /api/nginxions/nodes/learning/sync — without login: Authorization: Bearer <token of the node>; {assetId, type,
 *   windowId}: the agent of the node tells smartsync of this manager that the data of a window is in the storage
 */
router.post(
	"/nodes/learning/sync",
	nodeLearningLimiter,
	express.raw({ type: () => true, limit: "16kb" }),
	async (req, res, next) => {
		try {
			const token = nodeAuth(req);
			const answer = await internalNodes.learningSync(token, rawBytes(req));
			res.set("Cache-Control", "no-store");
			if (!answer) return unknownNode(res, "Unknown or disabled node");
			res.status(answer.status).type(answer.type);
			// nosemgrep: javascript.express.security.audit.xss.direct-response-write.direct-response-write -- the answer of smartsync to the agent
			res.send(answer.body);
		} catch (err) {
			next(err);
		}
	},
);

/**
 * GET /api/nginxions/nodes/cluster-learning — on a manager with nodes: per site of its shared storage, the data of
 *   windows of each node and of this server, the last merge of smartsync ({available: false} elsewhere)
 */
router
	.route("/nodes/cluster-learning")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_req, res) => internalNodes.clusterLearning(res.locals.access)));

/**
 * GET /api/nginxions/nodes/rollout?node_id=&limit= — what the nodes applied of this manager (packages, the model of
 *   the agent, learning profiles) or what failed, the newest first
 */
router
	.route("/nodes/rollout")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(
		handle((req, res) =>
			internalNodes.rollout(res.locals.access, {
				node_id: Number(req.query.node_id) || undefined,
				limit: Number(req.query.limit) || undefined,
			}),
		),
	);

/**
 * GET /api/nginxions/nodes/label-hosts — [{label, host_ids}]: every node with the label serves its hosts (step 15.2)
 * PUT /api/nginxions/nodes/label-hosts/:label — {host_ids}
 */
router
	.route("/nodes/label-hosts")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_req, res) => internalNodes.labelHosts(res.locals.access)));
router
	.route("/nodes/label-hosts/:label")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["host_ids"],
					properties: { host_ids: { type: "array", maxItems: 1000, items: { type: "integer", minimum: 1 } } },
				},
				req.body,
			);
			return internalNodes.setLabelHosts(res.locals.access, String(req.params.label), data.host_ids);
		}),
	);

/**
 * GET  /api/nginxions/nodes/staged — {staged}: a staged rollout (step 15.2)
 * PUT  /api/nginxions/nodes/staged — {staged}: on (the nodes that are not canaries are held), off
 * POST /api/nginxions/nodes/staged/promote — the change reaches every node
 */
router
	.route("/nodes/staged")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_req, res) => internalNodes.rolloutSettings(res.locals.access)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["staged"],
					properties: { staged: { type: "boolean" } },
				},
				req.body,
			);
			return internalNodes.setStaged(res.locals.access, data.staged);
		}),
	);
router
	.route("/nodes/staged/promote")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(handle((_req, res) => internalNodes.promote(res.locals.access)));

/**
 * PUT    /api/nginxions/nodes/:node_id — {name?, labels?}
 * DELETE /api/nginxions/nodes/:node_id — a node not active (waiting or disabled)
 */
router
	.route("/nodes/:node_id")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) =>
			internalNodes.update(res.locals.access, nodeId(req), await validator(nodeSchema, req.body)),
		),
	)
	.delete(handle((req, res) => internalNodes.remove(res.locals.access, nodeId(req))));

/** POST /api/nginxions/nodes/:node_id/code — a new join code (the old one stops working) */
router
	.route("/nodes/:node_id/code")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(handle((req, res) => internalNodes.newCode(res.locals.access, nodeId(req))));

/**
 * GET /api/nginxions/nodes/:node_id/logs — the last logs the node sent (nodes:view and services:view); a command
 *   collect_logs asks for new ones
 */
router
	.route("/nodes/:node_id/logs")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((req, res) => internalNodes.logs(res.locals.access, nodeId(req))));

/**
 * PUT /api/nginxions/nodes/:node_id/drain — {drained}: out of work (its package has no hosts) or back
 */
/**
 * PUT /api/nginxions/nodes/:node_id/canary — {canary}: reached first by a staged rollout (step 15.2)
 */
router
	.route("/nodes/:node_id/canary")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["canary"],
					properties: { canary: { type: "boolean" } },
				},
				req.body,
			);
			return internalNodes.setCanary(res.locals.access, nodeId(req), data.canary);
		}),
	);

/**
 * GET /api/nginxions/nodes/:node_id/packages — the packages the node was given (the last 20), the newest first
 * PUT /api/nginxions/nodes/:node_id/packages — {version}: held on that package (a rollback); {version: null}: it
 *     follows the configuration again
 */
router
	.route("/nodes/:node_id/packages")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((req, res) => internalNodes.packages(res.locals.access, nodeId(req))))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["version"],
					properties: {
						version: { anyOf: [{ type: "string", pattern: "^[0-9a-f]{64}$" }, { type: "null" }] },
					},
				},
				req.body,
			);
			return internalNodes.hold(res.locals.access, nodeId(req), data.version);
		}),
	);

router
	.route("/nodes/:node_id/drain")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["drained"],
					properties: { drained: { type: "boolean" } },
				},
				req.body,
			);
			return internalNodes.drain(res.locals.access, nodeId(req), data.drained);
		}),
	);

/**
 * POST /api/nginxions/nodes/:node_id/command — {action: "restart_agent"}: done by the node with its next heartbeat
 */
router
	.route("/nodes/:node_id/command")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["action"],
					properties: { action: { enum: NODE_COMMANDS } },
				},
				req.body,
			);
			return internalNodes.command(res.locals.access, nodeId(req), data.action);
		}),
	);

/**
 * GET /api/nginxions/nodes/:node_id/hosts — the proxy hosts the node serves (ids of this server)
 * PUT /api/nginxions/nodes/:node_id/hosts — {host_ids}: they go to the node with its next package
 */
router
	.route("/nodes/:node_id/hosts")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((req, res) => internalNodes.hosts(res.locals.access, nodeId(req))))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["host_ids"],
					properties: {
						host_ids: {
							type: "array",
							maxItems: 5000,
							items: { type: "integer", minimum: 1, maximum: MAX_ID },
						},
					},
				},
				req.body,
			);
			return internalNodes.setHosts(res.locals.access, nodeId(req), data.host_ids);
		}),
	);

/** POST /api/nginxions/nodes/:node_id/revoke — disable: its certificate revoked, its token forgotten */
router
	.route("/nodes/:node_id/revoke")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.post(handle((req, res) => internalNodes.revoke(res.locals.access, nodeId(req))));

/**
 * GET    /api/nginxions/cluster/member — this server as a node: its manager, id, last contact
 * PUT    /api/nginxions/cluster/member — {manager_url, code, manager_fingerprint}: connect to a manager
 * DELETE /api/nginxions/cluster/member — disconnect (disable it on the manager too)
 */
router
	.route("/cluster/member")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalMember.status(res.locals.access)))
	.put(
		handle(async (req, res) =>
			internalMember.join(
				res.locals.access,
				await validator(
					{
						type: "object",
						additionalProperties: false,
						required: ["manager_url", "code", "manager_fingerprint"],
						properties: {
							manager_url: { type: "string", minLength: 8, maxLength: 255 },
							code: { type: "string", minLength: 20, maxLength: 120 },
							manager_fingerprint: { type: "string", pattern: MANAGER_FINGERPRINT.source },
						},
					},
					req.body,
				),
			),
		),
	)
	.delete(handle((_, res) => internalMember.leave(res.locals.access)));

/**
 * GET /api/nginxions/cluster/learning — the thresholds of the learning of the nodes (smartsync on a manager)
 * PUT /api/nginxions/cluster/learning — {min_sources, min_sources_types, min_intervals, ratio_threshold} (the client
 *   of the GUI sends the keys of a body in snake case)
 */
router
	.route("/cluster/learning")
	.options((_, res) => res.sendStatus(204))
	.all(panelLimiter, jwtdecode())
	.get(handle((_, res) => internalClusterSettings.get(res.locals.access)))
	.put(
		handle(async (req, res) => {
			const data = await validator(
				{
					type: "object",
					additionalProperties: false,
					required: ["min_sources", "min_sources_types", "min_intervals", "ratio_threshold"],
					properties: {
						min_sources: { type: "integer", minimum: 2, maximum: 1000 },
						min_sources_types: { type: "integer", minimum: 2, maximum: 1000 },
						min_intervals: { type: "integer", minimum: 1, maximum: 100 },
						ratio_threshold: { type: "number", minimum: 0.1, maximum: 1 },
					},
				},
				req.body,
			);
			return internalClusterSettings.set(res.locals.access, {
				minSources: data.min_sources,
				minSourcesTypes: data.min_sources_types,
				minIntervals: data.min_intervals,
				ratioThreshold: data.ratio_threshold,
			});
		}),
	);

export default router;

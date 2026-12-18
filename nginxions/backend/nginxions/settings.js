// NginxionS settings: stored in nginxions_setting, edited in the GUI.
//
// Some settings are read by the container start scripts (envs.sh/start.sh) before the backend
// runs. For those the backend writes /data/nginxions/runtime.env; envs.sh reads it at the next start
// and it overrides the env of compose. The running value is what this process got from envs.sh,
// so "saved but not applied yet" is visible in the GUI.
import { mkdir, rename, writeFile } from "node:fs/promises";
import db from "../db.js";
import errs from "../lib/error.js";
import { defaults as crowdsecDefaults, normalize as normalizeCrowdsec } from "./crowdsec/config.js";
import { envLines, normalize as normalizeEnv } from "./system/env.js";

const RUNTIME_ENV_FILE = "/data/nginxions/runtime.env";

const envBool = (name) => process.env[name] === "true";

/**
 * @type {Record<string, {default: () => any, validate: (v: any) => boolean, env?: string}>}
 * env: written to runtime.env, applied by a restart of the nginxions container
 */
const DEFINITIONS = {
	"waf.enabled": {
		env: "NGINX_LOAD_OPENAPPSEC_ATTACHMENT_MODULE",
		default: () => envBool("NGINX_LOAD_OPENAPPSEC_ATTACHMENT_MODULE"),
		validate: (v) => typeof v === "boolean",
	},
	// open-appsec agent (WAF -> Agent), applied by the agent's entrypoint, see waf/agent-settings.js
	// (no CrowdSec IP reputation: the agent waited ~1 s for it on every request, see agent-settings.js)
	"waf.agent": {
		default: () => ({
			failOpen: { enabled: true, timeoutMs: 50 },
			// the ban of a source by the agent itself (waap_clib/SourceBan.h). It is off by the default:
			// the ban of CrowdSec (the page CrowdSec) is off too, so the two do not ban the same client twice.
			sourceBan: { enabled: false, events: 5, minutes: 10, durationMinutes: 10 },
		}),
		validate: (v) =>
			typeof v?.failOpen?.enabled === "boolean" &&
			Number.isInteger(v.failOpen.timeoutMs) &&
			v.failOpen.timeoutMs >= 10 &&
			v.failOpen.timeoutMs <= 10000 &&
			typeof v?.sourceBan?.enabled === "boolean" &&
			Number.isInteger(v.sourceBan.events) &&
			v.sourceBan.events >= 1 &&
			v.sourceBan.events <= 1000 &&
			Number.isInteger(v.sourceBan.minutes) &&
			v.sourceBan.minutes >= 1 &&
			v.sourceBan.minutes <= 1440 &&
			Number.isInteger(v.sourceBan.durationMinutes) &&
			v.sourceBan.durationMinutes >= 1 &&
			v.sourceBan.durationMinutes <= 10080,
	},
	// thresholds of the learning of the nodes put together by smartsync on a manager (Agents → Nodes), see
	// nodes/cluster-settings.js: written to a file smartsync reads before each sync
	"cluster.learning": {
		default: () => ({ minSources: 3, minSourcesTypes: 10, minIntervals: 5, ratioThreshold: 0.8 }),
		validate: (v) =>
			Number.isInteger(v?.minSources) &&
			v.minSources >= 2 &&
			v.minSources <= 1000 &&
			Number.isInteger(v.minSourcesTypes) &&
			v.minSourcesTypes >= 2 &&
			v.minSourcesTypes <= 1000 &&
			Number.isInteger(v.minIntervals) &&
			v.minIntervals >= 1 &&
			v.minIntervals <= 100 &&
			typeof v.ratioThreshold === "number" &&
			v.ratioThreshold >= 0.1 &&
			v.ratioThreshold <= 1,
	},
	// a staged rollout to the nodes (Agents → Nodes → Rollout), see nodes/index.js: while on, a change reaches the
	// canary nodes only; the others keep their package until "Roll out to all nodes"
	"cluster.rollout": {
		default: () => ({ staged: false }),
		validate: (v) => typeof v?.staged === "boolean",
	},
	// File Security (WAF -> Agent), see waf/files.js: online updates of the signatures of ClamAV (freshclam)
	"waf.files": {
		default: () => ({ online_updates: false }),
		validate: (v) => typeof v?.online_updates === "boolean",
	},
	// the block page (Agents → Block page), see block-page.js: what a visitor sees when a request is refused
	"block.page": {
		default: () => ({
			enabled: true,
			title: "Access denied",
			text: "The security system of this site has blocked your request. If you think this is a mistake, contact the administrator and give them the request ID below.",
			contact: "",
			details: true,
			accent: "#e11d48",
			language: "en",
		}),
		validate: (v) =>
			typeof v?.enabled === "boolean" &&
			typeof v.title === "string" &&
			v.title.length <= 200 &&
			typeof v.text === "string" &&
			v.text.length <= 2000 &&
			typeof v.contact === "string" &&
			v.contact.length <= 500 &&
			typeof v.details === "boolean" &&
			/^#[0-9a-f]{6}$/i.test(v.accent) &&
			["en", "ru"].includes(v.language ?? "en"),
	},
	// security events (System → Settings → Events), see events/ingest.js: raw events and hourly
	// aggregates are kept this many days; requestDays: the log of every request of the hosts (Analytics → Requests)
	"events.retention": {
		default: () => ({ days: 30, aggregateDays: 365, requestDays: 7 }),
		validate: (v) =>
			Number.isInteger(v?.days) &&
			v.days >= 1 &&
			v.days <= 365 &&
			Number.isInteger(v?.aggregateDays) &&
			v.aggregateDays >= v.days &&
			v.aggregateDays <= 1830 &&
			(v.requestDays === undefined ||
				(Number.isInteger(v.requestDays) &&
					v.requestDays >= 1 &&
					v.requestDays <= v.aggregateDays &&
					v.requestDays <= 90)),
	},
	// env settings of NPMplus set in the GUI (System → Settings), see system/env.js: {ENV: value},
	// written to runtime.env
	"system.env": {
		default: () => ({}),
		validate: (v) =>
			v !== null &&
			typeof v === "object" &&
			!Array.isArray(v) &&
			Object.entries(v).every(([env, value]) => normalizeEnv(env, value) === value),
		envMap: true,
	},
	// default policy of open-appsec (WAF → Policy), see waf/objects: {mode, threatPreventionPractices:
	// [id], ...}; null: the built-in defaults
	"waf.policy": {
		default: () => null,
		validate: (v) => {
			if (v === null) return true;
			if (typeof v !== "object" || Array.isArray(v)) return false;
			const ids = (x) => Array.isArray(x) && x.every((id) => Number.isInteger(id) && id > 0);
			const id = (x) => x === null || (Number.isInteger(x) && x > 0);
			return (
				["prevent-learn", "detect-learn", "prevent", "detect", "inactive"].includes(v.mode) &&
				["threatPreventionPractices", "accessControlPractices", "triggers", "exceptions"].every(
					(k) => v[k] === undefined || ids(v[k]),
				) &&
				["customResponse", "sourceIdentifiers", "trustedSources"].every((k) => v[k] === undefined || id(v[k]))
			);
		},
	},
	// PKI and mTLS, see pki/index.js. public_url: address of NginxionS where clients and servers get CRLs
	// and one-time links (empty: no CRL distribution point in certificates, links on the address of
	// the GUI); templates of certificates
	pki: {
		default: () => ({
			public_url: "",
			crl_days: 30,
			client_days: 365,
			server_days: 397,
			key_type: "ec-p256",
			p12_compatible: true,
			templates: [],
		}),
		validate: (v) =>
			typeof v?.public_url === "string" &&
			(v.public_url === "" || /^https?:\/\/[A-Za-z0-9.:[\]_-]+(\/[A-Za-z0-9._~/-]*)?$/.test(v.public_url)) &&
			[v.crl_days, v.client_days, v.server_days].every((d) => Number.isInteger(d) && d >= 1 && d <= 3650) &&
			v.crl_days <= 365 &&
			typeof v.key_type === "string" &&
			typeof v.p12_compatible === "boolean" &&
			Array.isArray(v.templates) &&
			v.templates.length <= 100,
	},
	// CrowdSec (CrowdSec → Settings), see crowdsec/config.js: generated into the config volume of
	// CrowdSec and the bouncer of NginxionS
	crowdsec: {
		default: crowdsecDefaults,
		validate: (v) => {
			try {
				return JSON.stringify(normalizeCrowdsec(v)) === JSON.stringify(v);
			} catch {
				return false;
			}
		},
	},
	"crowdsec.community": {
		default: () => ({
			enabled: false,
			cleanup: false,
			slot: 0,
			credentials: "",
			synced_on: null,
			attempted_on: null,
			error: "",
		}),
		validate: (v) =>
			typeof v?.enabled === "boolean" && [0, 1].includes(v.slot) && typeof v.credentials === "string",
	},
	// export of this node's decisions for other NginxionS nodes: sha256 of the bearer token, "" = off
	"crowdsec.share": {
		default: () => ({ token_hash: "" }),
		validate: (v) => typeof v?.token_hash === "string" && /^([0-9a-f]{64})?$/.test(v.token_hash),
	},
	// OIDC groups → roles (Administration → Roles), see rbac/index.js
	"rbac.oidc": {
		default: () => ({ claim: "groups", requestScope: false }),
		validate: (v) =>
			typeof v?.claim === "string" &&
			/^[A-Za-z0-9_.:/-]{1,100}$/.test(v.claim) &&
			typeof v?.requestScope === "boolean",
	},
};

const table = (connection = db()) => connection("nginxions_setting");

const definition = (key) => {
	const def = DEFINITIONS[key];
	if (!def) {
		throw new errs.ValidationError(`Unknown NginxionS setting: ${key}`);
	}
	return def;
};

const parse = (value) => (typeof value === "string" ? JSON.parse(value) : value);

/**
 * @param   {string} key
 * @returns {Promise<any>}
 */
const getSetting = async (key, connection) => {
	const def = definition(key);
	const row = await table(connection).where("key", key).first();
	return row ? parse(row.value) : def.default();
};

/**
 * Value the running process uses (env as resolved by envs.sh at container start)
 * @param   {string} key
 * @returns {any}
 */
const getRunningValue = (key) => {
	const def = definition(key);
	return def.env ? envBool(def.env) : undefined;
};

const writeRuntimeEnv = async () => {
	const rows = await table().whereIn(
		"key",
		Object.keys(DEFINITIONS).filter((k) => DEFINITIONS[k].env || DEFINITIONS[k].envMap),
	);
	const lines = rows.flatMap((row) =>
		DEFINITIONS[row.key].envMap ? envLines(parse(row.value)) : [`${DEFINITIONS[row.key].env}=${parse(row.value)}`],
	);
	await mkdir("/data/nginxions", { recursive: true });
	const tmp = `${RUNTIME_ENV_FILE}.tmp`;
	await writeFile(tmp, `${lines.join("\n")}\n`, { mode: 0o600 });
	await rename(tmp, RUNTIME_ENV_FILE);
};

/**
 * @param   {string} key
 * @param   {any}    value
 * @returns {Promise<any>} the stored value
 */
const setSetting = async (key, value, connection) => {
	const def = definition(key);
	if (!def.validate(value)) {
		throw new errs.ValidationError(`Invalid value for ${key}`);
	}
	await table(connection)
		.insert({ key, value: JSON.stringify(value), modified_on: new Date() })
		.onConflict("key")
		.merge();
	if (def.env || def.envMap) {
		await writeRuntimeEnv();
	}
	return value;
};

export { getRunningValue, getSetting, setSetting };

// NginxionS module configuration: read/write/validate the user's choice of protection packs.
//
// The file is small JSON (no dependencies to edit from the CLI on a host without node_modules); the backend
// mounts /data/nginxions and reads the same file. Defaults come from catalog.js; a missing file means the current
// l7-only stack with its existing options. All changes are validated before the atomic rename, so a bad CLI/API
// call cannot leave a half-written policy.
import { mkdir, readFile, rename, stat, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { LAYERS, MODES, MODE_TITLES, PACKS, PROFILES, packIds, profileIds } from "./catalog.js";

export const DEFAULT_PATH = "/data/nginxions/modules.json";
export const CONFIG_VERSION = 1;

export class ModuleError extends Error {
	constructor(message) {
		super(message);
		this.name = "ModuleError";
	}
}

export const configPath = (explicit) => explicit || process.env.NGINXIONS_MODULES_FILE || DEFAULT_PATH;

/** The settings of a pack with every omitted value filled from the schema. */
const defaultSettings = (id) => {
	const pack = PACKS[id];
	const settings = {};
	for (const [key, schema] of Object.entries(pack.settings || {})) {
		if (Object.hasOwn(schema, "default")) settings[key] = schema.default;
	}
	return settings;
};

/** An empty/default entry of a pack (no profile override). */
const offPack = (id) => ({ mode: "off", settings: defaultSettings(id) });

/**
 * Build a configuration from a profile; every known pack is present, the profile's packs get the profile mode.
 * @param {string} profile
 * @returns {{version: number, profile: string, packs: Record<string, {mode: string, settings: Record<string, any>}>}}
 */
export const buildConfig = (profile = "l7-only") => {
	const def = PROFILES[profile];
	if (!def) throw new ModuleError(`Unknown profile: ${profile} (known: ${profileIds().join(", ")})`);
	const packs = {};
	for (const id of packIds()) {
		const mode = def.packs[id] ?? "off";
		packs[id] = { mode, settings: defaultSettings(id) };
	}
	return validateConfig({ version: CONFIG_VERSION, profile, packs });
};

const checkSetting = (packId, key, schema, value) => {
	const where = `${packId}.settings.${key}`;
	switch (schema.type) {
		case "boolean":
			if (typeof value !== "boolean") throw new ModuleError(`${where} must be boolean`);
			return value;
		case "integer":
			if (!Number.isInteger(value)) throw new ModuleError(`${where} must be an integer`);
			if (schema.min !== undefined && value < schema.min)
				throw new ModuleError(`${where} must be >= ${schema.min}`);
			if (schema.max !== undefined && value > schema.max)
				throw new ModuleError(`${where} must be <= ${schema.max}`);
			return value;
		case "number":
			if (typeof value !== "number" || Number.isNaN(value)) throw new ModuleError(`${where} must be a number`);
			if (schema.min !== undefined && value < schema.min)
				throw new ModuleError(`${where} must be >= ${schema.min}`);
			if (schema.max !== undefined && value > schema.max)
				throw new ModuleError(`${where} must be <= ${schema.max}`);
			return value;
		case "enum":
			if (!schema.values.includes(value))
				throw new ModuleError(`${where} must be one of: ${schema.values.join(", ")}`);
			return value;
		case "string":
			if (typeof value !== "string" || value.length > 500)
				throw new ModuleError(`${where} must be a string (<= 500 chars)`);
			return value;
		default:
			throw new ModuleError(`${where}: unsupported schema type ${schema.type}`);
	}
};

/**
 * Validate and return a normalized copy of a configuration. Missing packs/settings are filled with defaults;
 * unknown packs, keys, modes and broken dependencies are errors.
 * @param {any} input
 */
export const validateConfig = (input) => {
	if (!input || typeof input !== "object" || Array.isArray(input))
		throw new ModuleError("Configuration must be an object");
	const version = input.version ?? CONFIG_VERSION;
	if (version !== CONFIG_VERSION) throw new ModuleError(`Unsupported configuration version: ${version}`);
	const profile = input.profile ?? "custom";
	if (profile !== "custom" && !PROFILES[profile])
		throw new ModuleError(`Unknown profile: ${profile} (known: ${profileIds().join(", ")})`);
	const inputPacks = input.packs ?? {};
	if (!inputPacks || typeof inputPacks !== "object" || Array.isArray(inputPacks))
		throw new ModuleError("packs must be an object");
	for (const id of Object.keys(inputPacks)) {
		if (!PACKS[id]) throw new ModuleError(`Unknown module: ${id} (known: ${packIds().join(", ")})`);
	}
	const packs = {};
	for (const id of packIds()) {
		const def = PACKS[id];
		const raw = inputPacks[id] ?? offPack(id);
		if (!raw || typeof raw !== "object" || Array.isArray(raw))
			throw new ModuleError(`${id} must be an object {mode, settings}`);
		const mode = raw.mode ?? def.defaultMode;
		if (!MODES.includes(mode)) throw new ModuleError(`${id}.mode must be one of: ${MODES.join(", ")}`);
		if (!def.modes.includes(mode))
			throw new ModuleError(`${id}.mode "${mode}" is not allowed (allowed: ${def.modes.join(", ")})`);
		const rawSettings = raw.settings ?? {};
		if (!rawSettings || typeof rawSettings !== "object" || Array.isArray(rawSettings))
			throw new ModuleError(`${id}.settings must be an object`);
		const knownSettings = def.settings || {};
		for (const key of Object.keys(rawSettings)) {
			if (!Object.hasOwn(knownSettings, key)) throw new ModuleError(`Unknown setting ${id}.settings.${key}`);
		}
		const settings = defaultSettings(id);
		for (const [key, schema] of Object.entries(knownSettings)) {
			if (Object.hasOwn(rawSettings, key)) settings[key] = checkSetting(id, key, schema, rawSettings[key]);
		}
		packs[id] = { mode, settings };
	}
	const config = { version: CONFIG_VERSION, profile, packs };
	for (const id of packIds()) {
		const pack = packs[id];
		if (pack.mode === "off") continue;
		for (const required of PACKS[id].requires || []) {
			if (packs[required]?.mode === "off") throw new ModuleError(`${id} requires ${required} to be enabled`);
		}
	}
	return config;
};

/**
 * Load a config; a missing file returns the l7-only defaults, an invalid file throws (never silently "off").
 * @param {string} [file]
 */
export const loadConfig = async (file) => {
	const path = configPath(file);
	let text;
	try {
		text = await readFile(path, "utf8");
	} catch (err) {
		if (err.code === "ENOENT") return buildConfig("l7-only");
		throw err;
	}
	let parsed;
	try {
		parsed = JSON.parse(text);
	} catch (err) {
		throw new ModuleError(`${path}: invalid JSON: ${err.message}`);
	}
	return validateConfig(parsed);
};

/** Atomic write with 0600 permissions (the file can contain network topology). */
export const saveConfig = async (file, input) => {
	const path = configPath(file);
	const config = validateConfig(input);
	await mkdir(dirname(path), { recursive: true });
	const tmp = `${path}.${process.pid}.tmp`;
	await writeFile(tmp, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
	await rename(tmp, path);
	return config;
};

/** Cached mtime read for the backend: external CLI changes are picked up on the next request. */
let cached = { path: null, mtimeMs: -1, size: -1, config: null };
export const currentConfig = async (file) => {
	const path = configPath(file);
	try {
		const info = await stat(path);
		if (cached.path === path && cached.mtimeMs === info.mtimeMs && cached.size === info.size && cached.config)
			return cached.config;
	} catch (err) {
		if (err.code === "ENOENT") return buildConfig("l7-only");
		throw err;
	}
	const config = await loadConfig(path);
	const info = await stat(path);
	cached = { path, mtimeMs: info.mtimeMs, size: info.size, config };
	return config;
};

export const isModuleActive = async (id, file) => {
	if (!PACKS[id]) throw new ModuleError(`Unknown module: ${id}`);
	const config = await currentConfig(file);
	return config.packs[id]?.mode !== "off";
};

const clone = (value) => JSON.parse(JSON.stringify(value));

export const setPackMode = (config, id, mode) => {
	const next = clone(config);
	if (!PACKS[id]) throw new ModuleError(`Unknown module: ${id} (known: ${packIds().join(", ")})`);
	if (!PACKS[id].modes.includes(mode))
		throw new ModuleError(`Mode "${mode}" is not allowed for ${id} (allowed: ${PACKS[id].modes.join(", ")})`);
	next.packs[id].mode = mode;
	next.profile = "custom";
	return validateConfig(next);
};

export const setPackSettings = (config, id, values) => {
	const next = clone(config);
	if (!PACKS[id]) throw new ModuleError(`Unknown module: ${id} (known: ${packIds().join(", ")})`);
	const knownSettings = PACKS[id].settings || {};
	for (const key of Object.keys(values)) {
		if (!Object.hasOwn(knownSettings, key)) throw new ModuleError(`Unknown setting ${id}.settings.${key}`);
	}
	for (const [key, schema] of Object.entries(knownSettings)) {
		if (Object.hasOwn(values, key)) next.packs[id].settings[key] = checkSetting(id, key, schema, values[key]);
	}
	next.profile = "custom";
	return validateConfig(next);
};

export const applyProfile = (config, profile, { keepSettings = true } = {}) => {
	if (!PROFILES[profile]) throw new ModuleError(`Unknown profile: ${profile} (known: ${profileIds().join(", ")})`);
	const next = buildConfig(profile);
	if (keepSettings) {
		for (const id of packIds()) {
			if (config?.packs?.[id]?.settings && next.packs[id]) next.packs[id].settings = config.packs[id].settings;
		}
	}
	return validateConfig(next);
};

export const resetPackSettings = (config, id) => {
	if (!PACKS[id]) throw new ModuleError(`Unknown module: ${id}`);
	const next = clone(config);
	next.packs[id].settings = defaultSettings(id);
	return validateConfig(next);
};

export const packSummary = (id, config) => {
	const def = PACKS[id];
	const state = config.packs[id] ?? offPack(id);
	return {
		id,
		layer: def.layer,
		kind: def.kind,
		title: def.title,
		description: def.description,
		status: def.status,
		mode: state.mode,
		modeTitle: MODE_TITLES[state.mode] || state.mode,
		enabled: state.mode !== "off",
		available: def.status === "available",
		modes: def.modes,
		defaultMode: def.defaultMode,
		requires: def.requires || [],
		settings: state.settings,
	};
};

export const describeConfig = (config, file) => ({
	version: config.version,
	profile: config.profile,
	path: configPath(file),
	layers: LAYERS.map((layer) => ({
		...layer,
		modules: packIds()
			.filter((id) => PACKS[id].layer === layer.id)
			.map((id) => packSummary(id, config)),
	})),
	modules: packIds().map((id) => packSummary(id, config)),
	profiles: profileIds().map((id) => ({ id, ...PROFILES[id] })),
	warnings: packIds()
		.filter((id) => PACKS[id].status === "planned" && config.packs[id]?.mode !== "off")
		.map((id) => `${id} is planned: configuration is saved, runtime enforcement is not implemented yet`),
	config,
});

/** Parse a CLI value against a pack setting schema. */
export const parseSettingValue = (id, key, raw) => {
	const schema = PACKS[id]?.settings?.[key];
	if (!schema) throw new ModuleError(`Unknown setting ${id}.settings.${key}`);
	if (schema.type === "boolean") {
		if (raw === "true" || raw === "1" || raw === "on") return true;
		if (raw === "false" || raw === "0" || raw === "off") return false;
		throw new ModuleError(`${id}.${key} must be true or false`);
	}
	if (schema.type === "integer") {
		if (!/^-?\d+$/.test(raw)) throw new ModuleError(`${id}.${key} must be an integer`);
		return Number(raw);
	}
	if (schema.type === "number") {
		const n = Number(raw);
		if (raw.length === 0 || Number.isNaN(n)) throw new ModuleError(`${id}.${key} must be a number`);
		return n;
	}
	return raw;
};

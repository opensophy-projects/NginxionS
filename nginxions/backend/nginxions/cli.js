#!/usr/bin/env node
// NginxionS CLI: choose protection packs, profiles and settings without the GUI.
//
// Works with the local module configuration (/data/nginxions/modules.json in the container, or --config);
// the backend API reads and writes the same file. No external dependencies: runnable on the host with node.
import { LAYERS, MODES, PACKS, PROFILES, packIds, profileIds } from "./modules/catalog.js";
import { edgeRequest, edgeSocket } from "./edge-client.js";
import { renderNftables } from "./modules/nftables.js";
import {
	ModuleError,
	applyProfile,
	buildConfig,
	configPath,
	describeConfig,
	loadConfig,
	packSummary,
	parseSettingValue,
	resetPackSettings,
	saveConfig,
	setPackMode,
	setPackSettings,
	validateConfig,
} from "./modules/store.js";
import { readFile } from "node:fs/promises";

const USAGE = `Использование: nginxions [--config <file>] [--json] <команда> [аргументы]

Команды:
  modules [--all|--enabled]          список модулей и их режимов
  module show <id>                   подробности модуля и его настроек
  module enable <id>                 включить модуль (режим по умолчанию)
  module disable <id>                выключить модуль (mode=off)
  module mode <id> <mode>            режим: off | learn | monitor | prevent
  module set <id> <key>=<value> ...  изменить параметры модуля
  analytics [status|on|off]          быстрый переключатель аналитики
  layers                             сводка по уровням L2–L7
  profile list                       доступные профили
  profile show <name>                что включит профиль
  profile apply <name> [--dry-run]   применить профиль (настройки сохраняются)
  learning show                      настройки обучения
  learning set <key>=<value> ...     изменить learn-параметры (shadowDays, minSamples, maxFpr, autoPromote)
  learn start <module>               перевести модуль в режим learn
  learn promote <module>             перевести модуль в режим prevent
  learn stop <module>                перевести модуль в режим monitor
  learn reset [module]               сбросить настройки обучения
  config path|show|validate          путь, содержимое и проверка конфигурации
  render [nftables]                  предпросмотр правил nftables для включённых L3/L4-пакетов
  doctor                             проверка конфигурации и предупреждения
  edge status                        состояние nginxions-edge (ревизия, pending, баны)
  edge plan                          показать план nftables от edge
  edge apply|confirm|rollback|rollback-pending  транзакционное применение правил edge
  edge bans                          активные баны
  edge ban <ip> [--ttl <сек>] [--reason <текст>]  забанить IP (по умолчанию 3600с)
  edge unban <ip>                    снять бан

Глобальные флаги: --config <file> (или NGINXIONS_MODULES_FILE), --socket <file>
(или NGINXIONS_EDGE_SOCKET, по умолчанию /run/nginxions-edge/edge.sock), --json, --dry-run, --help`;

class CliError extends Error {}

const parseArgs = (argv) => {
	const out = { flags: {}, rest: [] };
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (arg === "--json") out.flags.json = true;
		else if (arg === "--dry-run") out.flags.dryRun = true;
		else if (arg === "--all") out.flags.all = true;
		else if (arg === "--enabled") out.flags.enabled = true;
		else if (arg === "--help" || arg === "-h") out.flags.help = true;
		else if (arg === "--config") {
			out.flags.config = argv[++i];
			if (!out.flags.config) throw new CliError("--config requires a path");
		} else if (arg.startsWith("--config=")) out.flags.config = arg.slice("--config=".length);
		else if (arg === "--socket") {
			out.flags.socket = argv[++i];
			if (!out.flags.socket) throw new CliError("--socket requires a path");
		} else if (arg.startsWith("--socket=")) out.flags.socket = arg.slice("--socket=".length);
		else out.rest.push(arg);
	}
	return out;
};

const requireArg = (args, index, name) => {
	if (args[index] === undefined) throw new CliError(`Не хватает аргумента: ${name}`);
	return args[index];
};

const parsePairs = (args, start, what) => {
	const pairs = args.slice(start);
	if (!pairs.length) throw new CliError(`${what}: нужен ключ=значение`);
	const values = {};
	for (const pair of pairs) {
		const eq = pair.indexOf("=");
		if (eq <= 0) throw new CliError(`Ожидается key=value, получено: ${pair}`);
		values[pair.slice(0, eq)] = pair.slice(eq + 1);
	}
	return values;
};

const printTable = (rows, headers) => {
	const widths = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => String(r[i] ?? "").length)));
	const line = (cells) => cells.map((cell, i) => String(cell ?? "").padEnd(widths[i])).join("  ");
	console.log(line(headers));
	console.log(widths.map((w) => "-".repeat(w)).join("  "));
	for (const row of rows) console.log(line(row));
};

const plannedWarning = (config) =>
	packIds()
		.filter((id) => PACKS[id].status === "planned" && config.packs[id]?.mode !== "off")
		.map((id) => `${id}: режим ${config.packs[id].mode} сохранён, но сетевое исполнение ещё не реализовано`);

const printWarnings = (config) => {
	for (const warning of plannedWarning(config)) console.error(`warning: ${warning}`);
};

const output = (flags, value, render) => {
	if (flags.json) console.log(JSON.stringify(value, null, 2));
	else render(value);
};

const load = (flags) => loadConfig(flags.config);

const save = async (flags, config, message) => {
	const result = flags.dryRun ? validateConfig(config) : await saveConfig(flags.config, config);
	if (!flags.dryRun) printWarnings(result);
	if (flags.json) console.log(JSON.stringify(describeConfig(result, flags.config), null, 2));
	else {
		console.log(`${flags.dryRun ? "план (не записано)" : "сохранено"}: ${message}`);
		for (const warning of plannedWarning(result)) console.error(`warning: ${warning}`);
	}
	return result;
};

const cmdModules = async (flags) => {
	const config = await load(flags);
	const list = flags.enabled ? packIds().filter((id) => config.packs[id].mode !== "off") : packIds();
	if (flags.json) {
		output(
			flags,
			list.map((id) => packSummary(id, config)),
			() => {},
		);
		return;
	}
	printTable(
		list.map((id) => {
			const p = packSummary(id, config);
			return [p.id, p.layer, p.status, p.mode, p.title];
		}),
		["ID", "L", "Статус", "Режим", "Что защищает"],
	);
	printWarnings(config);
};

const cmdModuleShow = async (flags, args) => {
	const id = requireArg(args, 0, "module id");
	const config = await load(flags);
	if (!PACKS[id]) throw new CliError(`Неизвестный модуль: ${id}`);
	const p = packSummary(id, config);
	output(flags, p, () => {
		console.log(`${p.id} — ${p.title}`);
		console.log(`Уровень: ${p.layer}; статус: ${p.status}; режим: ${p.mode} (${p.modeTitle})`);
		console.log(p.description);
		if (p.requires.length) console.log(`Зависит от: ${p.requires.join(", ")}`);
		console.log(`Доступные режимы: ${p.modes.join(", ")}`);
		if (Object.keys(p.settings).length) {
			console.log("Настройки:");
			for (const [key, value] of Object.entries(p.settings)) {
				const schema = PACKS[id].settings[key];
				const range =
					schema.type === "enum"
						? ` (${schema.values.join("|")})`
						: schema.min !== undefined || schema.max !== undefined
							? ` (${schema.min ?? "..."}..${schema.max ?? "..."})`
							: "";
				console.log(`  ${key}=${JSON.stringify(value)} — ${schema.title || schema.type}${range}`);
			}
		}
	});
};

const cmdModuleEnable = async (flags, args, enabled) => {
	const id = requireArg(args, 0, "module id");
	if (!PACKS[id]) throw new CliError(`Неизвестный модуль: ${id}`);
	const config = await load(flags);
	const mode = enabled ? PACKS[id].defaultMode : "off";
	const next = setPackMode(config, id, mode);
	await save(flags, next, `${id} -> ${mode}`);
};

const cmdModuleMode = async (flags, args) => {
	const id = requireArg(args, 0, "module id");
	const mode = requireArg(args, 1, "mode");
	if (!MODES.includes(mode)) throw new CliError(`Режим должен быть одним из: ${MODES.join(", ")}`);
	const config = await load(flags);
	await save(flags, setPackMode(config, id, mode), `${id} -> ${mode}`);
};

const cmdModuleSet = async (flags, args) => {
	const id = requireArg(args, 0, "module id");
	if (!PACKS[id]) throw new CliError(`Неизвестный модуль: ${id}`);
	const pairs = parsePairs(args, 1, "module set");
	const values = {};
	for (const [key, raw] of Object.entries(pairs)) values[key] = parseSettingValue(id, key, raw);
	const config = await load(flags);
	await save(flags, setPackSettings(config, id, values), `${id}: ${Object.keys(values).join(", ")}`);
};

const cmdAnalytics = async (flags, args) => {
	const action = args[0] || "status";
	if (!["status", "on", "off"].includes(action)) throw new CliError("analytics: status | on | off");
	const config = await load(flags);
	if (action === "status") {
		const p = packSummary("analytics", config);
		output(flags, p, () => console.log(`analytics: ${p.mode} (${p.modeTitle})`));
		return;
	}
	const next = setPackMode(config, "analytics", action === "on" ? "monitor" : "off");
	await save(flags, next, `analytics -> ${next.packs.analytics.mode}`);
};

const cmdLayers = async (flags) => {
	const config = await load(flags);
	const rows = LAYERS.map((layer) => {
		const packs = packIds()
			.filter((id) => PACKS[id].layer === layer.id)
			.map((id) => packSummary(id, config));
		const active =
			packs
				.filter((p) => p.enabled)
				.map((p) => `${p.id}:${p.mode}`)
				.join(", ") || "—";
		const planned = packs.some((p) => p.status === "planned" && p.enabled) ? "есть planned" : "";
		return [layer.id, layer.title, active, planned];
	});
	if (flags.json) output(flags, rows, () => {});
	else printTable(rows, ["L", "Уровень", "Активные модули", "Примечание"]);
};

const cmdProfile = async (flags, args) => {
	const action = args[0] || "list";
	if (action === "list") {
		const rows = profileIds().map((id) => [id, PROFILES[id].title, PROFILES[id].description]);
		if (flags.json) output(flags, rows, () => {});
		else printTable(rows, ["Профиль", "Название", "Что включает"]);
		return;
	}
	if (action === "show") {
		const name = requireArg(args, 1, "profile");
		if (!PROFILES[name]) throw new CliError(`Неизвестный профиль: ${name}`);
		const def = PROFILES[name];
		if (flags.json) output(flags, { id: name, ...def }, () => {});
		else {
			console.log(`${name} — ${def.title}`);
			console.log(def.description);
			for (const [id, mode] of Object.entries(def.packs)) {
				const p = PACKS[id];
				console.log(`  ${id} (${p.layer}, ${p.status}) -> ${mode}`);
			}
		}
		return;
	}
	if (action === "apply") {
		const name = requireArg(args, 1, "profile");
		const config = await load(flags);
		const next = applyProfile(config, name);
		await save(flags, next, `профиль ${name}`);
		return;
	}
	throw new CliError("profile: list | show <name> | apply <name>");
};

const cmdLearning = async (flags, args) => {
	const action = args[0] || "show";
	const config = await load(flags);
	if (action === "show") {
		const p = packSummary("learning", config);
		output(flags, p, () => {
			console.log(`learning: ${p.mode} (${p.modeTitle})`);
			for (const [key, value] of Object.entries(p.settings)) console.log(`  ${key}=${JSON.stringify(value)}`);
		});
		return;
	}
	if (action === "set") {
		const pairs = parsePairs(args, 1, "learning set");
		const values = {};
		for (const [key, raw] of Object.entries(pairs)) values[key] = parseSettingValue("learning", key, raw);
		await save(flags, setPackSettings(config, "learning", values), `learning: ${Object.keys(values).join(", ")}`);
		return;
	}
	throw new CliError("learning: show | set key=value ...");
};

const cmdLearn = async (flags, args) => {
	const action = args[0];
	const id = args[1];
	const config = await load(flags);
	if (action === "reset") {
		let next = config;
		for (const p of id ? [id] : packIds()) next = resetPackSettings(next, p);
		await save(flags, next, id ? `learning reset ${id}` : "learning reset");
		return;
	}
	if (!["start", "promote", "stop"].includes(action))
		throw new CliError("learn: start|promote|stop <module> | reset [module]");
	const moduleId = requireArg(args, 1, "module id");
	if (!PACKS[moduleId]) throw new CliError(`Неизвестный модуль: ${moduleId}`);
	const mode = action === "start" ? "learn" : action === "promote" ? "prevent" : "monitor";
	if (!PACKS[moduleId].modes.includes(mode))
		throw new CliError(`${moduleId} не поддерживает режим ${mode} (доступно: ${PACKS[moduleId].modes.join(", ")})`);
	await save(flags, setPackMode(config, moduleId, mode), `${moduleId} -> ${mode}`);
};

const cmdConfig = async (flags, args) => {
	const action = args[0] || "show";
	if (action === "path") {
		console.log(configPath(flags.config));
		return;
	}
	if (action === "show") {
		const config = await load(flags);
		output(flags, config, () => console.log(JSON.stringify(config, null, 2)));
		return;
	}
	if (action === "validate") {
		const file = configPath(flags.config);
		try {
			const text = await readFile(file, "utf8");
			const config = validateConfig(JSON.parse(text));
			if (flags.json) output(flags, { ok: true, file, config }, () => {});
			else
				console.log(
					`OK: ${file} (${profileIds().length} profiles, ${Object.keys(config.packs).length} modules)`,
				);
		} catch (err) {
			if (err.code === "ENOENT") {
				buildConfig("l7-only");
				if (flags.json) output(flags, { ok: true, file, defaults: true }, () => {});
				else console.log(`OK: ${file} отсутствует, будут использованы настройки по умолчанию (l7-only)`);
				return;
			}
			throw err;
		}
		return;
	}
	if (action === "reset") {
		const next = buildConfig("l7-only");
		await save(flags, next, "сброс к l7-only");
		return;
	}
	throw new CliError("config: path | show | validate | reset");
};

const cmdRender = async (flags, args) => {
	const kind = args[0] || "nftables";
	if (kind !== "nftables") throw new CliError("render: поддерживается только nftables");
	const config = await load(flags);
	const text = renderNftables(config);
	if (flags.json) output(flags, { kind, content: text }, () => {});
	else process.stdout.write(text);
};

const cmdDoctor = async (flags) => {
	const config = await load(flags);
	const d = describeConfig(config);
	const problems = [];
	if (d.warnings.length) problems.push(...d.warnings.map((w) => `warning: ${w}`));
	const active = d.modules.filter((m) => m.enabled).map((m) => `${m.id}:${m.mode}`);
	const report = {
		ok: true,
		path: configPath(flags.config),
		profile: config.profile,
		active,
		warnings: d.warnings,
		available: d.modules.filter((m) => m.available).map((m) => m.id),
		planned: d.modules.filter((m) => !m.available).map((m) => m.id),
	};
	if (flags.json) output(flags, report, () => {});
	else {
		console.log(`конфигурация: ${report.path}`);
		console.log(`профиль: ${report.profile}`);
		console.log(`активно: ${active.join(", ") || "—"}`);
		console.log(`доступно сейчас: ${report.available.join(", ")}`);
		console.log(`запланировано: ${report.planned.join(", ")}`);
		for (const p of problems) console.log(p);
	}
	if (!report.ok) process.exitCode = 1;
};

const edgeCall = async (flags, method, path, body) => {
	const socket = edgeSocket(flags);
	let res;
	try {
		res = await edgeRequest(method, path, body, { socketPath: socket });
	} catch (err) {
		throw new CliError(`edge (${socket}): ${err?.message || err}`);
	}
	if (res.status < 200 || res.status >= 300) {
		const message = res.data?.error?.message || `HTTP ${res.status}`;
		throw new CliError(`edge: ${message}`);
	}
	return res.data;
};

const shortRev = (rev) => (rev ? rev.slice(0, 12) : "—");

const cmdEdge = async (flags, args) => {
	const action = args[0];
	const rest = args.slice(1);
	if (!action) throw new CliError("edge: status|plan|apply|confirm|rollback|rollback-pending|bans|ban|unban");
	if (action === "status") {
		const st = await edgeCall(flags, "GET", "/status");
		output(flags, st, (s) => {
			console.log(`ревизия: ${shortRev(s.current?.revision)}`);
			if (s.pending) console.log(`pending: ${shortRev(s.pending.revision)} до ${s.pendingUntil || "?"}`);
			console.log(`банов: ${Object.keys(s.bans || {}).length}`);
			if (s.lastError) console.log(`ошибка: ${s.lastError}`);
		});
		return;
	}
	if (action === "plan") {
		const p = await edgeCall(flags, "GET", "/plan");
		output(flags, p, (plan) => process.stdout.write(plan.nftables || ""));
		return;
	}
	if (action === "apply") {
		const d = await edgeCall(flags, "POST", "/apply");
		output(flags, d, (res) => {
			console.log(`применено: ${shortRev(res.ruleset?.revision)}`);
			console.log(res.pendingUntil ? `подтвердите до ${res.pendingUntil}` : "без изменений");
		});
		return;
	}
	if (action === "confirm" || action === "rollback" || action === "rollback-pending") {
		const d = await edgeCall(flags, "POST", `/${action}`);
		output(flags, d, () => console.log("ok"));
		return;
	}
	if (action === "bans") {
		const d = await edgeCall(flags, "GET", "/bans");
		output(flags, d, (res) => {
			const bans = Object.values(res.bans || {});
			if (!bans.length) {
				console.log("банов нет");
				return;
			}
			printTable(
				bans.map((b) => [b.ip, b.expiresAt, b.reason]),
				["IP", "Истекает", "Причина"],
			);
		});
		return;
	}
	if (action === "ban") {
		const ip = rest[0];
		if (!ip) throw new CliError("edge ban: нужен IP");
		let ttl = 3600;
		let reason = "manual";
		for (let i = 1; i < rest.length; i++) {
			const arg = rest[i];
			if (arg === "--ttl") {
				ttl = Number(rest[++i]);
				if (!Number.isInteger(ttl) || ttl <= 0)
					throw new CliError("edge ban: --ttl должен быть целым числом секунд > 0");
			} else if (arg === "--reason") {
				reason = requireArg(rest, ++i, "причина бана");
			} else throw new CliError(`edge ban: неизвестный аргумент: ${arg}`);
		}
		const d = await edgeCall(flags, "POST", "/bans", { ip, ttlSeconds: ttl, reason });
		output(flags, d, (ban) => console.log(`забанен ${ban.ip} до ${ban.expiresAt} (${ban.reason})`));
		return;
	}
	if (action === "unban") {
		const ip = rest[0];
		if (!ip) throw new CliError("edge unban: нужен IP");
		const d = await edgeCall(flags, "DELETE", `/bans/${encodeURIComponent(ip)}`);
		output(flags, d, () => console.log(`разбанен ${ip}`));
		return;
	}
	throw new CliError("edge: status|plan|apply|confirm|rollback|rollback-pending|bans|ban|unban");
};

const main = async () => {
	const { flags, rest } = parseArgs(process.argv.slice(2));
	if (flags.help || !rest.length) {
		console.log(USAGE);
		return;
	}
	const [cmd, ...args] = rest;
	switch (cmd) {
		case "help":
		case "--help":
			console.log(USAGE);
			break;
		case "modules":
			await cmdModules(flags);
			break;
		case "module":
			if (args[0] === "list") await cmdModules(flags);
			else if (args[0] === "show") await cmdModuleShow(flags, args.slice(1));
			else if (args[0] === "enable") await cmdModuleEnable(flags, args.slice(1), true);
			else if (args[0] === "disable") await cmdModuleEnable(flags, args.slice(1), false);
			else if (args[0] === "mode") await cmdModuleMode(flags, args.slice(1));
			else if (args[0] === "set") await cmdModuleSet(flags, args.slice(1));
			else throw new CliError("module: show|enable|disable|mode|set ...");
			break;
		case "analytics":
			await cmdAnalytics(flags, args);
			break;
		case "layers":
			await cmdLayers(flags);
			break;
		case "profile":
			await cmdProfile(flags, args);
			break;
		case "learning":
			await cmdLearning(flags, args);
			break;
		case "learn":
			await cmdLearn(flags, args);
			break;
		case "config":
			await cmdConfig(flags, args);
			break;
		case "render":
			await cmdRender(flags, args);
			break;
		case "doctor":
			await cmdDoctor(flags);
			break;
		case "edge":
			await cmdEdge(flags, args);
			break;
		default:
			throw new CliError(`Неизвестная команда: ${cmd}\n\n${USAGE}`);
	}
};

main().catch((err) => {
	const message = err instanceof ModuleError || err instanceof CliError ? err.message : err?.message || String(err);
	if (process.argv.includes("--json")) console.error(JSON.stringify({ ok: false, error: message }));
	else console.error(`error: ${message}`);
	process.exitCode = 1;
});

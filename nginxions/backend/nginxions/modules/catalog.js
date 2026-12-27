// NginxionS protection packs: the catalog of independently switchable protection layers.
//
// A pack is a unit a user can turn on/off and configure without changing the rest of the stack. Every pack has a
// status ("available" is enforced by the running stack, "planned" is a catalog entry for the NGFW layers that are
// still being implemented), an OSI layer, allowed modes (off/learn/monitor/prevent) and a small schema of settings.
// The descriptor is shared by the CLI, the API and the future GUI. It has no dependencies: the CLI should work on a
// host without node_modules.

export const LAYERS = [
	{ id: "L2", title: "L2 — канальный", description: "ARP/NDP/DHCP/VLAN/MAC на управляемом сегменте" },
	{ id: "L3", title: "L3 — сетевой", description: "IP spoofing, фрагменты, ICMP, маршрутизация" },
	{ id: "L4", title: "L4 — транспортный", description: "SYN/UDP флуд, сканирование, conntrack, лимиты" },
	{ id: "L5", title: "L5 — сеансовый", description: "TLS-сессии, версии, отпечатки, сертификаты" },
	{ id: "L6", title: "L6 — представления", description: "TLS/HTTP-парсеры, лимиты разбора и данные" },
	{ id: "L7", title: "L7 — прикладной", description: "WAF, API, файлы, DNS, поведение" },
	{ id: "cross", title: "Сквозные", description: "Аналитика, обучение, уведомления, egress" },
];

export const MODES = ["off", "learn", "monitor", "prevent"];
export const MODE_TITLES = {
	off: "выключен",
	learn: "обучение без блокировки",
	monitor: "наблюдение и события",
	prevent: "блокировка",
};

const s = (type, extra = {}) => ({ type, ...extra });

export const PACKS = {
	analytics: {
		layer: "cross",
		kind: "observability",
		title: "Аналитика и события",
		description:
			"Аналитика запросов и событий, графики, отчёты. Можно отключить, чтобы не хранить и не считать аналитику.",
		status: "available",
		modes: ["off", "monitor"],
		defaultMode: "monitor",
		settings: {
			requestRetentionDays: s("integer", { min: 1, max: 90, default: 7, title: "Хранить запросы, дней" }),
			eventRetentionDays: s("integer", { min: 1, max: 365, default: 30, title: "Хранить события, дней" }),
		},
	},
	"l7-waf": {
		layer: "L7",
		kind: "protection",
		title: "WAAP / WAF open-appsec",
		description: "ML-WAF, IPS-сигнатуры, виртуальные патчи, политики и правила по хостам.",
		status: "available",
		modes: ["off", "learn", "monitor", "prevent"],
		defaultMode: "prevent",
		requires: [],
		settings: {
			failOpen: s("boolean", { default: true, title: "Fail-open при недоступном агенте" }),
			failOpenTimeoutMs: s("integer", { min: 10, max: 10000, default: 50, title: "Тайм-аут fail-open, мс" }),
			sourceBanEnabled: s("boolean", { default: false, title: "Бан источника агентом" }),
		},
	},
	crowdsec: {
		layer: "L7",
		kind: "protection",
		title: "CrowdSec (локальный)",
		description: "Опциональная интеграция: локальные сценарии, баны, AppSec и обмен решениями без облака.",
		status: "available",
		modes: ["off", "learn", "monitor", "prevent"],
		defaultMode: "monitor",
		requires: [],
		settings: {
			bouncer: s("boolean", { default: false, title: "Bouncer в nginx" }),
			appsec: s("boolean", { default: false, title: "CrowdSec AppSec" }),
			banDurationMinutes: s("integer", { min: 1, max: 10080, default: 10, title: "Длительность бана, мин" }),
		},
	},
	"file-security": {
		layer: "L7",
		kind: "protection",
		title: "File Security (ClamAV)",
		description: "Опциональная интеграция: проверка загрузок через ClamAV и карантин до передачи приложению.",
		status: "available",
		modes: ["off", "monitor", "prevent"],
		defaultMode: "prevent",
		requires: ["l7-waf"],
		settings: {
			onlineUpdates: s("boolean", { default: false, title: "Онлайн-обновление сигнатур" }),
		},
	},
	learning: {
		layer: "cross",
		kind: "observability",
		title: "Обучение и baseline",
		description: "Сбор нормальной картины трафика по уровням, shadow-детекты и повышение правил до блокировки.",
		status: "available",
		modes: ["off", "learn", "monitor"],
		defaultMode: "learn",
		requires: [],
		settings: {
			shadowDays: s("integer", { min: 1, max: 90, default: 7, title: "Shadow-период, дней" }),
			minSamples: s("integer", { min: 10, max: 1000000, default: 1000, title: "Минимум наблюдений" }),
			maxFpr: s("number", { min: 0, max: 1, default: 0.0001, title: "Допустимый FPR" }),
			autoPromote: s("boolean", { default: false, title: "Автоповышение после shadow-периода" }),
		},
	},
	notifications: {
		layer: "cross",
		kind: "observability",
		title: "Уведомления",
		description: "E-mail, webhook, Telegram-каналы и правила уведомлений.",
		status: "available",
		modes: ["off", "monitor"],
		defaultMode: "monitor",
		requires: [],
		settings: {},
	},
	"l2-guard": {
		layer: "L2",
		kind: "protection",
		title: "L2 guard",
		description: "eBPF/TC на своём bridge/NIC: ARP/NDP spoof, rogue DHCP/RA, MAC flood/spoof, VLAN filter.",
		status: "planned",
		modes: MODES,
		defaultMode: "monitor",
		requires: [],
		settings: {
			arpGuard: s("boolean", { default: true, title: "ARP/NDP guard" }),
			dhcpGuard: s("boolean", { default: true, title: "Защита от rogue DHCP/RA" }),
			macLimit: s("integer", { min: 1, max: 10000, default: 32, title: "Лимит MAC на порт" }),
			vlanFilter: s("boolean", { default: true, title: "Фильтрация VLAN-тегов" }),
		},
	},
	"l3-guard": {
		layer: "L3",
		kind: "protection",
		title: "L3 guard",
		description:
			"XDP/nftables: source spoofing, uRPF, фрагменты, IP options, ICMP-политика, IPv6 RA/ND. Исполняется nginxions-edge на хосте.",
		status: "available",
		modes: MODES,
		defaultMode: "monitor",
		requires: [],
		settings: {
			xdp: s("boolean", { default: true, title: "Ранний XDP-фильтр" }),
			rpFilter: s("enum", { values: ["off", "loose", "strict"], default: "strict", title: "uRPF" }),
			fragmentGuard: s("boolean", { default: true, title: "Защита от фрагментов" }),
			icmpRatePerSec: s("integer", { min: 1, max: 100000, default: 100, title: "ICMP в секунду на IP" }),
			ipv6Guard: s("boolean", { default: true, title: "IPv6 RA/ND/extension guard" }),
		},
	},
	"l4-flow": {
		layer: "L4",
		kind: "protection",
		title: "L4 flow",
		description:
			"nftables/XDP: SYN/UDP флуд, port scan, лимиты соединений, conntrack, synproxy и ban set. Исполняется nginxions-edge на хосте.",
		status: "available",
		modes: MODES,
		defaultMode: "monitor",
		requires: [],
		settings: {
			synproxy: s("boolean", { default: true, title: "SYN proxy/cookies" }),
			maxNewConnectionsPerSec: s("integer", {
				min: 1,
				max: 1000000,
				default: 200,
				title: "Новых соединений/с на IP",
			}),
			synFloodPps: s("integer", { min: 1, max: 10000000, default: 20000, title: "Порог SYN/с" }),
			portScanThreshold: s("integer", {
				min: 1,
				max: 65536,
				default: 20,
				title: "Портов для детекта сканирования",
			}),
			conntrackMax: s("integer", { min: 1000, max: 10000000, default: 200000, title: "Максимум conntrack" }),
			banDurationMinutes: s("integer", { min: 1, max: 10080, default: 10, title: "Бан, мин" }),
		},
	},
	"l5-tls": {
		layer: "L5",
		kind: "protection",
		title: "TLS metadata",
		description: "Политики TLS, JA3/JA4, SNI, сертификаты и ограничения рукопожатий.",
		status: "planned",
		modes: MODES,
		defaultMode: "monitor",
		requires: [],
		settings: {
			minVersion: s("enum", { values: ["TLS1.2", "TLS1.3"], default: "TLS1.2", title: "Минимальная версия TLS" }),
			ja3: s("boolean", { default: true, title: "Сбор JA3" }),
			ja4: s("boolean", { default: true, title: "Сбор JA4" }),
			hsts: s("boolean", { default: true, title: "HSTS" }),
			renegotiation: s("boolean", { default: false, title: "Разрешить renegotiation" }),
		},
	},
	"l6-guard": {
		layer: "L6",
		kind: "protection",
		title: "HTTP/1-2-3 guard",
		description: "Проверка сырых кадров до разбора nginx, лимиты парсеров, decompression/JSON/XML/multipart.",
		status: "planned",
		modes: MODES,
		defaultMode: "monitor",
		requires: [],
		settings: {
			http1: s("boolean", { default: true, title: "Guard HTTP/1" }),
			http2: s("boolean", { default: true, title: "Guard HTTP/2" }),
			http3: s("boolean", { default: false, title: "Guard HTTP/3" }),
			maxDecompressionRatio: s("number", { min: 1, max: 10000, default: 100, title: "Максимальная распаковка" }),
			maxJsonDepth: s("integer", { min: 1, max: 1000, default: 64, title: "Глубина JSON" }),
		},
	},
	"sandbox-nginx": {
		layer: "L7",
		kind: "protection",
		title: "Песочница nginx",
		description: "Seccomp и Landlock в рабочем процессе nginx: эксплойт не получает execve и доступ к файлам.",
		status: "planned",
		modes: ["off", "monitor", "prevent"],
		defaultMode: "monitor",
		requires: [],
		settings: {
			seccomp: s("boolean", { default: true, title: "Seccomp-фильтр" }),
			landlock: s("boolean", { default: true, title: "Landlock" }),
		},
	},
	"ids-ips": {
		layer: "L3–L7",
		kind: "protection",
		title: "IDS/IPS (Suricata)",
		description:
			"Опциональная интеграция: Suricata на nginxions-edge (AF_PACKET IDS или NFQUEUE fail-open IPS), EVE и баны. Собирается отдельно с тегом suricata.",
		status: "available",
		modes: MODES,
		defaultMode: "monitor",
		requires: [],
		settings: {
			engine: s("enum", { values: ["suricata"], default: "suricata", title: "Движок" }),
			inline: s("boolean", { default: false, title: "Inline-блокировка" }),
			ruleSet: s("string", { default: "et-open", title: "Набор правил" }),
		},
	},
	"dns-guard": {
		layer: "L7",
		kind: "protection",
		title: "DNS guard",
		description: "Управляемый резолвер, DNSSEC/RPZ, DGA, DNS-туннели, rebinding и ограничение DoH/DoT.",
		status: "planned",
		modes: MODES,
		defaultMode: "monitor",
		requires: [],
		settings: {
			dnssec: s("boolean", { default: true, title: "DNSSEC" }),
			rpz: s("boolean", { default: true, title: "RPZ-политика" }),
			dga: s("boolean", { default: true, title: "Детект DGA" }),
			tunnels: s("boolean", { default: true, title: "Детект DNS-туннелей" }),
			entropyThreshold: s("number", { min: 0, max: 8, default: 5, title: "Порог энтропии" }),
		},
	},
	behavior: {
		layer: "cross",
		kind: "protection",
		title: "Поведение и risk engine",
		description: "Временные ряды и граф сущностей: 404-волны, разнообразие путей, энтропия, drift.",
		status: "planned",
		modes: MODES,
		defaultMode: "monitor",
		requires: ["analytics"],
		settings: {
			windowSeconds: s("integer", { min: 10, max: 3600, default: 300, title: "Окно, с" }),
			riskThreshold: s("number", { min: 0, max: 100, default: 70, title: "Порог риска" }),
			autoBlock: s("boolean", { default: false, title: "Автоблокировка" }),
		},
	},
	"egress-guard": {
		layer: "L3/L4",
		kind: "protection",
		title: "Egress guard",
		description:
			"Default-deny исходящего трафика и allowlist направлений/сервисов по зонам (egress в network.json). Исполняется nginxions-edge на хосте.",
		status: "available",
		modes: MODES,
		defaultMode: "monitor",
		requires: [],
		settings: {
			defaultDeny: s("boolean", { default: true, title: "Запрет всего исходящего по умолчанию" }),
		},
	},
	telemetry: {
		layer: "cross",
		kind: "observability",
		title: "Сетевая телеметрия",
		description: "Zeek/flow-журналы, pcap по требованию, холодный анализ и признаки для ML.",
		status: "planned",
		modes: ["off", "monitor"],
		defaultMode: "monitor",
		requires: [],
		settings: {
			zeek: s("boolean", { default: true, title: "Zeek-журналы" }),
			pcap: s("boolean", { default: false, title: "Захват pcap" }),
			retentionDays: s("integer", { min: 1, max: 365, default: 7, title: "Хранить телеметрию, дней" }),
		},
	},
};

export const PROFILES = {
	"l7-only": {
		title: "L7-only",
		description:
			"Ядро L7: аналитика, open-appsec WAAP, обучение и уведомления; внешние интеграции и сетевые уровни выключены.",
		packs: {
			analytics: "monitor",
			"l7-waf": "prevent",
			learning: "learn",
			notifications: "monitor",
		},
	},
	sensor: {
		title: "Sensor (наблюдение)",
		description:
			"Только сенсор: телеметрия и детекторы ядра в monitor/learn, без блокировки и без внешних интеграций.",
		packs: {
			analytics: "monitor",
			telemetry: "monitor",
			learning: "learn",
			"l2-guard": "monitor",
			"l3-guard": "monitor",
			"l4-flow": "monitor",
			"l5-tls": "monitor",
			"l6-guard": "monitor",
			"dns-guard": "monitor",
			behavior: "monitor",
		},
	},
	"net-guard": {
		title: "Net-guard (L2–L4)",
		description: "Сетевой шлюз без L7: L2/L3/L4, egress, аналитика и телеметрия.",
		packs: {
			analytics: "monitor",
			telemetry: "monitor",
			learning: "learn",
			"l2-guard": "prevent",
			"l3-guard": "prevent",
			"l4-flow": "prevent",
			"egress-guard": "prevent",
		},
	},
	edge: {
		title: "Edge (L2–L7)",
		description:
			"Ядро NGFW: open-appsec WAAP и guard без внешних интеграций (CrowdSec/Suricata/ClamAV включаются отдельно).",
		packs: {
			analytics: "monitor",
			"l7-waf": "prevent",
			learning: "learn",
			notifications: "monitor",
			telemetry: "monitor",
			"l2-guard": "prevent",
			"l3-guard": "prevent",
			"l4-flow": "prevent",
			"l5-tls": "prevent",
			"l6-guard": "prevent",
			"sandbox-nginx": "prevent",
			"dns-guard": "prevent",
			"egress-guard": "prevent",
		},
	},
	"edge-full": {
		title: "Edge-full (L2–L7 + поведение)",
		description: "Ядро Edge + поведение и классификация приложений; без внешних интеграций.",
		packs: {
			analytics: "monitor",
			"l7-waf": "prevent",
			learning: "learn",
			notifications: "monitor",
			telemetry: "monitor",
			"l2-guard": "prevent",
			"l3-guard": "prevent",
			"l4-flow": "prevent",
			"l5-tls": "prevent",
			"l6-guard": "prevent",
			"sandbox-nginx": "prevent",
			"dns-guard": "prevent",
			behavior: "monitor",
			"egress-guard": "prevent",
		},
	},
	host: {
		title: "Host",
		description: "Локальный узел: egress и локальный L4-контроль без L7-прокси.",
		packs: {
			analytics: "monitor",
			learning: "learn",
			"l4-flow": "monitor",
			"egress-guard": "prevent",
		},
	},
};

export const packIds = () => Object.keys(PACKS);
export const profileIds = () => Object.keys(PROFILES);

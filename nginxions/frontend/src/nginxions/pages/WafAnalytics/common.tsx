// Parts of Analytics shared by its tabs: the period, tab and filters in the address (a link opens the same view),
// panels, top lists whose rows add a filter (the filter button of the Cloudflare lists), labels of the axis.
import cn from "classnames";
import { useSearchParams } from "react-router-dom";
import { intl } from "src/locale";
import type { AnalyticsPeriod, TopRow, TrafficFilters, TrafficTab } from "../../api";
import { useState } from "react";
import { IconSortAscending, IconSortDescending } from "@tabler/icons-react";
import { CountryFlag } from "../../ui/charts/CountryFlag";
import { countryName, formatCount } from "../../ui/charts/format";
import { InfoTip, infoOfNode } from "../../ui/InfoTip";
import styles from "./Analytics.module.css";

export const t = (id: string, values?: Record<string, any>) => intl.formatMessage({ id }, values);

export const PERIODS: AnalyticsPeriod[] = ["1h", "24h", "7d", "30d"];
export const TABS: TrafficTab[] = ["requests", "visitors", "performance", "security", "cache", "origin"];
export const FILTER_KEYS: (keyof TrafficFilters)[] = [
	"host",
	"country",
	"ip",
	"path",
	"status",
	"method",
	"browser",
	"os",
	"device",
	"client",
	"protocol",
	"tls",
	"cache",
	"contentType",
	"origin",
	"referer",
	"port",
	"node",
	"originStatus",
	"minMs",
	"maxMs",
	"minBytes",
	"maxBytes",
	"unknown",
	"mitigated",
	"q",
];

/** tab, period and filters of the address */
export function useTrafficParams() {
	const [params, setParams] = useSearchParams();
	const live = params.get("period") === "live";
	const period: AnalyticsPeriod = live ? "1h" : (PERIODS.find((p) => p === params.get("period")) ?? "24h");
	const tab: TrafficTab = TABS.find((x) => x === params.get("tab")) ?? "requests";
	const filters: TrafficFilters = {};
	for (const key of FILTER_KEYS) {
		const v = params.get(key);
		if (v) filters[key] = v;
	}
	const set = (changes: Record<string, string | null>) => {
		const next = new URLSearchParams(params);
		for (const [key, value] of Object.entries(changes)) {
			if (value === null || value === "") next.delete(key);
			else next.set(key, value);
		}
		setParams(next, { replace: true });
	};
	return { live, period, tab, filters, set, params };
}

/** a bucket on the axis: time of day for a day or less, the date for longer periods */
export const bucketLabel = (iso: string, period: AnalyticsPeriod) =>
	period === "1h" || period === "24h"
		? intl.formatTime(iso, { hour: "2-digit", minute: "2-digit" })
		: period === "7d"
			? intl.formatDate(iso, { day: "numeric", month: "short", hour: "2-digit" })
			: intl.formatDate(iso, { day: "numeric", month: "short" });

export const bucketTitle = (iso: string) => intl.formatDate(iso, { dateStyle: "medium", timeStyle: "short" });

export function Panel({
	title,
	children,
	wide,
	action,
}: {
	title: React.ReactNode;
	children: React.ReactNode;
	wide?: boolean;
	action?: React.ReactNode;
}) {
	const info = infoOfNode(title);
	return (
		<section className={cn(styles.panel, wide && styles.wide)}>
			<div className={styles.panelHead}>
				<h3 className={styles.panelTitle}>
					{title}
					{info && <InfoTip id={info} />}
				</h3>
				{action}
			</div>
			{children}
		</section>
	);
}

export function Country({ code }: { code: string }) {
	if (!code) return <>{t("nginxions.traffic.unknown")}</>;
	return (
		<span>
			<CountryFlag code={code} />
			{countryName(code)}
		</span>
	);
}

type Labeler = (value: string) => React.ReactNode;

/**
 * Searchable ranks with event links and click-to-filter values.

 */
export function Rankings({
	items,
	tools,
	emptyText,
	format = formatCount,
}: {
	tools?: React.ReactNode;
	items: {
		key: string;
		label: React.ReactNode;
		title?: string;
		sub?: React.ReactNode;
		value: number;
		onClick?: () => void;
	}[];
	emptyText: string;
	format?: (n: number) => string;
}) {
	const [query, search] = useState("");
	const [ascending, sort] = useState(false);
	if (!items.length && !tools) return <p className={styles.note}>{emptyText}</p>;
	const visible = items
		.filter((row) =>
			[row.title, row.key, typeof row.label === "string" ? row.label : ""]
				.join(" ")
				.toLowerCase()
				.includes(query.trim().toLowerCase()),
		)
		.sort((a, b) => (ascending ? a.value - b.value : b.value - a.value));
	return (
		<>
			<div className={tools ? styles.geoTools : styles.heading}>
				{tools}
				<input
					type="search"
					className="form-control"
					placeholder={t("nginxions.dashboard.search")}
					aria-label={t("nginxions.dashboard.search")}
					value={query}
					onChange={(event) => search(event.target.value)}
				/>
				<button
					type="button"
					className="btn btn-sm ms-auto"
					aria-label={t("nginxions.dashboard.sort")}
					aria-pressed={ascending}
					onClick={() => sort(!ascending)}
				>
					{ascending ? <IconSortAscending size={16} /> : <IconSortDescending size={16} />}
				</button>
			</div>
			<table className={styles.ranks}>
				<tbody>
					{visible.map((row) => (
						<tr key={row.key} title={row.title}>
							<td>
								{row.onClick ? (
									<button type="button" onClick={row.onClick}>
										{row.label}
									</button>
								) : (
									row.label
								)}{" "}
								{row.sub && <small>{row.sub}</small>}
							</td>
							<td>{format(row.value)}</td>
						</tr>
					))}
				</tbody>
			</table>
			{!visible.length && <p>{items.length ? t("nginxions.traffic.no-data") : emptyText}</p>}
		</>
	);
}
export function TopList({
	rows,
	label = (v) => v,
	filter,
	metric = "requests",
	format,
	sub,
	limit = 10,
}: {
	rows: TopRow[] | undefined;
	label?: Labeler;
	/** the filter a click sets (key of the filters), none: the rows are not clickable */
	filter?: (value: string) => void;
	metric?: "requests" | "bytes" | "mitigated" | "pageviews" | "p95";
	format?: (n: number) => string;
	sub?: (row: TopRow) => React.ReactNode;
	limit?: number;
}) {
	return (
		<Rankings
			emptyText={t("nginxions.traffic.no-data")}
			format={format ?? formatCount}
			items={(rows ?? []).slice(0, limit).map((r) => ({
				key: r.value,
				label: label(r.value),
				title: r.value,
				value: Number(r[metric] ?? 0),
				sub: sub?.(r),
				onClick: filter ? () => filter(r.value) : undefined,
			}))}
		/>
	);
}

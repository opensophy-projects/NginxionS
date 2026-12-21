// Parts of Analytics shared by its tabs: the period, tab and filters in the address (a link opens the same view),
// panels, top lists whose rows add a filter (the filter button of the Cloudflare lists), labels of the axis.
import cn from "classnames";
import { useSearchParams } from "react-router-dom";
import { intl } from "src/locale";
import type { TrafficPeriod, TopRow, TrafficFilters, TrafficTab } from "../../api";
import { useState, useRef } from "react";
import { IconChevronLeft, IconChevronRight, IconCopy, IconCheck } from "@tabler/icons-react";
import { CountryFlag } from "../../ui/charts/CountryFlag";
import { countryName, formatCount } from "../../ui/charts/format";
import { InfoTip, infoOfNode } from "../../ui/InfoTip";
import { SearchField } from "../../ui/SearchField";
import hosts from "../Hosts/Hosts.module.css";
import styles from "./Analytics.module.css";

export const t = (id: string, values?: Record<string, any>) => intl.formatMessage({ id }, values);

export const PERIODS: TrafficPeriod[] = ["1h", "24h", "7d", "30d"];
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
	const period: TrafficPeriod = PERIODS.find((p) => p === params.get("period")) ?? "live";
	const live = period === "live";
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
export const bucketLabel = (iso: string, period: TrafficPeriod) =>
	period === "live"
		? intl.formatTime(iso, { hour: "2-digit", minute: "2-digit", second: "2-digit" })
		: period === "1h" || period === "24h"
			? intl.formatTime(iso, { hour: "2-digit", minute: "2-digit" })
			: period === "7d"
				? intl.formatDate(iso, { day: "numeric", month: "short", hour: "2-digit" })
				: intl.formatDate(iso, { day: "numeric", month: "short" });

export const bucketTitle = (iso: string, period: TrafficPeriod) =>
	intl.formatDate(iso, { dateStyle: "medium", timeStyle: period === "live" ? "medium" : "short" });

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

const pageSize = 10;
const caption = (key: string) => t(`nginxions.dashboard.${key}`);
export function DataTable<R>({
	rows,
	columns,
	rowKey,
}: {
	rows: R[];
	rowKey: (row: R) => string;
	columns: { label: string; value: (row: R) => number | string | null; render?: (row: R) => React.ReactNode }[];
}) {
	const [index, go] = useState(0);
	const [sort, order] = useState<{ column: number; direction: number }>();
	const [copyState, feedback] = useState("copy");
	const table = useRef<HTMLTableElement>(null);
	const page = Math.min(index, Math.max(0, Math.ceil(rows.length / pageSize) - 1));
	const start = page * pageSize;
	const sorted =
		sort && columns[sort.column]
			? [...rows].sort((a, b) => {
					const get = columns[sort.column].value;
					const x = get(a);
					const y = get(b);
					if (x === null || y === null) return Number(x === null) - Number(y === null);
					return (
						sort.direction *
						(typeof x === "number" && typeof y === "number"
							? x - y
							: String(x).localeCompare(String(y), undefined, { numeric: true }))
					);
				})
			: rows;
	const copy = async () => {
		if (!table.current) return;
		const text = [
			columns.map((c) => c.label).join("\t"),
			...Array.from(table.current.tBodies[0].rows, (r) =>
				Array.from(r.cells, (c) => c.innerText.trim().replace(/[\t\n]+/g, " ")).join("\t"),
			),
		].join("\n");
		try {
			await navigator.clipboard.writeText(text);
			feedback("copied");
		} catch {
			feedback("failed");
		}
		window.setTimeout(() => feedback("copy"), 1800);
	};
	return (
		<div className={cn("card mt-2", hosts.tableCard)}>
			<div className={hosts.summary}>
				<span aria-live="polite">
					{rows.length ? start + 1 : 0}–{Math.min(rows.length, start + pageSize)} / {rows.length}
				</span>
				<div className="ms-auto d-flex gap-2">
					<button
						className={cn(hosts.tool, styles.pageButton)}
						type="button"
						title={caption(copyState)}
						aria-label={caption(copyState)}
						onClick={copy}
					>
						{copyState === "copied" ? <IconCheck size={15} /> : <IconCopy size={15} />}
						{copyState === "failed" && caption(copyState)}
					</button>

					{rows.length > pageSize && (
						<>
							<button
								className={cn(hosts.tool, styles.pageButton)}
								type="button"
								disabled={!page}
								aria-label={caption("prev")}
								onClick={() => go(page - 1)}
							>
								<IconChevronLeft size={16} />
							</button>
							<button
								className={cn(hosts.tool, styles.pageButton)}
								type="button"
								disabled={start + pageSize >= rows.length}
								aria-label={caption("next")}
								onClick={() => go(page + 1)}
							>
								<IconChevronRight size={16} />
							</button>
						</>
					)}
				</div>
			</div>
			<div className={hosts.scroller}>
				<table ref={table} className={cn("table table-vcenter card-table", hosts.table)}>
					<thead>
						<tr>
							{columns.map(({ label }, i) => {
								const direction = sort?.column === i ? sort.direction : 0;
								return (
									<th
										key={label}
										scope="col"
										className={i ? "text-end" : undefined}
										aria-sort={
											direction === 1 ? "ascending" : direction === -1 ? "descending" : "none"
										}
									>
										<button
											className={cn(hosts.sort, direction !== 0 && hosts.sortOn)}
											type="button"
											onClick={() => {
												order(
													direction === -1
														? undefined
														: { column: i, direction: direction === 1 ? -1 : 1 },
												);
												go(0);
											}}
										>
											{label}
											<span aria-hidden="true" className={hosts.sortArrow}>
												{direction === 1 ? "↑" : direction === -1 ? "↓" : "↕"}
											</span>
										</button>
									</th>
								);
							})}
						</tr>
					</thead>
					<tbody>
						{sorted.slice(start, start + pageSize).map((row) => (
							<tr key={rowKey(row)}>
								{columns.map((c, i) => (
									<td className={i ? "text-end" : undefined} key={c.label}>
										{c.render ? c.render(row) : c.value(row)}
									</td>
								))}
							</tr>
						))}
					</tbody>
				</table>
			</div>
		</div>
	);
}

export function Rankings({
	items,
	tools,
	dimension = caption("category"),
	unit = caption("events"),
	share = false,
	emptyText,
	format = formatCount,
}: {
	tools?: React.ReactNode;
	dimension?: string;
	unit?: string;
	share?: boolean;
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
	const total = items.reduce((sum, r) => sum + r.value, 0);
	if (!items.length && !tools) return <p className={styles.note}>{emptyText}</p>;
	const visible = items
		.filter((row) =>
			[row.title, row.key, typeof row.label === "string" ? row.label : ""]
				.join(" ")
				.toLowerCase()
				.includes(query.trim().toLowerCase()),
		)
		.sort((a, b) => b.value - a.value);
	return (
		<>
			<div className={tools ? styles.geoTools : styles.heading}>
				{tools}
				<SearchField placeholder={caption("search")} value={query} onChange={search} />
			</div>
			<DataTable
				key={query}
				rows={visible}
				rowKey={(r) => r.key}
				columns={[
					{
						label: dimension,
						value: (r) => r.title ?? (typeof r.label === "string" ? r.label : r.key),
						render: (r) => (
							<>
								{r.onClick ? (
									<button
										className={hosts.nameLink}
										type="button"
										title={r.title ?? r.key}
										onClick={r.onClick}
									>
										{r.label}
									</button>
								) : (
									r.label
								)}{" "}
								{r.sub && <small>{r.sub}</small>}
							</>
						),
					},
					{
						label: unit,
						value: (r) => r.value,
						render: (r) => (format === formatCount ? intl.formatNumber(r.value) : format(r.value)),
					},
					...(share
						? [
								{
									label: caption("portion"),
									value: (r: (typeof items)[number]) => r.value,
									render: (r: (typeof items)[number]) =>
										intl.formatNumber(total ? r.value / total : 0, {
											style: "percent",
											maximumFractionDigits: 1,
										}),
								},
							]
						: []),
				]}
			/>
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
	dimension,
}: {
	rows: TopRow[] | undefined;
	label?: Labeler;
	/** the filter a click sets (key of the filters), none: the rows are not clickable */
	filter?: (value: string) => void;
	metric?: "requests" | "bytes" | "mitigated" | "pageviews" | "p95";
	format?: (n: number) => string;
	sub?: (row: TopRow) => React.ReactNode;
	dimension?: string;
}) {
	return (
		<Rankings
			emptyText={t("nginxions.traffic.no-data")}
			dimension={dimension}
			unit={
				metric === "p95"
					? "p95"
					: t(`nginxions.traffic.${metric === "requests" ? "endpoints.requests" : `kpi.${metric}`}`)
			}
			format={format ?? formatCount}
			items={(rows ?? []).map((r) => ({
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

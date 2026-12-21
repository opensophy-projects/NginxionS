import { ChartId, Comparison, useComparison } from "./EvilCharts";
import { IconArrowsMaximize, IconArrowsMinimize } from "src/nginxions/ui/icons";
import { useQueries } from "@tanstack/react-query";
import { useState, useEffect, useId } from "react";
import { useNavigate } from "react-router-dom";

import { getTraffic, type TrafficTab, type TrafficFilters } from "../../api";
import cn from "classnames";
import { intl } from "src/locale";
import { InfoTip } from "../../ui/InfoTip";
import { dateTime } from "../../ui/time";
import { TABS, t, useTrafficParams } from "./common";
import { LIVE_MS } from "./Live";
import { METRICS, TAB_VIEWS, UnknownHosts, type Block } from "./tabs";
import styles from "./Analytics.module.css";

const blocks: Block[] = ["timeline", "map", "distribution", "explorer"];
const text = (s: string) => t(`nginxions.dashboard.${s}`);
const label = (s: string) => t(`nginxions.traffic.${s}`);
const options = (block: Block) =>
	TABS.flatMap((tab) => (METRICS[tab][block] ?? []).map((key) => ({ id: `${tab}:${key}`, tab, key })));
const sources = options("summary");
// Keep old bookmarks and saved selections working. Prefer the overview with
// history for shared counters and the performance card with its p50 trend.
const aliases = new Map([
	["visitors:kpi.visits", "visitors:kpi.visitor-visits"],
	["security:kpi.requests", "requests:kpi.requests"],
	["cache:kpi.bytes", "requests:kpi.bytes"],
	["cache:kpi.cache-hit", "requests:kpi.cache-hit"],
	["origin:kpi.origin-p50", "performance:kpi.origin-p50"],
	["origin:kpi.connection", "origin:kpi.reachability"],
]);
export const cards = sources.filter((c) => !aliases.has(c.id));
export function selectedCards(tab: TrafficTab, ids: string | null) {
	const resolve = (keys: string[]) =>
		[...new Set(keys.map((id) => aliases.get(id) ?? id))].flatMap((id) => cards.filter((c) => c.id === id));
	const pinned = resolve((ids ?? "").split(","));
	return pinned.length ? pinned : resolve(sources.filter((c) => c.tab === tab).map((c) => c.id));
}
export const panes = blocks.map((block) => ({ block, list: options(block) }));
export const graphs = panes.flatMap((p) => p.list);
// Only qualify a metric when another scope uses the same name.
function scope(item: (typeof cards)[number], list: typeof cards) {
	if (item.tab === "requests" || !list.some((other) => other.tab !== item.tab && other.key === item.key)) return null;
	return <small>{label(`tab.${item.tab}`)}</small>;
}
export function metricHelp(key: string) {
	const id = `nginxions.traffic.${key}.info`;
	return intl.messages[id] ? <InfoTip id={id} /> : null;
}
export function selectedGraphs(raw: string | null) {
	const ids = new Set(raw?.split(","));
	return graphs.filter((g) => raw === "all" || ids.has(g.id));
}
const defaults: Partial<Record<TrafficTab, Partial<Record<Block, string>>>> = {
	requests: { distribution: "security:security-actions" },
	security: { distribution: "security:security-actions" },
	origin: { explorer: "origin:endpoints" },
};
export const profile = (tab: TrafficTab, params: URLSearchParams) =>
	panes.map(({ block, list }) => {
		const item =
			list.find((x) => x.id === params.get(block)) ??
			list.find((x) => x.id === defaults[tab]?.[block]) ??
			list.find((x) => x.tab === tab) ??
			list[0];
		return { block, list, item };
	});
function Freshness({
	live,
	through,
	received,
	failed,
}: {
	live: boolean;
	through: number;
	received: number;
	failed: boolean;
}) {
	const [now, tick] = useState(Date.now);
	const interval = live ? LIVE_MS : 30000;
	useEffect(() => {
		const timer = window.setInterval(() => tick(Date.now()), interval);
		return () => window.clearInterval(timer);
	}, [interval]);
	const stale = failed || (received > 0 && now - received > interval * 2);
	return (
		<div className={cn(styles.freshness, stale && "text-warning")}>
			{live && !stale && received > 0 && <span className={styles.pulse} aria-hidden="true" />}
			{stale ? text("delayed") : live ? t("nginxions.analytics.live.window") : text("autoRefresh")}
			{received > 0 && Number.isFinite(through) && (
				<time dateTime={new Date(through).toISOString()}>
					{t("nginxions.dashboard.through", {
						time: intl.formatTime(through, { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
					})}
				</time>
			)}
		</div>
	);
}
export function Dashboard({ filter }: { filter: (key: keyof TrafficFilters, value: string) => void }) {
	const { tab, period, filters, live, params, set } = useTrafficParams();
	const navigate = useNavigate();
	const id = useId();
	const [full, setFull] = useState("");
	useEffect(() => {
		if (!full) return;
		const close = (e: KeyboardEvent) => {
			if (e.key === "Escape") setFull("");
		};
		window.addEventListener("keydown", close);
		return () => window.removeEventListener("keydown", close);
	}, [full]);
	const mapOf = params.get("layer") === "mitigated" ? "mitigated" : "attacks";
	const pinned = selectedGraphs(params.get("graphs"));
	const many = pinned.length > 0;
	const selected = many
		? panes.flatMap(({ block, list }) =>
				list.filter((item) => pinned.includes(item)).map((item) => ({ block, list, item })),
			)
		: profile(tab, params);
	const compare = many ? undefined : panes[0].list.find((x) => x.id === params.get("compare"));
	useComparison(compare ? id : undefined);
	const summary = selectedCards(tab, params.get("cards"));
	const active = TABS.filter(
		(x) =>
			x === tab ||
			summary.some((c) => c.tab === x) ||
			selected.some((s) => s.item.tab === x) ||
			compare?.tab === x,
	);
	const queries = useQueries({
		queries: active.map((source) => ({
			queryKey: ["nginxions-traffic", source, period, filters],
			queryFn: () => getTraffic(source, period, filters),
			refetchInterval: live ? LIVE_MS : 30000,
			refetchOnWindowFocus: "always" as const,
			refetchOnReconnect: "always" as const,
			retry: 1,
		})),
	});
	const views = new Map<TrafficTab, Record<string, React.ReactNode>>();
	const notes = new Set<string>();
	const warnings: React.ReactNode[] = [];
	for (const [i, query] of queries.entries()) {
		const data = query.data;
		const source = active[i];
		if (query.isError || data?.unsupported)
			warnings.push(
				<div key={source} className="alert alert-warning">
					{label(`tab.${source}`)} · {query.error?.message ?? label("unsupported")}
				</div>,
			);
		if (!data || data.unsupported) continue;
		if (data.detailFrom)
			notes.add(t("nginxions.traffic.detail-from", { time: dateTime(data.detailFrom), days: data.requestDays }));
		views.set(
			source,
			TAB_VIEWS[source]({ data, period, navigate, filter, mapOf, setMapOf: (v) => set({ layer: v }) }),
		);
	}
	const render = (item: (typeof cards)[number]) =>
		views.get(item.tab)?.[item.key] ??
		(queries[active.indexOf(item.tab)]?.isPending ? <span className="spinner-border spinner-border-sm" /> : "—");
	const choices = (list: typeof cards) =>
		TABS.map((x) => {
			const group = list.filter((c) => c.tab === x);
			return group.length ? (
				<optgroup key={x} label={label(`tab.${x}`)}>
					{group.map((c) => (
						<option key={c.id} value={c.id}>
							{label(c.key)}
						</option>
					))}
				</optgroup>
			) : null;
		});
	const req = queries[active.indexOf("requests")]?.data;
	return (
		<>
			{warnings}
			{[...notes].map((n) => (
				<p key={n} className={styles.note}>
					{n}
				</p>
			))}
			{req && !req.unsupported && <UnknownHosts data={req} />}
			<div className={styles.heading}>
				<h2>{text("summary")}</h2>
				<Freshness
					live={live}
					through={Math.min(...queries.map((q) => Date.parse(q.data?.to ?? "")))}
					received={Math.min(...queries.map((q) => q.dataUpdatedAt))}
					failed={queries.some((q) => q.isError || q.isPaused || !!q.data?.unsupported)}
				/>
				{queries.some((q) => q.isFetching) && <span className="spinner-border spinner-border-sm" />}
			</div>
			<div className={styles.cards}>
				{summary.map((item) => (
					<div key={item.id}>{render(item)}</div>
				))}
			</div>
			{selected.map(({ item, list, block }) => (
				<Comparison.Provider key={item.id} value={block === "timeline" && compare ? id : undefined}>
					<section className={full === item.id ? styles.expanded : styles.block}>
						<div className={styles.heading}>
							<h2>{many ? label(item.key) : text(block)}</h2>
							{scope(item, list)}
							{metricHelp(item.key)}
							{!many && (
								<select
									className="form-select ms-auto"
									aria-label={text(block)}
									value={item.id}
									onChange={(e) => set({ [block]: e.target.value })}
								>
									{choices(list)}
								</select>
							)}
							{!many && block === "timeline" && (
								<button
									type="button"
									className="btn btn-sm"
									onClick={() =>
										set({
											compare: compare ? null : (list.find((x) => x.id !== item.id)?.id ?? null),
										})
									}
								>
									{text(compare ? "remove" : "compare")}
								</button>
							)}
							<button
								type="button"
								className={cn("btn btn-sm", many && "ms-auto")}
								aria-label={text(full === item.id ? "collapse" : "expand")}
								onClick={() => setFull(full === item.id ? "" : item.id)}
							>
								{full === item.id ? <IconArrowsMinimize size={16} /> : <IconArrowsMaximize size={16} />}
							</button>
						</div>
						<ChartId.Provider value={item.id}>
							<div key={item.id}>{render(item)}</div>
						</ChartId.Provider>
						{block === "timeline" && compare && (
							<div key={`compare${compare.id}`}>
								<div className={cn(styles.heading, "mt-3 mb-2")}>
									{metricHelp(compare.key)}
									<select
										className="form-select ms-auto"
										aria-label={text("compare")}
										value={compare.id}
										onChange={(e) => set({ compare: e.target.value })}
									>
										{choices(list)}
									</select>
								</div>
								<ChartId.Provider value={compare.id}>{render(compare)}</ChartId.Provider>
							</div>
						)}
					</section>
				</Comparison.Provider>
			))}
		</>
	);
}

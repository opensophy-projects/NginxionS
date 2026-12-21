import { Comparison, useComparison } from "./EvilCharts";
import { IconArrowsMaximize, IconArrowsMinimize, IconAdjustmentsHorizontal } from "@tabler/icons-react";
import { useQueries } from "@tanstack/react-query";
import { useState, useEffect, useId } from "react";
import { useNavigate } from "react-router-dom";
import { T } from "src/locale";
import { getTraffic, type TrafficTab, type TrafficFilters } from "../../api";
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
const cards = options("summary");
const panes = blocks.map((block) => ({ block, list: options(block) }));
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
	const [configure, setConfigure] = useState(false);
	const [search, setSearch] = useState("");
	const mapOf = params.get("layer") === "mitigated" ? "mitigated" : "attacks";
	const selected = profile(tab, params);
	const compare = panes[0].list.find((x) => x.id === params.get("compare"));
	useComparison(compare ? id : undefined);
	const pinned = (params.get("cards") ?? "").split(",").flatMap((id) => cards.filter((c) => c.id === id));
	const summary = pinned.length ? [...new Set(pinned)] : cards.filter((c) => c.tab === tab);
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
				{queries.some((q) => q.isFetching) && <span className="spinner-border spinner-border-sm" />}
				<button
					type="button"
					className="btn btn-sm ms-auto"
					aria-expanded={configure}
					onClick={() => setConfigure(!configure)}
				>
					<IconAdjustmentsHorizontal size={16} />
					{text("customize")} · {cards.length}
				</button>
			</div>
			{configure && (
				<div className={styles.panel}>
					<div className={styles.heading}>
						<input
							className="form-control"
							value={search}
							placeholder={text("search")}
							onChange={(e) => setSearch(e.target.value)}
						/>
						<button type="button" className="btn btn-sm" onClick={() => set({ cards: null })}>
							{text("reset")}
						</button>
					</div>
					<div className={styles.picker}>
						{TABS.map((x) => (
							<fieldset key={x}>
								<legend>{label(`tab.${x}`)}</legend>
								{cards
									.filter(
										(c) => c.tab === x && label(c.key).toLowerCase().includes(search.toLowerCase()),
									)
									.map((c) => (
										<label key={c.id}>
											<input
												type="checkbox"
												checked={summary.includes(c)}
												disabled={summary.length === 1 && summary.includes(c)}
												onChange={() =>
													set({
														cards: (summary.includes(c)
															? summary.filter((y) => y !== c)
															: [...summary, c]
														)
															.map((y) => y.id)
															.join(","),
													})
												}
											/>
											{label(c.key)}
										</label>
									))}
							</fieldset>
						))}
					</div>
				</div>
			)}
			<div className={styles.cards}>
				{summary.map((item) => (
					<div key={item.id}>
						{pinned.length > 0 && <small>{label(`tab.${item.tab}`)}</small>}
						{render(item)}
					</div>
				))}
			</div>
			{selected.map(({ item, list, block }, i) => (
				<Comparison.Provider key={block} value={block === "timeline" && compare ? id : undefined}>
					<section className={full === block ? styles.expanded : styles.block}>
						<div className={styles.heading}>
							<span className={styles.number}>0{i + 1}</span>
							<h2>{text(block)}</h2>
							<small>{label(`tab.${item.tab}`)}</small>
							<select
								className="form-select ms-auto"
								aria-label={text(block)}
								value={item.id}
								onChange={(e) => set({ [block]: e.target.value })}
							>
								{choices(list)}
							</select>
							{block === "timeline" && (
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
								className="btn btn-sm"
								aria-label={text(full === block ? "collapse" : "expand")}
								onClick={() => setFull(full === block ? "" : block)}
							>
								{full === block ? <IconArrowsMinimize size={16} /> : <IconArrowsMaximize size={16} />}
							</button>
						</div>
						<div key={item.id}>{render(item)}</div>
						{block === "timeline" && compare && (
							<div key={`compare${compare.id}`}>
								<select
									className="form-select mt-3 mb-2"
									aria-label={text("compare")}
									value={compare.id}
									onChange={(e) => set({ compare: e.target.value })}
								>
									{choices(list)}
								</select>
								{render(compare)}
							</div>
						)}
					</section>
				</Comparison.Provider>
			))}
			<T id="nginxions.traffic.note" />
		</>
	);
}

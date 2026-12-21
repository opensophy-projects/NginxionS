import { intl } from "src/locale";
// Adapted from EvilCharts 4c2dd7c, registry/charts/echarts-{area,bar,pie}-chart.
// MIT notice in evilBrush.ts. Use local theme tokens, no Tailwind or motion runtime.
import { LineChart, PieChart, BarChart } from "echarts/charts";
import {
	GraphicComponent,
	DataZoomComponent,
	GridComponent,
	LegendComponent,
	TooltipComponent,
} from "echarts/components";
import * as echarts from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";
import { createContext, useContext, useEffect, useRef } from "react";
import type { TrafficPeriod, Bucket } from "../../api";
import { formatCount } from "../../ui/charts/format";
import { useTrafficParams, DataTable, bucketLabel, bucketTitle, t } from "./common";
import { buildBrushDataZoom, dotStyle, syncBrushOverlay, type BrushOverlayElements } from "./evilBrush";
import styles from "./Analytics.module.css";

echarts.use([
	GraphicComponent,
	CanvasRenderer,
	LineChart,
	PieChart,
	BarChart,
	GridComponent,
	LegendComponent,
	TooltipComponent,
	DataZoomComponent,
]);
const palette = ["#10b981", "#f43f5e", "#60a5fa", "#eab308", "#a78bfa", "#22d3ee", "#fb923c"];
type Chart = ReturnType<typeof echarts.init>;
function useChart(draw: (chart: Chart, dark: boolean) => undefined | (() => void)) {
	const ref = useRef<HTMLDivElement>(null);
	const render = useRef<() => void>(() => {});
	const latest = useRef(draw);
	useEffect(() => {
		latest.current = draw;
		render.current();
	}, [draw]);
	useEffect(() => {
		const node = ref.current;
		if (!node || typeof ResizeObserver === "undefined") return;
		let chart: Chart | undefined;
		let onResize: (() => void) | undefined;
		render.current = () => {
			if (chart) onResize = latest.current(chart, !!node.closest('[data-bs-theme="dark"]'));
		};
		const resize = new ResizeObserver(() => {
			if (!node.clientWidth || !node.clientHeight) return;
			if (!chart) {
				chart = echarts.init(node);
				render.current();
			} else {
				chart.resize();
				onResize?.();
			}
		});
		resize.observe(node);
		const theme = new MutationObserver(() => render.current());
		theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-bs-theme"] });
		return () => {
			theme.disconnect();
			resize.disconnect();
			chart?.dispose();
			render.current = () => {};
		};
	}, []);
	return ref;
}
const fill = (color: string) =>
	new echarts.graphic.LinearGradient(0, 0, 0, 1, [
		{ offset: 0, color: `${color}26` },
		{ offset: 1, color: `${color}02` },
	]);
// Connect only charts in the same comparison, never KPI sparklines.
export const ChartId = createContext("");
export const Comparison = createContext<string | undefined>(undefined);
export function useComparison(group: string | undefined) {
	useEffect(() => {
		if (!group) return;
		echarts.connect(group);
		return () => {
			echarts.disconnect(group);
		};
	}, [group]);
}
// The brush always shows the full range, using the same series geometry as the main grid.
export function plotSeries(
	data: Bucket[],
	series: { key: string; label: string }[],
	columns: boolean,
	stack: boolean,
	background: string,
) {
	const main = series.map(({ key, label }, i) => {
		const color = palette[i % palette.length];
		const base = { name: label, data: data.map((b) => b[key] ?? null), color, stack: stack ? "total" : undefined };
		if (columns)
			return {
				...base,
				type: "bar",
				barGap: "8%",
				barCategoryGap: "20%",
				itemStyle: { color, borderRadius: 3 },
				emphasis: { focus: "series" },
			};
		const dot = dotStyle("border", color, background);
		return {
			...base,
			type: "line",
			smooth: false,
			connectNulls: false,
			showSymbol: true,
			showAllSymbol: true,
			symbol: "circle",
			symbolSize: data.length > 80 ? 5 : dot.size,
			lineStyle: { color, width: 1.2, type: [3, 3] },
			itemStyle: dot.itemStyle,
			areaStyle: { color: fill(color) },
			emphasis: { focus: "series", itemStyle: dotStyle("colored-border", color, background).itemStyle },
		};
	});
	const overview = main.map((s) => ({
		...s,
		xAxisIndex: 1,
		yAxisIndex: 1,
		stack: s.stack ? "mini-total" : undefined,
		silent: true,
		tooltip: { show: false },
		emphasis: { disabled: true },
		...(columns
			? { itemStyle: { color: s.color, opacity: 0.5, borderRadius: 1 } }
			: { showSymbol: false, lineStyle: { width: 1, color: s.color } }),
	}));
	return { main, overview };
}
export function EvilArea({
	data,
	period,
	series,
	aria,
	format = formatCount,
	bars = false,
	stacked = false,
	legendTotal = "sum",
}: {
	data: Bucket[];
	period: TrafficPeriod;
	series: { key: string; label: string }[];
	aria: string;
	format?: (v: number) => string;
	bars?: boolean;
	stacked?: boolean;
	legendTotal?: "sum" | "none";
}) {
	const id = useContext(ChartId);
	const { params, set } = useTrafficParams();
	const lines = new Set(params.get("lines")?.split(","));
	const stacks = new Set(params.get("stacks")?.split(","));
	const stack = stacks.has(id);
	const columns = bars && !lines.has(id);
	const toggle = (key: string, ids: Set<string>) => {
		if (ids.has(id)) ids.delete(id);
		else ids.add(id);
		set({ [key]: [...ids].join(",") });
	};
	const group = useContext(Comparison);
	const previous = useRef<Chart | null>(null);
	const overlay = useRef<{ brushOverlay: BrushOverlayElements | null }>({ brushOverlay: null });
	const ref = useChart((chart, dark) => {
		chart.group = group ?? "";
		if (previous.current !== chart) {
			overlay.current.brushOverlay = null;
			previous.current = chart;
		}
		const tokens = dark
			? { background: "#0b0b0c", foreground: "#eeeeef", mutedForeground: "#aaaab0", border: "#343437" }
			: { background: "#ffffff", foreground: "#202127", mutedForeground: "#64646a", border: "#e1e2e6" };
		const raw = chart.getOption() as
			| { dataZoom?: { start: number; end: number }[]; legend?: { selected: Record<string, boolean> }[] }
			| undefined;
		const range = () => (chart.getOption() as typeof raw)?.dataZoom?.[0] ?? { start: 0, end: 100 };
		const geom = { bottom: 12, height: 54 };
		const sync = () =>
			syncBrushOverlay(chart, overlay.current, {
				range: range(),
				geom,
				size: { width: chart.getWidth(), height: chart.getHeight() },
				tokens,
				labels: null,
				showLabels: false,
				hover: { left: false, right: false },
			});
		chart.off("datazoom");
		const xs = data.map((b) => b.t);
		const { main, overview } = plotSeries(data, series, columns, stack && (stacked || columns), tokens.background);
		chart.setOption(
			{
				animation: false,
				textStyle: { fontFamily: "system-ui" },
				legend: {
					type: "scroll",
					top: 0,
					right: 4,
					icon: "roundRect",
					itemWidth: 9,
					itemHeight: 9,
					itemGap: 18,
					selected: raw?.legend?.[0].selected,
					formatter: (name: string) => {
						const line = main.find((l) => l.name === name);
						if (!line || legendTotal === "none" || !line.data.some((v) => v !== null)) return name;
						const total = line.data.reduce<number>((sum, v) => sum + Number(v ?? 0), 0);
						return `${name}  ${format(total)}`;
					},
					textStyle: { color: tokens.foreground },
					data: series.map((s) => s.label),
				},
				grid: [
					{ left: 6, right: 6, outerBoundsMode: "none", top: 48, bottom: 108 },
					{ left: 8, right: 8, ...geom },
				],
				xAxis: [
					{
						type: "category",
						data: xs,
						boundaryGap: columns,
						axisLabel: {
							color: tokens.mutedForeground,
							fontSize: 11,
							hideOverlap: true,
							alignMinLabel: "left",
							alignMaxLabel: "right",
							formatter: (v: string) => bucketLabel(v, period),
						},
						axisLine: { show: false },
						axisTick: { show: false },
					},
					{
						type: "category",
						data: xs,
						gridIndex: 1,
						show: false,
						boundaryGap: columns,
						axisPointer: { show: false },
					},
				],
				yAxis: [
					{
						type: "value",
						axisLabel: { show: false },
						splitNumber: 6,
						splitLine: { lineStyle: { color: tokens.border, type: [3, 4] } },
					},
					{ type: "value", gridIndex: 1, show: false },
				],
				tooltip: {
					trigger: "axis",
					renderMode: "richText",
					confine: true,
					backgroundColor: tokens.background,
					borderColor: tokens.border,
					textStyle: { color: tokens.foreground },
					axisPointer: {
						type: columns ? "shadow" : "line",
						label: { formatter: ({ value }: { value: string }) => bucketTitle(value, period) },
					},
					valueFormatter: (v: number) => (v == null ? "—" : format(v)),
				},
				dataZoom: buildBrushDataZoom({
					brushBottom: geom.bottom,
					brushHeight: geom.height,
					brushRange: range(),
					fillerColor: "transparent",
				}).slice(0, 1),
				series: [...main, ...overview],
			},
			true,
		);
		chart.on("datazoom", sync);
		sync();
		return sync;
	});

	return (
		<>
			<div className={styles.chartTools}>
				{bars && (
					<button
						type="button"
						className="btn btn-sm"
						aria-pressed={!columns}
						onClick={() => toggle("lines", lines)}
					>
						{t("nginxions.dashboard.lines")}
					</button>
				)}
				{(stacked || columns) && (
					<button
						type="button"
						className="btn btn-sm"
						aria-pressed={stack}
						onClick={() => toggle("stacks", stacks)}
					>
						{t("nginxions.dashboard.stack")}
					</button>
				)}
			</div>
			<div className={styles.plot} ref={ref} role="img" aria-label={aria} />
			{!data.some((b) => series.some((s) => b[s.key] != null)) && <p>{t("nginxions.traffic.no-data")}</p>}
			<details>
				<summary>{t("nginxions.dashboard.data")}</summary>
				<DataTable
					rows={period === "live" ? [...data].reverse() : data}
					rowKey={(b) => b.t}
					columns={[
						{
							label: t("nginxions.dashboard.time"),
							value: (b) => b.t,
							render: (b) => bucketTitle(b.t, period),
						},
						...series.map((s) => ({
							label: s.label,
							value: (b: Bucket) => (b[s.key] == null ? null : Number(b[s.key])),
							render: (b: Bucket) =>
								b[s.key] == null
									? "—"
									: format === formatCount
										? intl.formatNumber(Number(b[s.key]))
										: format(Number(b[s.key])),
						})),
					]}
				/>
			</details>
		</>
	);
}
export function EvilActions({ actions }: { actions: { label: string; value: number; onClick: () => void }[] }) {
	const ref = useChart((chart, dark) => {
		const ink = dark ? "#ececf0" : "#232329";
		const bg = dark ? "#0b0b0c" : "#fff";
		chart.off("click");
		chart.on("click", (event) => {
			if (event.componentType === "series") actions[event.dataIndex]?.onClick();
		});
		const total = actions.reduce((sum, a) => sum + a.value, 0);
		chart.setOption(
			{
				animation: false,
				tooltip: { trigger: "item", renderMode: "richText", formatter: "{b}\n{c} · {d}%" },

				series: [
					{
						type: "pie",
						radius: ["58%", "88%"],
						center: ["50%", "50%"],
						avoidLabelOverlap: true,
						itemStyle: { borderRadius: 7, borderWidth: 3, borderColor: bg },
						emphasis: { scaleSize: 6 },
						label: { show: false },
						data: actions.map((a, i) => ({
							name: a.label,
							value: a.value,
							itemStyle: { color: actionColor(i) },
						})),
					},
				],
				graphic: [
					{
						type: "text",
						left: "center",
						top: "center",
						silent: true,
						style: {
							text: `${intl.formatNumber(total)}\n${t("nginxions.dashboard.events")}`,
							textAlign: "center",
							fill: ink,
							font: "600 18px system-ui",
							lineHeight: 26,
						},
					},
				],
			},
			true,
		);
	});
	return <div ref={ref} className={styles.pie} role="img" aria-label={t("nginxions.dashboard.actions")} />;
}
export const actionColor = (i: number) => palette[(i + 1) % palette.length];
export function EvilSpark({ values, color }: { values: (number | null)[]; color?: string }) {
	const ref = useChart((chart) => {
		const tone = color?.includes("series-2") ? palette[1] : color?.includes("series-4") ? palette[2] : palette[0];
		chart.setOption(
			{
				animation: false,
				grid: { left: 0, right: 0, top: 4, bottom: 0 },
				xAxis: { type: "category", show: false, boundaryGap: false },
				yAxis: { type: "value", show: false, scale: true },
				series: [
					{
						type: "line",
						data: values,
						symbol: "none",
						lineStyle: { color: tone, width: 1.2, type: [3, 2] },
						areaStyle: { color: fill(tone) },
					},
				],
			},
			true,
		);
	});
	return <div ref={ref} style={{ height: 32 }} />;
}

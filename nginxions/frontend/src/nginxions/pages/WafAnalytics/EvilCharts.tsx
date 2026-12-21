// Adapted from EvilCharts 4c2dd7c, registry/charts/echarts-{area,bar,sankey}-chart.
// MIT notice in evilBrush.ts. Use local theme tokens, no Tailwind or motion runtime.
import { LineChart, BarChart, SankeyChart } from "echarts/charts";
import { DataZoomComponent, GridComponent, LegendComponent, TooltipComponent } from "echarts/components";
import * as echarts from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";
import { createContext, useContext, useEffect, useRef, useState } from "react";
import type { AnalyticsPeriod, Bucket, Traffic } from "../../api";
import { formatCount } from "../../ui/charts/format";
import { bucketLabel, bucketTitle, t } from "./common";
import { buildBrushDataZoom, dotStyle, syncBrushOverlay, type BrushOverlayElements } from "./evilBrush";
import styles from "./Analytics.module.css";

echarts.use([
	CanvasRenderer,
	LineChart,
	BarChart,
	SankeyChart,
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
	period: AnalyticsPeriod;
	series: { key: string; label: string }[];
	aria: string;
	format?: (v: number) => string;
	bars?: boolean;
	stacked?: boolean;
	legendTotal?: "sum" | "none";
}) {
	const [stack, setStack] = useState(false);
	const [columns, setColumns] = useState(bars);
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
		const lines = series.map(({ key, label }, i) => {
			const color = palette[i % palette.length];
			const dot = dotStyle("border", color, tokens.background);
			return {
				name: label,
				data: data.map((b) => b[key] ?? null),
				color,
				type: columns ? "bar" : "line",
				stack: stack || columns ? "total" : undefined,
				smooth: false,
				connectNulls: false,
				showSymbol: true,
				showAllSymbol: true,
				symbol: "circle",
				symbolSize: data.length > 80 ? 5 : dot.size,
				lineStyle: { color, width: 1.2, type: [3, 3] },
				itemStyle: columns ? { color, borderRadius: 2 } : dot.itemStyle,
				areaStyle: columns ? undefined : { color: fill(color) },
				emphasis: {
					focus: "series",
					itemStyle: dotStyle("colored-border", color, tokens.background).itemStyle,
				},
			};
		});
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
						const line = lines.find((l) => l.name === name);
						if (!line || legendTotal === "none" || !line.data.some((v) => v !== null)) return name;
						const total = line.data.reduce<number>((sum, v) => sum + Number(v ?? 0), 0);
						return `${name}  ${format(total)}`;
					},
					textStyle: { color: tokens.foreground },
					data: series.map((s) => s.label),
				},
				grid: [
					{ left: 10, right: 10, top: 48, bottom: 108 },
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
							formatter: (v: string) => bucketLabel(v, period),
						},
						axisLine: { show: false },
						axisTick: { show: false },
					},
					{ type: "category", data: xs, gridIndex: 1, show: false, boundaryGap: false },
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
						type: "line",
						label: { formatter: ({ value }: { value: string }) => bucketTitle(value) },
					},
					valueFormatter: (v: number) => (v == null ? "—" : format(v)),
				},
				dataZoom: buildBrushDataZoom({
					brushBottom: geom.bottom,
					brushHeight: geom.height,
					brushRange: range(),
					fillerColor: "transparent",
				}).slice(0, 1),
				series: [
					...lines,
					...lines.map((l) => ({
						...l,
						type: "line",
						xAxisIndex: 1,
						yAxisIndex: 1,
						silent: true,
						showSymbol: false,
						tooltip: { show: false },
						lineStyle: { width: 1, color: l.color },
						areaStyle: { color: fill(l.color) },
					})),
				],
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
						onClick={() => setColumns(!columns)}
					>
						{t("nginxions.dashboard.lines")}
					</button>
				)}
				{stacked && !columns && (
					<button type="button" className="btn btn-sm" aria-pressed={stack} onClick={() => setStack(!stack)}>
						{t("nginxions.dashboard.stack")}
					</button>
				)}
			</div>
			<div className={styles.plot} ref={ref} role="img" aria-label={aria} />
			{!data.some((b) => series.some((s) => b[s.key] != null)) && <p>{t("nginxions.traffic.no-data")}</p>}
			<details>
				<summary>{t("nginxions.dashboard.data")}</summary>
				<div className={styles.matrix}>
					<table className="table">
						<thead>
							<tr>
								<th>{aria}</th>
								{series.map((s) => (
									<th key={s.key}>{s.label}</th>
								))}
							</tr>
						</thead>
						<tbody>
							{data.map((b) => (
								<tr key={b.t}>
									<td>{bucketTitle(b.t)}</td>
									{series.map((s) => (
										<td key={s.key}>{b[s.key] == null ? "—" : format(Number(b[s.key]))}</td>
									))}
								</tr>
							))}
						</tbody>
					</table>
				</div>
			</details>
		</>
	);
}
export function EvilFlow({ actions }: { actions: NonNullable<Traffic["actions"]> }) {
	const ref = useChart((chart, dark) => {
		const links = actions.map((a) => ({
			source: t(`nginxions.traffic.kind.${a.kind}`),
			target: `→ ${a.action}`,
			value: a.events,
		}));
		const nodes = [...new Set(links.flatMap((l) => [l.source, l.target]))].map((name) => ({ name }));
		chart.setOption(
			{
				animation: false,
				color: palette,
				tooltip: { renderMode: "richText", confine: true },
				series: [
					{
						type: "sankey",
						left: 10,
						right: 10,
						top: 8,
						bottom: 8,
						nodeWidth: 14,
						nodeGap: 12,
						data: nodes,
						links,
						label: {
							position: "inside",
							color: dark ? "#fff" : "#222",
							fontWeight: 500,
							backgroundColor: dark ? "#0b0b0cbf" : "#ffffffdd",
							padding: [3, 5],
							borderRadius: 4,
						},
						levels: [
							{ depth: 0, label: { position: "right" } },
							{ depth: 1, label: { position: "left" } },
						],
						lineStyle: { color: "gradient", curveness: 0.5, opacity: 0.35 },
						emphasis: { focus: "adjacency" },
					},
				],
			},
			true,
		);
	});
	return <div ref={ref} style={{ height: actions.length ? 250 : 0 }} />;
}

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

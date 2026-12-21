/* Adapted from legions-developer/evilcharts 4c2dd7c, echarts-dot and echarts-brush.
MIT License

Copyright (c) 2026 Gurbinder

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
import type { DataZoomComponentOption } from "echarts/components";
type ResolvedColors = { tokens: { background: string; foreground: string; mutedForeground: string; border: string } };
import * as echarts from "echarts/core";

// ─────────────────────────────────────────────────────────────────────────────
// Dots — map the resting/active variants onto ECharts symbols. Shared by every
// ECharts chart that draws point markers.
// ─────────────────────────────────────────────────────────────────────────────

export type DotVariant = "none" | "default" | "border" | "colored-border" | "ping";

// Dot marker paint — structurally assignable to BOTH the series-level and the
// per-datum itemStyle (the per-datum variant forbids callback color paints, so
// the broader LineSeriesOption["itemStyle"] cannot be reused for it).
export type DotItemStyleOption = {
	color?: string | echarts.graphic.LinearGradient;
	borderColor?: string | echarts.graphic.LinearGradient;
	borderWidth?: number;
	opacity?: number;
};

export type DotStyle = { size: number; itemStyle: DotItemStyleOption };

// Re-color a solid paint at a given alpha (hex #rgb/#rrggbb or rgb/rgba in, rgba
// out; named colors pass through). Used for the translucent "ping" halo ring.
function withAlpha(color: string, alpha: number): string {
	if (color.startsWith("#")) {
		let hex = color.slice(1);
		if (hex.length === 3)
			hex = hex
				.split("")
				.map((c) => c + c)
				.join("");
		const n = Number.parseInt(hex, 16);
		return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
	}
	const m = color.match(/rgba?\(([^)]+)\)/);
	if (m) {
		const [r, g, b] = m[1].split(",").map((s) => Number.parseFloat(s));
		return `rgba(${r}, ${g}, ${b}, ${alpha})`;
	}
	return color;
}

export function dotItemStyle(
	variant: DotVariant,
	paint: string | echarts.graphic.LinearGradient,
	background: string,
): DotItemStyleOption {
	switch (variant) {
		case "border":
			// Series-colored core with a thick background halo (Recharts r6 / sw5).
			return { color: paint, borderColor: background, borderWidth: 2 };
		case "colored-border":
			// Background-filled core with a thin colored ring (Recharts r3 / sw1).
			return { color: background, borderColor: paint, borderWidth: 1 };
		case "ping": {
			// Solid core wrapped in a wide, translucent same-color ring — a static
			// "ping". The ring is the symbol's BORDER (a stroke ~1.25× the core
			// radius), which fills out to a soft halo disc; a genuinely large symbol
			// would silently fail to render on a category-axis line, so we stroke a
			// small one instead.
			const halo = typeof paint === "string" ? withAlpha(paint, 0.28) : paint;
			return { color: paint, borderColor: halo, borderWidth: 10 };
		}
		case "default":
			return { color: paint, borderWidth: 0 };
		default:
			return {};
	}
}

// Sizes mirror the Recharts markers: default r3, border r6 (mostly halo), and
// colored-border r3+ring. Flattening these to one size makes the hover ring read
// LARGER than a haloed resting dot — the opposite of the Recharts twin.
export const DOT_SIZES: Record<DotVariant, number> = {
	none: 0,
	default: 6,
	border: 8,
	"colored-border": 6,
	ping: 8,
};

export function dotStyle(
	variant: DotVariant,
	paint: string | echarts.graphic.LinearGradient,
	background: string,
): DotStyle {
	return { size: DOT_SIZES[variant], itemStyle: dotItemStyle(variant, paint, background) };
}

type EChartsInstance = ReturnType<typeof echarts.init>;

const BRUSH_BORDER_OPACITY = 1; // brush frame, × border alpha (evil-brush uses the full token)

export { BRUSH_BORDER_OPACITY };

export type BrushRange = { start: number; end: number };
export type BrushGeometry = { bottom: number; height: number };

export type BrushOverlayParams = {
	range: BrushRange;
	geom: BrushGeometry;
	size: { width: number; height: number };
	tokens: ResolvedColors["tokens"];
	labels: { start: string; end: string } | null;
	showLabels: boolean;
	hover: { left: boolean; right: boolean };
};

type ZrRect = InstanceType<typeof echarts.graphic.Rect>;
type ZrCircle = InstanceType<typeof echarts.graphic.Circle>;
type ZrText = InstanceType<typeof echarts.graphic.Text>;

export type BrushOverlayElements = {
	dimLeft: ZrRect;
	dimRight: ZrRect;
	frame: ZrRect;
	pillLeft: ZrRect;
	pillRight: ZrRect;
	grips: ZrCircle[]; // 3 left + 3 right
	labelStart: ZrText;
	labelEnd: ZrText;
};

export function syncBrushOverlay(
	chart: EChartsInstance,
	store: { brushOverlay: BrushOverlayElements | null },
	params: BrushOverlayParams | null,
) {
	const zr = chart.getZr();
	if (!zr) return;

	if (!params) {
		if (store.brushOverlay) {
			const { grips, ...rest } = store.brushOverlay;
			[...Object.values(rest), ...grips].forEach((el) => {
				zr.remove(el);
			});
			store.brushOverlay = null;
		}
		return;
	}

	if (!store.brushOverlay) {
		const rect = (z: number) => new echarts.graphic.Rect({ silent: true, z, shape: {} });
		const els: BrushOverlayElements = {
			dimLeft: rect(100),
			dimRight: rect(100),
			frame: rect(101),
			pillLeft: rect(102),
			pillRight: rect(102),
			grips: Array.from({ length: 6 }, () => new echarts.graphic.Circle({ silent: true, z: 103, shape: {} })),
			labelStart: new echarts.graphic.Text({ silent: true, z: 104 }),
			labelEnd: new echarts.graphic.Text({ silent: true, z: 104 }),
		};
		const { grips, ...rest } = els;
		[...Object.values(rest), ...grips].forEach((el) => {
			zr.add(el);
		});
		store.brushOverlay = els;
	}

	const els = store.brushOverlay;
	const { range, geom, size, tokens, labels, showLabels, hover } = params;

	const trackLeft = 8;
	const trackRight = Math.max(size.width - 8, trackLeft);
	const trackWidth = trackRight - trackLeft;
	const top = size.height - geom.bottom - geom.height;
	const centerY = top + geom.height / 2;
	const selectionLeft = trackLeft + (trackWidth * range.start) / 100;
	const selectionRight = trackLeft + (trackWidth * range.end) / 100;

	const dimFill = withAlpha(tokens.background, 0.7);
	els.dimLeft.setShape({
		x: trackLeft,
		y: top,
		width: Math.max(selectionLeft - trackLeft, 0),
		height: geom.height,
	});
	els.dimLeft.setStyle({ fill: dimFill });
	els.dimRight.setShape({
		x: selectionRight,
		y: top,
		width: Math.max(trackRight - selectionRight, 0),
		height: geom.height,
	});
	els.dimRight.setStyle({ fill: dimFill });

	els.frame.setShape({
		x: selectionLeft,
		y: top,
		width: Math.max(selectionRight - selectionLeft, 0),
		height: geom.height,
		r: 6,
	});
	els.frame.setStyle({
		fill: "none",
		stroke: withAlpha(tokens.border, BRUSH_BORDER_OPACITY),
		lineWidth: 1,
	});

	// Handle pills: evil-brush's 6×16 grip pill, centered on the selection edge,
	// brightening to foreground on hover/drag.
	const pill = (el: ZrRect, x: number, hovered: boolean) => {
		el.setShape({ x: x - 3, y: centerY - 8, width: 6, height: 16, r: 3 });
		el.setStyle({ fill: hovered ? tokens.foreground : tokens.mutedForeground });
	};
	pill(els.pillLeft, selectionLeft, hover.left);
	pill(els.pillRight, selectionRight, hover.right);

	const gripFill = withAlpha(tokens.background, 0.7);
	[-4, 0, 4].forEach((offset, i) => {
		els.grips[i].setShape({ cx: selectionLeft, cy: centerY + offset, r: 1 });
		els.grips[i].setStyle({ fill: gripFill });
		els.grips[i + 3].setShape({ cx: selectionRight, cy: centerY + offset, r: 1 });
		els.grips[i + 3].setStyle({ fill: gripFill });
	});

	// Range label pills straddle the frame's bottom line — an overlay, so they
	// occupy no layout space; half the pill sits above the line, half below. Each
	// pill grows INWARD from its handle with a small inset, like the Recharts
	// labels, instead of hanging past the frame edge.
	const label = (el: ZrText, text: string, x: number, align: "left" | "right") => {
		el.setStyle({
			text,
			x: align === "left" ? Math.max(x + 6, trackLeft + 2) : Math.min(x - 6, trackRight - 2),
			y: top + geom.height,
			align,
			verticalAlign: "middle",
			fill: tokens.background,
			backgroundColor: tokens.foreground,
			padding: [2, 5],
			borderRadius: 4,
			font: "500 9px system-ui, sans-serif",
		});
		el.attr("invisible", !showLabels || !text);
	};
	label(els.labelStart, labels?.start ?? "", selectionLeft, "left");
	label(els.labelEnd, labels?.end ?? "", selectionRight, "right");
}

// ─────────────────────────────────────────────────────────────────────────────
// dataZoom slider — the transparent drag layer laid over the mini chart. Fully
// chart-agnostic: the visible frame/handles/labels are the graphic overlays
// above; this provides interaction only. Both zoom entries target only the MAIN
// x-axis (index 0), so the mini chart never filters itself. The per-chart
// mini-series (which differ per chart type) are built by the chart, not here.
// ─────────────────────────────────────────────────────────────────────────────

export function buildBrushDataZoom(params: {
	brushBottom: number;
	brushHeight: number;
	brushRange: BrushRange;
	fillerColor: string;
}): DataZoomComponentOption[] {
	const { brushBottom, brushHeight, brushRange, fillerColor } = params;

	return [
		{
			type: "slider",
			show: true,
			xAxisIndex: [0],
			left: 8,
			right: 8,
			bottom: brushBottom,
			height: brushHeight,
			// Carry the live range through every rebuild — a notMerge push
			// without start/end would reset the zoom to the full extent.
			start: brushRange.start,
			end: brushRange.end,
			brushSelect: false,
			// Range labels are overlay pills below the frame (see
			// syncBrushOverlay) — the native detail text renders INSIDE the
			// track, which is not the evil-brush look.
			showDetail: false,
			backgroundColor: "transparent",
			// The visible frame is the graphic overlay riding the selection —
			// the component's own static border stays hidden.
			borderColor: "transparent",
			fillerColor,
			dataBackground: { lineStyle: { opacity: 0 }, areaStyle: { opacity: 0 } },
			selectedDataBackground: { lineStyle: { opacity: 0 }, areaStyle: { opacity: 0 } },
			// Interaction only — the visible pills are graphic overlays (see
			// syncBrushOverlay). Kept generous for an easy grab target.
			handleIcon: "path://M -3 -5 L -3 5 A 3 3 0 0 0 3 5 L 3 -5 A 3 3 0 0 0 -3 -5 Z",
			handleSize: "35%",
			handleStyle: { opacity: 0 },
			moveHandleSize: 0,
			emphasis: { handleStyle: { opacity: 0 } },
		},
		{ type: "inside", xAxisIndex: [0] },
	];
}

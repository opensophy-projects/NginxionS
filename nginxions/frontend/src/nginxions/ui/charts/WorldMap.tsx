// World map of Analytics: countries coloured by a count (requests, page views, attacks), the name and the count on
// hover, a click filters by the country. Outlines of Natural Earth 1:110m (public domain) in the bundle
// (worldMap.json, scripts/gen-world-map.mjs): no tiles, nothing is fetched from the internet.
import cn from "classnames";
import { useEffect, useState, useMemo, useRef } from "react";
import styles from "./charts.module.css";
import { countryName, formatCount } from "./format";

interface MapData {
	width: number;
	height: number;
	top: number;
	countries: { c: string; n: string; d: string }[];
}

let cached: MapData | null = null;

/** the outlines, loaded once on first use (a separate chunk) */
function useWorldMap() {
	const [data, setData] = useState<MapData | null>(cached);
	useEffect(() => {
		if (cached) return;
		let alive = true;
		import("../worldMap.json").then((m) => {
			cached = (m.default ?? m) as MapData;
			if (alive) setData(cached);
		});
		return () => {
			alive = false;
		};
	}, []);
	return data;
}

// Invert the Equal Earth projection in scripts/gen-world-map.mjs once per outline.
// On rotation only the orthographic projection and limb clipping change.
function sphere(path: string) {
	const m = Math.sqrt(3) / 2;
	const a = 1.340264;
	const b = -0.081106;
	const c = 0.000893;
	const d = 0.003796;
	const scale = (500 * m * a) / Math.PI;
	const north = Math.PI / 3;
	const project = (v: number) => v * (a + b * v ** 2 + c * v ** 6 + d * v ** 8);
	const slope = (v: number) => a + 3 * b * v ** 2 + 7 * c * v ** 6 + 9 * d * v ** 8;
	return path
		.split("Z")
		.filter(Boolean)
		.map((ring) =>
			ring
				.slice(1)
				.split("L")
				.map((pair) => {
					const [x, y] = pair.split(",").map(Number);
					const target = project(north) - y / scale;
					let angle = target / a;
					for (let i = 0; i < 5; i++) angle -= (project(angle) - target) / slope(angle);
					const lon = ((x - 500) * m * slope(angle)) / (scale * Math.cos(angle));
					const lat = Math.max(-1, Math.min(1, Math.sin(angle) / m));
					const radius = Math.sqrt(1 - lat * lat);
					return [radius * Math.sin(lon), -lat, radius * Math.cos(lon)];
				}),
		);
}
function orthographic(rings: ReturnType<typeof sphere>, degrees: number) {
	const theta = (degrees * Math.PI) / 180;
	const cos = Math.cos(theta);
	const sin = Math.sin(theta);
	return rings
		.map((ring) => {
			let visible = false;
			const points = ring.map(([a, b, c]) => {
				const x = a * cos - c * sin;
				const depth = a * sin + c * cos;
				const y = b * 0.94 + depth * 0.341;
				const front = depth * 0.94 - b * 0.341 >= 0;
				if (front) visible = true;
				const radius = front ? 248 : 248 / (Math.hypot(x, y) || 1);
				return `${(250 + radius * x).toFixed(1)},${(250 + radius * y).toFixed(1)}`;
			});
			return visible ? `M${points.join("L")}Z` : "";
		})
		.join("");
}
interface WorldMapProps {
	globe?: boolean;

	/** ISO code → count */
	values: Map<string, number>;
	/** colour of the highest count */
	color?: string;
	format?: (n: number) => string;
	/** name of the counted thing in the tooltip, e.g. "requests" */
	unit: string;
	lowLabel: string;
	highLabel: string;
	ariaLabel: string;
	onSelect?: (code: string) => void;
	selected?: string;
}

export function WorldMap({
	values,
	color = "var(--series-1)",
	format = formatCount,
	unit,
	lowLabel,
	highLabel,
	ariaLabel,
	onSelect,
	selected,
	globe = false,
}: WorldMapProps) {
	const map = useWorldMap();
	const [rotation, rotate] = useState(15);

	const drag = useRef({ x: 0, angle: 0, moved: false, pointer: -1 });
	const outlines = useMemo(() => (globe ? map?.countries.map((c) => sphere(c.d)) : null), [globe, map]);
	const countries = useMemo(
		() =>
			outlines
				? map?.countries.map((c, i) => ({ ...c, d: orthographic(outlines[i], rotation) }))
				: map?.countries,
		[map, rotation, outlines],
	);
	const [hover, setHover] = useState<{ code: string; name: string; x: number; y: number } | null>(null);
	const max = Math.max(0, ...values.values());
	// a square root scale: one loud country does not wash out the others
	const fill = (code: string) => {
		const v = values.get(code) ?? 0;
		if (!v || !max) return "var(--background-muted)";
		const share = Math.round(18 + 82 * Math.sqrt(v / max));
		return `color-mix(in oklab, ${color} ${share}%, var(--background-muted))`;
	};
	if (!map) return <div className={styles.map} style={{ aspectRatio: "1000 / 435" }} />;
	return (
		<div className={styles.map}>
			<svg
				className={styles.mapSvg}
				style={globe ? { maxHeight: "min(60vh,570px)", touchAction: "pan-y", cursor: "grab" } : undefined}
				onPointerDown={(e) => {
					if (!globe || !e.isPrimary || e.button !== 0) return;
					drag.current = { x: e.clientX, angle: rotation, moved: false, pointer: e.pointerId };
				}}
				onPointerMove={(e) => {
					const current = drag.current;
					if (!globe || current.pointer !== e.pointerId || e.buttons !== 1) return;
					const delta = e.clientX - current.x;
					if (!current.moved && Math.abs(delta) > 3) {
						current.moved = true;
						e.currentTarget.setPointerCapture(e.pointerId);
						setHover(null);
					}
					if (current.moved)
						rotate(
							current.angle +
								(delta * 230) / Math.min(e.currentTarget.clientWidth, e.currentTarget.clientHeight),
						);
				}}
				onPointerUp={() => {
					drag.current.pointer = -1;
				}}
				onPointerCancel={() => {
					drag.current.pointer = -1;
				}}
				viewBox={globe ? "0 0 500 500" : `0 ${map.top} ${map.width} ${map.height - map.top}`}
				role="img"
				aria-label={ariaLabel}
				onMouseLeave={() => setHover(null)}
			>
				{globe && (
					<>
						<circle cx="250" cy="250" r="248" fill="var(--background)" stroke="var(--border-strong)" />
						{[-180, -120, -60, 0, 60, 120, 180].map((y) => (
							<ellipse
								key={y}
								cx="250"
								cy={250 + y}
								rx={Math.sqrt(248 ** 2 - y ** 2)}
								ry="7"
								stroke="var(--border)"
								opacity=".55"
								fill="none"
							/>
						))}
						{[55, 105, 154, 199, 230].map((x) => (
							<ellipse
								key={x}
								cx="250"
								cy="250"
								rx={x}
								ry="248"
								stroke="var(--border)"
								opacity=".55"
								fill="none"
							/>
						))}
					</>
				)}
				{countries?.map((c) => {
					const v = values.get(c.c) ?? 0;
					const active = !!onSelect && !!c.c && v > 0;
					return (
						// biome-ignore lint/a11y/noStaticElementInteractions: the counts are also in the list of countries
						<path
							key={`${c.c}-${c.n}`}
							d={c.d}
							className={cn(
								styles.country,
								active && styles.countryActive,
								(selected === c.c || hover?.code === c.c) && c.c && styles.countryHover,
							)}
							fill={
								selected && selected !== c.c && v
									? `color-mix(in oklab, ${fill(c.c)} 45%, var(--background-muted))`
									: fill(c.c)
							}
							onMouseMove={(e) => {
								if (globe && drag.current.moved && e.buttons === 1) return;
								const box = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect();
								setHover({
									code: c.c,
									name: c.c ? countryName(c.c) : c.n,
									x: e.clientX - box.left,
									y: e.clientY - box.top,
								});
							}}
							onClick={
								active
									? () => {
											if (!globe || !drag.current.moved) onSelect?.(c.c);
										}
									: undefined
							}
						/>
					);
				})}
			</svg>
			{hover && (
				<div className={styles.tooltip} style={{ top: hover.y + 14, left: Math.max(0, hover.x - 80) }}>
					<div className={styles.tooltipTitle}>{hover.name}</div>
					<div className={styles.tooltipRow}>
						<span className={styles.dot} style={{ background: color }} />
						<span>{unit}</span>
						<span>{format(values.get(hover.code) ?? 0)}</span>
					</div>
				</div>
			)}
			{!globe && (
				<div className={styles.scale}>
					<span>{lowLabel}</span>
					<span
						className={styles.scaleBar}
						style={{ background: `linear-gradient(90deg, var(--background-muted), ${color})` }}
					/>
					<span>{highLabel}</span>
				</div>
			)}
		</div>
	);
}

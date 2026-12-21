import { IconArrowUpRight, IconArrowDownRight } from "src/nginxions/ui/icons";
// A KPI card of Analytics: label, value, change against the previous period of the same length, a sparkline of the
// period at the bottom (the cards of the Cloudflare dashboard, in the card style of NginxionS).
import cn from "classnames";
import type { CSSProperties, ReactNode } from "react";
import { intl } from "src/locale";
import { InfoTip, infoOfNode } from "../InfoTip";
import { EvilSpark as Sparkline } from "../../pages/WafAnalytics/EvilCharts";
import styles from "./charts.module.css";
import { formatChange } from "./format";

// Light and dark shades stay tied to the metric when the user reorders cards.
const tones = {
	blue: ["#2563eb", "#60a5fa"],
	cyan: ["#0284a1", "#22d3ee"],
	violet: ["#7c3aed", "#a78bfa"],
	amber: ["#b77905", "#fbbf24"],
	rose: ["#db224c", "#fb5274"],
	teal: ["#0d9488", "#2dd4bf"],
	orange: ["#d45a0c", "#fb923c"],
	pink: ["#c02686", "#f472b6"],
	emerald: ["#09845e", "#34d399"],
} as const;
interface KpiProps {
	label: ReactNode;
	value: ReactNode;
	/** relative change, e.g. 0.12 */
	change?: number | null;
	/** a rise is bad (errors, response time): it is shown in the accent colour */
	riseIsBad?: boolean;
	series?: (number | null)[] | null;
	color: keyof typeof tones;
	hint?: ReactNode;
	title?: string;
}

export function Kpi({ label, value, change, riseIsBad, series, color = "blue", hint, title }: KpiProps) {
	const [light, dark] = tones[color];
	const text = formatChange(change);
	const info = infoOfNode(label);
	const good = change !== null && change !== undefined && (riseIsBad ? change <= 0 : change >= 0);
	return (
		<div
			className={cn(styles.surface, styles.kpi)}
			title={title}
			style={{ "--metric-light": light, "--metric-dark": dark } as CSSProperties}
		>
			<div className={styles.kpiLabel}>
				{label}
				{info && <InfoTip id={info} />}
			</div>
			<div className={styles.kpiValue}>
				{value}
				{text && (
					<span className={cn(styles.change, good ? styles.up : styles.down)}>
						{(change ?? 0) >= 0 ? <IconArrowUpRight size={14} /> : <IconArrowDownRight size={14} />}
						{text.slice(2)}
					</span>
				)}
			</div>
			{hint && <div className={styles.kpiHint}>{hint}</div>}
			{series && series.length > 1 ? (
				<div className={styles.spark}>
					<Sparkline values={series} color={tones[color]} />
					{!series.some((v) => v) && (
						<span className={styles.sparkEmpty}>
							{intl.formatMessage({ id: "nginxions.traffic.no-data" })}
						</span>
					)}
				</div>
			) : (
				<div style={{ height: 12 }} />
			)}
		</div>
	);
}

export function Kpis({ children }: { children: ReactNode }) {
	return <div className={styles.kpis}>{children}</div>;
}

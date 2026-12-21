import { SearchField } from "../../ui/SearchField";
import hosts from "../Hosts/Hosts.module.css";
// Metric builders for the shared dashboard. Each profile keeps its own API semantics.

import { useState } from "react";
import { Link, type useNavigate } from "react-router-dom";
import { T } from "src/locale";
import type { TrafficPeriod, Bucket, EventRow, OriginEndpoint, TopRow, Traffic, TrafficFilters } from "../../api";
import { Admonition } from "../../ui/Admonition";

import { EvilArea, EvilActions, actionColor } from "./EvilCharts";
import type { AreaSeries } from "../../ui/charts/AreaChart";
import {
	countryCode,
	countryName,
	eventCountry,
	formatBytes,
	formatCount,
	formatMs,
	formatPercent,
} from "../../ui/charts/format";
import { Kpi } from "../../ui/charts/Kpi";
import { WorldMap } from "../../ui/charts/WorldMap";

import styles from "./Analytics.module.css";
import { DataTable, Country, Panel, TopList, t, Rankings, useTrafficParams } from "./common";

interface TabProps {
	navigate: ReturnType<typeof useNavigate>;
	mapOf: "attacks" | "mitigated";
	setMapOf: (v: "attacks" | "mitigated") => void;
	data: Traffic;
	period: TrafficPeriod;
	filter: (key: keyof TrafficFilters, value: string) => void;
}

type Row = Bucket;

const area = (
	data: Row[],
	period: TrafficPeriod,
	series: AreaSeries<Row>[],
	options: {
		stacked?: boolean;
		format?: (n: number) => string;
		legendTotal?: "sum" | "none";
		aria: string;
		height?: number;
	},
) => <EvilArea data={data} period={period} series={series} {...options} />;
const bars = (
	data: Row[],
	period: TrafficPeriod,
	series: { key: string; label: string; color: string }[],
	aria: string,
) => <EvilArea data={data} period={period} series={series} aria={aria} bars />;
const kpi = (data: Traffic, key: string) => data.kpi[key] ?? null;
const rows = (data: Traffic, key: string) => (data.top?.[key] ?? []) as TopRow[];
const eventRows = (data: Traffic, key: string) => (data.top?.[key] ?? []) as EventRow[];

const STATUS_SERIES = [
	{ key: "s2xx", label: "2xx", color: "var(--series-3)" },
	{ key: "s3xx", label: "3xx", color: "var(--series-1)" },
	{ key: "s4xx", label: "4xx", color: "var(--series-5)" },
	{ key: "s5xx", label: "5xx", color: "var(--series-2)" },
	{ key: "s1xx", label: "1xx", color: "var(--series-neutral)" },
];

/** the map with its list of countries next to it */
function Geography({
	countries,
	metric,
	unit,
	filter,
	color,
	title,
	action,
}: {
	countries: TopRow[];
	metric: "requests" | "pageviews" | "mitigated";
	unit: string;
	filter?: (code: string) => void;
	color?: string;
	title: React.ReactNode;
	action?: React.ReactNode;
}) {
	const { params, set } = useTrafficParams();
	const globe = params.get("earth") === "3d";
	const layer = metric === "requests" ? params.get("trafficLayer") : null;
	const format = layer === "bytes" ? formatBytes : formatCount;
	const values = new Map<string, number>();
	for (const c of countries) {
		const v =
			layer === "bytes"
				? c.bytes
				: layer === "passed"
					? Math.max(0, c.requests - (c.mitigated ?? 0))
					: Number(c[metric] ?? 0);
		if (c.value && v > 0) values.set(c.value, (values.get(c.value) ?? 0) + v);
	}
	const sorted = [...values.entries()].sort((a, b) => b[1] - a[1]);
	return (
		<Panel title={title} wide>
			<div className={styles.geo}>
				<WorldMap
					values={values}
					color={color}
					globe={globe}
					format={format}
					unit={
						layer === "bytes"
							? t("nginxions.traffic.kpi.bytes")
							: layer === "passed"
								? t("nginxions.traffic.series.passed")
								: unit
					}
					lowLabel={t("nginxions.traffic.map.less")}
					highLabel={t("nginxions.traffic.map.more")}
					ariaLabel={t("nginxions.traffic.map")}
					onSelect={filter}
				/>
				<div className={styles.geoList}>
					<Rankings
						dimension={t("nginxions.traffic.filter.country")}
						unit={
							layer === "bytes"
								? t("nginxions.traffic.kpi.bytes")
								: layer === "passed"
									? t("nginxions.traffic.series.passed")
									: unit
						}
						tools={
							<>
								{action}
								{metric === "requests" && (
									<select
										className="form-select"
										aria-label={unit}
										value={layer ?? ""}
										onChange={(e) => set({ trafficLayer: e.target.value })}
									>
										<option value="">{unit}</option>
										<option value="passed">{t("nginxions.traffic.series.passed")}</option>
										<option value="bytes">{t("nginxions.traffic.kpi.bytes")}</option>
									</select>
								)}
								<button
									type="button"
									className="btn btn-sm"
									aria-pressed={globe}
									onClick={() => set({ earth: globe ? null : "3d" })}
								>
									{t(globe ? "nginxions.dashboard.flat" : "nginxions.dashboard.globe")}
								</button>
							</>
						}
						emptyText={t("nginxions.traffic.map.empty")}
						format={format}
						items={sorted.map(([code, v]) => ({
							key: code,
							label: <Country code={code} />,
							title: countryName(code),
							value: v,
							onClick: filter ? () => filter(code) : undefined,
						}))}
					/>
				</div>
			</div>
		</Panel>
	);
}

/** hosts with a mark for those not in NginxionS */
function HostList({
	data,
	filter,
	metric = "requests",
}: {
	data: Traffic;
	filter: TabProps["filter"];
	metric?: "requests";
}) {
	return (
		<TopList
			rows={rows(data, "hosts")}
			metric={metric}
			filter={(v) => filter("host", v)}
			label={(v) => (v === "_" || v === "" ? t("nginxions.traffic.host.none") : v)}
			sub={(r) =>
				r.known === false ? <span className={styles.unknown}>{t("nginxions.traffic.host.unknown")}</span> : null
			}
		/>
	);
}

/** requests to names that are not hosts of NginxionS: what they are and what to do */
export function UnknownHosts({ data }: { data: Traffic }) {
	const unknown = rows(data, "hosts").filter((r) => r.known === false);
	const total = unknown.reduce((n, r) => n + r.requests, 0);
	if (!total) return null;
	return (
		<Admonition
			variant="caution"
			title={<T id="nginxions.traffic.unknown-hosts.title" data={{ count: formatCount(total) }} />}
		>
			<T
				id="nginxions.traffic.unknown-hosts.text"
				data={{
					hosts: unknown
						.slice(0, 3)
						.map((r) => (r.value === "_" || !r.value ? t("nginxions.traffic.host.none") : r.value))
						.join(", "),
				}}
			/>
			<div className={styles.noticeActions}>
				<Link className="btn btn-sm" to="/waf/events?kind=requests&unknown=1">
					<T id="nginxions.traffic.unknown-hosts.show" />
				</Link>
				<Link className="btn btn-sm" to="/hosts">
					<T id="nginxions.traffic.unknown-hosts.add" />
				</Link>
				{/* NginxionS: the page for an unknown host is in Agents → Response pages now */}
				<Link className="btn btn-sm" to="/agents/block-page?page=default">
					<T id="nginxions.traffic.unknown-hosts.default" />
				</Link>
			</div>
		</Admonition>
	);
}

function RequestsTab({ data, period, filter }: TabProps) {
	const tl = data.timeline;
	const passed = tl.map((b) => ({ ...b, passed: Math.max(0, Number(b.requests ?? 0) - Number(b.mitigated ?? 0)) }));
	const hasCache = tl.some((b) => b.cacheable !== undefined);
	const cacheRows = tl.map((b) => ({
		...b,
		uncached: Math.max(0, Number(b.requests ?? 0) - Number(b.cached ?? 0)),
	}));
	return {
		"kpi.requests": (
			<Kpi
				color="blue"
				label={<T id="nginxions.traffic.kpi.requests" />}
				value={formatCount(kpi(data, "requests")?.value)}
				change={kpi(data, "requests")?.change}
				series={kpi(data, "requests")?.series}
			/>
		),
		"kpi.bytes": (
			<Kpi
				color="cyan"
				label={<T id="nginxions.traffic.kpi.bytes" />}
				value={formatBytes(kpi(data, "bytes")?.value)}
				change={kpi(data, "bytes")?.change}
				series={kpi(data, "bytes")?.series}
			/>
		),
		"kpi.visits": (
			<Kpi
				color="violet"
				label={<T id="nginxions.traffic.kpi.visits" />}
				value={formatCount(kpi(data, "visits")?.value)}
				change={kpi(data, "visits")?.change}
				series={kpi(data, "visits")?.series}
			/>
		),
		"kpi.cache-hit": (
			<Kpi
				color="amber"
				label={<T id="nginxions.traffic.kpi.cache-hit" />}
				value={formatPercent(kpi(data, "cacheHitRate")?.value)}
				hint={kpi(data, "cacheHitRate")?.value === null ? t("nginxions.traffic.kpi.cache-off") : undefined}
			/>
		),
		"kpi.5xx-rate": (
			<Kpi
				color="rose"
				label={<T id="nginxions.traffic.kpi.5xx-rate" />}
				value={formatPercent(kpi(data, "errorRate5xx")?.value)}
				change={kpi(data, "errorRate5xx")?.change}
				riseIsBad
			/>
		),
		"requests-over-time": (
			<Panel title={<T id="nginxions.traffic.requests-over-time" />}>
				{area(
					passed,
					period,
					[
						{ key: "passed", label: t("nginxions.traffic.series.passed"), color: "var(--series-1)" },
						{
							key: "mitigated",
							label: t("nginxions.traffic.series.mitigated"),
							color: "var(--series-2)",
						},
					],
					{ stacked: true, aria: t("nginxions.traffic.requests-over-time") },
				)}
			</Panel>
		),
		"bytes-over-time": (
			<Panel title={<T id="nginxions.traffic.bytes-over-time" />}>
				{area(
					tl,
					period,
					[{ key: "bytes", label: t("nginxions.traffic.series.bytes"), color: "var(--series-4)" }],
					{
						format: formatBytes,
						aria: t("nginxions.traffic.bytes-over-time"),
					},
				)}
			</Panel>
		),
		"by-status": (
			<Panel title={<T id="nginxions.traffic.by-status" />}>
				{bars(tl, period, STATUS_SERIES, t("nginxions.traffic.by-status"))}
			</Panel>
		),
		"by-cache": (
			<Panel title={<T id="nginxions.traffic.by-cache" />}>
				{hasCache ? (
					bars(
						cacheRows,
						period,
						[
							{
								key: "cached",
								label: t("nginxions.traffic.series.cached"),
								color: "var(--series-3)",
							},
							{
								key: "uncached",
								label: t("nginxions.traffic.series.uncached"),
								color: "var(--series-neutral)",
							},
						],
						t("nginxions.traffic.by-cache"),
					)
				) : (
					<p className="text-secondary small mb-0">
						<T id="nginxions.traffic.detail-only" />
					</p>
				)}
			</Panel>
		),
		geography: (
			<Geography
				title={<T id="nginxions.traffic.geography" />}
				countries={data.countries ?? []}
				metric="requests"
				unit={t("nginxions.traffic.series.requests")}
				filter={(code) => filter("country", code)}
			/>
		),
		"top.paths": (
			<Panel title={<T id="nginxions.traffic.top.paths" />}>
				<TopList
					dimension={t("nginxions.traffic.endpoints.path")}
					rows={rows(data, "paths")}
					filter={(v) => filter("path", v)}
				/>
			</Panel>
		),
		"top.ips": (
			<Panel title={<T id="nginxions.traffic.top.ips" />}>
				<TopList
					rows={rows(data, "ips")}
					filter={(v) => filter("ip", v)}
					sub={(r) => (r.country ? countryName(r.country) : null)}
				/>
			</Panel>
		),
		"top.hosts": (
			<Panel title={<T id="nginxions.traffic.top.hosts" />}>
				<HostList data={data} filter={filter} />
			</Panel>
		),
		"top.statuses": (
			<Panel title={<T id="nginxions.traffic.top.statuses" />}>
				<TopList rows={rows(data, "statuses")} filter={(v) => filter("status", v)} />
			</Panel>
		),
		"top.browsers": (
			<Panel title={<T id="nginxions.traffic.top.browsers" />}>
				<TopList rows={rows(data, "browsers")} filter={(v) => filter("browser", v)} />
			</Panel>
		),
		"top.os": (
			<Panel title={<T id="nginxions.traffic.top.os" />}>
				<TopList rows={rows(data, "os")} filter={(v) => filter("os", v)} />
			</Panel>
		),
		"top.devices": (
			<Panel title={<T id="nginxions.traffic.top.devices" />}>
				<TopList
					rows={rows(data, "devices")}
					filter={(v) => filter("device", v)}
					label={(v) => t(`nginxions.traffic.device.${v}`)}
				/>
			</Panel>
		),
		"top.protocols": (
			<Panel title={<T id="nginxions.traffic.top.protocols" />}>
				<TopList rows={rows(data, "protocols")} filter={(v) => filter("protocol", v)} />
			</Panel>
		),
		"top.nodes": (
			<Panel title={<T id="nginxions.traffic.top.nodes" />}>
				<TopList
					rows={rows(data, "nodes")}
					filter={(v) => filter("node", v)}
					label={(v) => (v === "local" ? t("nginxions.traffic.node.local") : v)}
				/>
			</Panel>
		),
		"top.agents": (
			<Panel title={<T id="nginxions.traffic.top.agents" />} wide>
				<TopList rows={rows(data, "agents")} />
			</Panel>
		),
	};
}

/** who made the page views and visits: people, bots that say so, scanners (backend events/client.js) */
const CLIENT_SERIES = [
	{ key: "Human", label: "nginxions.traffic.client.human", color: "var(--series-1)" },
	{ key: "Bot", label: "nginxions.traffic.client.bot", color: "var(--series-4)" },
	{ key: "Scanner", label: "nginxions.traffic.client.scanner", color: "var(--series-5)" },
] as const;

const byClient = (prefix: "pv" | "visit") =>
	CLIENT_SERIES.map(({ key, label, color }) => ({ key: `${prefix}${key}`, label: t(label), color }));

function VisitorsTab({ data, period, filter }: TabProps) {
	const tl = data.timeline;
	return {
		"kpi.pageviews": (
			<Kpi
				color="teal"
				label={<T id="nginxions.traffic.kpi.pageviews" />}
				value={formatCount(kpi(data, "pageviews")?.value)}
				change={kpi(data, "pageviews")?.change}
				series={kpi(data, "pageviews")?.series}
			/>
		),
		"kpi.visits": (
			<Kpi
				color="violet"
				label={<T id="nginxions.traffic.kpi.visits" />}
				value={formatCount(kpi(data, "visits")?.value)}
				change={kpi(data, "visits")?.change}
				series={kpi(data, "visits")?.series}
			/>
		),
		"pageviews-over-time": (
			<Panel title={<T id="nginxions.traffic.pageviews-over-time" />}>
				{area(tl, period, byClient("pv"), {
					stacked: true,
					aria: t("nginxions.traffic.pageviews-over-time"),
				})}
			</Panel>
		),
		"visits-over-time": (
			<Panel title={<T id="nginxions.traffic.visits-over-time" />}>
				{area(tl, period, byClient("visit"), {
					stacked: true,
					aria: t("nginxions.traffic.visits-over-time"),
				})}
			</Panel>
		),
		"pageviews-by-country": (
			<Geography
				title={<T id="nginxions.traffic.pageviews-by-country" />}
				countries={data.countries ?? []}
				metric="pageviews"
				unit={t("nginxions.traffic.kpi.pageviews")}
				filter={(code) => filter("country", code)}
			/>
		),
		"top.paths": (
			<Panel title={<T id="nginxions.traffic.top.paths" />}>
				<TopList
					dimension={t("nginxions.traffic.endpoints.path")}
					rows={rows(data, "paths")}
					filter={(v) => filter("path", v)}
				/>
			</Panel>
		),
		"top.hosts": (
			<Panel title={<T id="nginxions.traffic.top.hosts" />}>
				<HostList data={data} filter={filter} />
			</Panel>
		),
		"top.referers": (
			<Panel title={<T id="nginxions.traffic.top.referers" />}>
				<TopList rows={rows(data, "referers")} />
			</Panel>
		),
		"devices-over-time": (
			<Panel title={<T id="nginxions.traffic.devices-over-time" />} wide>
				{area(
					tl,
					period,
					(["desktop", "mobile", "tablet", "other"] as const).map((k, i) => ({
						key: k,
						label: t(`nginxions.traffic.device.${k}`),
						color: ["var(--series-1)", "var(--series-3)", "var(--series-4)", "var(--series-neutral)"][i],
					})),
					{ stacked: true, aria: t("nginxions.traffic.devices-over-time") },
				)}
			</Panel>
		),
		"top.os": (
			<Panel title={<T id="nginxions.traffic.top.os" />}>
				<TopList rows={rows(data, "os")} filter={(v) => filter("os", v)} />
			</Panel>
		),
		"top.browsers": (
			<Panel title={<T id="nginxions.traffic.top.browsers" />}>
				<TopList rows={rows(data, "browsers")} filter={(v) => filter("browser", v)} />
			</Panel>
		),
		"top.agents": (
			<Panel title={<T id="nginxions.traffic.top.agents" />} wide>
				<TopList rows={rows(data, "agents")} />
			</Panel>
		),
	};
}

function PerformanceTab({ data, period, filter }: TabProps) {
	return {
		"kpi.origin-p50": (
			<Kpi
				color="cyan"
				label={<T id="nginxions.traffic.kpi.origin-p50" />}
				value={formatMs(kpi(data, "originP50")?.value)}
				change={kpi(data, "originP50")?.change}
				series={kpi(data, "originP50")?.series}
				riseIsBad
			/>
		),
		"kpi.origin-p95": (
			<Kpi
				color="amber"
				label={<T id="nginxions.traffic.kpi.origin-p95" />}
				value={formatMs(kpi(data, "originP95")?.value)}
				change={kpi(data, "originP95")?.change}
				series={kpi(data, "originP95")?.series}
				riseIsBad
			/>
		),
		"kpi.total-p50": (
			<Kpi
				color="blue"
				label={<T id="nginxions.traffic.kpi.total-p50" />}
				value={formatMs(kpi(data, "totalP50")?.value)}
			/>
		),
		"kpi.total-p95": (
			<Kpi
				color="violet"
				label={<T id="nginxions.traffic.kpi.total-p95" />}
				value={formatMs(kpi(data, "totalP95")?.value)}
			/>
		),
		"origin-percentiles": (
			<Panel title={<T id="nginxions.traffic.origin-percentiles" />}>
				{area(
					data.timeline,
					period,
					[
						{ key: "p50", label: "p50", color: "var(--series-1)" },
						{ key: "p95", label: "p95", color: "var(--series-5)" },
						{ key: "p99", label: "p99", color: "var(--series-2)" },
					],
					{ format: formatMs, legendTotal: "none", aria: t("nginxions.traffic.origin-percentiles") },
				)}
			</Panel>
		),
		"by-protocol": (
			<Panel title={<T id="nginxions.traffic.by-protocol" />}>
				{bars(
					data.protocolTimeline ?? [],
					period,
					[
						{ key: "http1", label: "HTTP/1.x", color: "var(--series-neutral)" },
						{ key: "http2", label: "HTTP/2", color: "var(--series-1)" },
						{ key: "http3", label: "HTTP/3", color: "var(--series-3)" },
						{ key: "other", label: t("nginxions.traffic.series.other"), color: "var(--series-5)" },
					],
					t("nginxions.traffic.by-protocol"),
				)}
			</Panel>
		),
		"top.tls": (
			<Panel title={<T id="nginxions.traffic.top.tls" />}>
				<TopList rows={rows(data, "tls")} filter={(v) => filter("tls", v)} />
			</Panel>
		),
		"top.paths-bytes": (
			<Panel title={<T id="nginxions.traffic.top.paths-bytes" />}>
				<TopList
					rows={rows(data, "pathsByBytes")}
					metric="bytes"
					format={formatBytes}
					filter={(v) => filter("path", v)}
				/>
			</Panel>
		),
		"top.slow-paths": (
			<Panel title={<T id="nginxions.traffic.top.slow-paths" />} wide>
				<TopList
					rows={rows(data, "slowPaths")}
					metric="p95"
					format={formatMs}
					filter={(v) => filter("path", v)}
					sub={(r) => t("nginxions.traffic.requests-n", { n: formatCount(r.requests) })}
				/>
			</Panel>
		),
	};
}

const ACTION_LABEL: Record<string, string> = {
	"security:prevent": "nginxions.traffic.product.appsec-prevent",
	"security:detect": "nginxions.traffic.product.appsec-detect",
	"crowdsec:alert": "nginxions.traffic.product.crowdsec-alert",
	"crowdsec:ban": "nginxions.traffic.product.crowdsec-ban",
	"crowdsec:captcha": "nginxions.traffic.product.crowdsec-captcha",
	"mtls:denied": "nginxions.traffic.product.mtls",
};

function SecurityTab({ data, period, filter, navigate, mapOf, setMapOf }: TabProps) {
	// countries of the events: English names of GeoIP → ISO codes
	const attackCountries: TopRow[] = (data.attackCountries ?? []).map((r) => ({
		value: countryCode(r.value),
		requests: r.events,
		bytes: 0,
		mitigated: r.events,
	}));
	const events = (filters: Record<string, string>) =>
		navigate(
			`/waf/events?${new URLSearchParams({ ...(period === "live" ? { period: "custom", from: data.from, to: data.to } : { period }), kind: "agents", ...filters })}`,
		);
	const actions = (data.actions ?? [])
		.map((a) => {
			const id = ACTION_LABEL[`${a.kind}:${a.action.toLowerCase()}`];
			return {
				key: `${a.kind}:${a.action}`,
				label: id ? t(id) : `${t(`nginxions.traffic.kind.${a.kind}`)}: ${a.action}`,
				value: a.events,
				onClick: () => events({ kind: a.kind, action: a.action }),
			};
		})
		.sort((a, b) => b.value - a.value);
	const tl = data.timeline;
	return {
		"kpi.requests": (
			<Kpi
				color="blue"
				label={<T id="nginxions.traffic.kpi.requests" />}
				value={formatCount(kpi(data, "requests")?.value)}
				change={kpi(data, "requests")?.change}
				series={kpi(data, "requests")?.series}
			/>
		),
		"kpi.mitigated": (
			<Kpi
				color="rose"
				label={<T id="nginxions.traffic.kpi.mitigated" />}
				value={formatCount(kpi(data, "mitigated")?.value)}
				change={kpi(data, "mitigated")?.change}
				series={kpi(data, "mitigated")?.series}
			/>
		),
		"kpi.mitigated-rate": (
			<Kpi
				color="orange"
				label={<T id="nginxions.traffic.kpi.mitigated-rate" />}
				value={formatPercent(kpi(data, "mitigatedRate")?.value)}
				change={kpi(data, "mitigatedRate")?.change}
			/>
		),
		"kpi.appsec": (
			<Kpi
				color="violet"
				label={<T id="nginxions.traffic.kpi.appsec" />}
				value={formatCount(kpi(data, "appsec")?.value)}
				series={kpi(data, "appsec")?.series}
			/>
		),
		"kpi.crowdsec": (
			<Kpi
				color="amber"
				label={<T id="nginxions.traffic.kpi.crowdsec" />}
				value={formatCount(kpi(data, "crowdsec")?.value)}
				series={kpi(data, "crowdsec")?.series}
			/>
		),
		"kpi.rate-limited": (
			<Kpi
				color="pink"
				label={<T id="nginxions.traffic.kpi.rate-limited" />}
				value={formatCount(kpi(data, "rateLimited")?.value)}
				series={kpi(data, "rateLimited")?.series}
			/>
		),
		"outcomes-over-time": (
			<Panel title={<T id="nginxions.traffic.outcomes-over-time" />}>
				{area(
					tl,
					period,
					[
						{ key: "allowed", label: t("nginxions.traffic.series.passed"), color: "var(--series-1)" },
						{
							key: "mitigated",
							label: t("nginxions.traffic.series.mitigated"),
							color: "var(--series-2)",
						},
					],
					{ stacked: true, aria: t("nginxions.traffic.outcomes-over-time") },
				)}
			</Panel>
		),
		"attacks-over-time": (
			<Panel title={<T id="nginxions.traffic.attacks-over-time" />}>
				{area(
					data.productTimeline ?? [],
					period,
					[
						{
							key: "appsecPrevent",
							label: t("nginxions.traffic.product.appsec-prevent"),
							color: "var(--series-4)",
						},
						{
							key: "appsecDetect",
							label: t("nginxions.traffic.product.appsec-detect"),
							color: "var(--series-1)",
						},
						{
							key: "crowdsecBan",
							label: t("nginxions.traffic.product.crowdsec-ban"),
							color: "var(--series-2)",
						},
						{
							key: "crowdsecAlert",
							label: t("nginxions.traffic.product.crowdsec-alert"),
							color: "var(--series-5)",
						},
						{ key: "mtls", label: t("nginxions.traffic.product.mtls"), color: "var(--series-3)" },
					],
					{ stacked: true, aria: t("nginxions.traffic.attacks-over-time") },
				)}
			</Panel>
		),
		"mitigations-by-answer": (
			<Panel title={<T id="nginxions.traffic.mitigations-by-answer" />}>
				{bars(
					tl,
					period,
					[
						{ key: "refused", label: t("nginxions.traffic.answer.403"), color: "var(--series-2)" },
						{ key: "rateLimited", label: t("nginxions.traffic.answer.429"), color: "var(--series-5)" },
						{
							key: "dropped",
							label: t("nginxions.traffic.answer.444"),
							color: "var(--series-neutral)",
						},
						{ key: "mtls", label: t("nginxions.traffic.answer.mtls"), color: "var(--series-3)" },
					],
					t("nginxions.traffic.mitigations-by-answer"),
				)}
			</Panel>
		),
		"security-actions": (
			<Panel title={<T id="nginxions.traffic.security-actions" />}>
				<div className={actions.length ? styles.split : undefined}>
					{!!actions.length && <EvilActions actions={actions} />}
					<div>
						<Rankings
							share
							dimension={t("nginxions.dashboard.actions")}
							emptyText={t("nginxions.traffic.no-attacks")}
							items={actions.map((a, i) => ({
								...a,
								title: a.label,
								label: (
									<>
										<span className={styles.swatch} style={{ background: actionColor(i) }} />
										{a.label}
									</>
								),
							}))}
						/>
					</div>
				</div>
			</Panel>
		),
		"attack-map": (
			<Geography
				title={<T id="nginxions.traffic.attack-map" />}
				countries={mapOf === "attacks" ? attackCountries : (data.countries ?? [])}
				metric="mitigated"
				unit={
					mapOf === "attacks"
						? t("nginxions.traffic.series.attacks")
						: t("nginxions.traffic.series.mitigated")
				}
				color="var(--series-2)"
				filter={mapOf === "mitigated" ? (code) => filter("country", code) : undefined}
				action={
					<select
						className="form-select"
						aria-label={t("nginxions.traffic.attack-map")}
						value={mapOf}
						onChange={(e) => setMapOf(e.target.value === "mitigated" ? "mitigated" : "attacks")}
					>
						{(["attacks", "mitigated"] as const).map((m) => (
							<option key={m} value={m}>
								{t(`nginxions.traffic.map.${m}`)}
							</option>
						))}
					</select>
				}
			/>
		),
		"top.attack-types": (
			<Panel title={<T id="nginxions.traffic.top.attack-types" />}>
				<Rankings
					emptyText={t("nginxions.traffic.no-attacks")}
					items={eventRows(data, "attackTypes").map((r) => ({
						key: r.value,
						label: r.value || t("nginxions.traffic.unknown"),
						value: r.events,
					}))}
				/>
			</Panel>
		),
		"top.attack-sources": (
			<Panel title={<T id="nginxions.traffic.top.attack-sources" />}>
				<Rankings
					emptyText={t("nginxions.traffic.no-attacks")}
					items={eventRows(data, "attackSources").map((r) => ({
						key: r.value,
						label: r.value,
						value: r.events,
						sub: r.country ? eventCountry(r.country) : undefined,
						onClick: () => events({ ip: r.value }),
					}))}
				/>
			</Panel>
		),
		"top.attack-paths": (
			<Panel title={<T id="nginxions.traffic.top.attack-paths" />}>
				<Rankings
					emptyText={t("nginxions.traffic.no-attacks")}
					items={eventRows(data, "attackPaths").map((r) => ({
						key: r.value,
						label: r.value,
						value: r.events,
						onClick: () => events({ q: r.value }),
					}))}
				/>
			</Panel>
		),
		"top.mitigated-paths": (
			<Panel title={<T id="nginxions.traffic.top.mitigated-paths" />}>
				<TopList
					dimension={t("nginxions.traffic.endpoints.path")}
					rows={rows(data, "paths")}
					filter={(v) => filter("path", v)}
				/>
			</Panel>
		),
		"top.mitigated-ips": (
			<Panel title={<T id="nginxions.traffic.top.mitigated-ips" />} wide>
				<TopList
					rows={rows(data, "ips")}
					filter={(v) => filter("ip", v)}
					sub={(r) => (r.country ? countryName(r.country) : null)}
				/>
			</Panel>
		),
	};
}

function CacheTab({ data, period, filter }: TabProps) {
	const tl = data.timeline.map((b) => ({
		...b,
		uncachedBytes: Math.max(0, Number(b.bytes ?? 0) - Number(b.cachedBytes ?? 0)),
	}));
	return {
		"kpi.cache-hit": (
			<Kpi
				color="amber"
				label={<T id="nginxions.traffic.kpi.cache-hit" />}
				value={formatPercent(kpi(data, "hitRate")?.value)}
			/>
		),
		"kpi.cached": (
			<Kpi
				color="teal"
				label={<T id="nginxions.traffic.kpi.cached" />}
				value={formatCount(kpi(data, "cached")?.value)}
				series={kpi(data, "cached")?.series}
			/>
		),
		"kpi.uncached": (
			<Kpi
				color="orange"
				label={<T id="nginxions.traffic.kpi.uncached" />}
				value={formatCount(kpi(data, "uncached")?.value)}
				series={kpi(data, "uncached")?.series}
			/>
		),
		"kpi.cached-bytes": (
			<Kpi
				color="violet"
				label={<T id="nginxions.traffic.kpi.cached-bytes" />}
				value={formatBytes(kpi(data, "cachedBytes")?.value)}
				series={kpi(data, "cachedBytes")?.series}
			/>
		),
		"kpi.bytes": (
			<Kpi
				color="cyan"
				label={<T id="nginxions.traffic.kpi.bytes" />}
				value={formatBytes(kpi(data, "bytes")?.value)}
				series={kpi(data, "bytes")?.series}
			/>
		),
		"kpi.saved": (
			<Kpi
				color="emerald"
				label={<T id="nginxions.traffic.kpi.saved" />}
				value={formatPercent(kpi(data, "savedRate")?.value)}
			/>
		),
		"by-cache": (
			<Panel title={<T id="nginxions.traffic.by-cache" />} wide>
				{bars(
					tl,
					period,
					[
						{ key: "hit", label: "HIT", color: "var(--series-3)" },
						{ key: "miss", label: "MISS", color: "var(--series-2)" },
						{ key: "expired", label: "EXPIRED", color: "var(--series-5)" },
						{ key: "bypass", label: "BYPASS", color: "var(--series-4)" },
						{ key: "other", label: t("nginxions.traffic.series.other"), color: "var(--series-1)" },
						{
							key: "none",
							label: t("nginxions.traffic.series.not-cacheable"),
							color: "var(--series-neutral)",
						},
					],
					t("nginxions.traffic.by-cache"),
				)}
			</Panel>
		),
		"cached-vs-uncached": (
			<Panel title={<T id="nginxions.traffic.cached-vs-uncached" />}>
				{area(
					tl,
					period,
					[
						{ key: "cached", label: t("nginxions.traffic.series.cached"), color: "var(--series-3)" },
						{
							key: "uncached",
							label: t("nginxions.traffic.series.uncached"),
							color: "var(--series-neutral)",
						},
					],
					{ stacked: true, aria: t("nginxions.traffic.cached-vs-uncached") },
				)}
			</Panel>
		),
		"bytes-cached-vs-uncached": (
			<Panel title={<T id="nginxions.traffic.bytes-cached-vs-uncached" />}>
				{area(
					tl,
					period,
					[
						{
							key: "cachedBytes",
							label: t("nginxions.traffic.series.cached"),
							color: "var(--series-3)",
						},
						{
							key: "uncachedBytes",
							label: t("nginxions.traffic.series.uncached"),
							color: "var(--series-neutral)",
						},
					],
					{ stacked: true, format: formatBytes, aria: t("nginxions.traffic.bytes-cached-vs-uncached") },
				)}
			</Panel>
		),
		"top.cached-paths": (
			<Panel title={<T id="nginxions.traffic.top.cached-paths" />}>
				<TopList rows={rows(data, "cachedPaths")} filter={(v) => filter("path", v)} />
			</Panel>
		),
		"top.uncached-paths": (
			<Panel title={<T id="nginxions.traffic.top.uncached-paths" />}>
				<TopList rows={rows(data, "uncachedPaths")} filter={(v) => filter("path", v)} />
			</Panel>
		),
		"top.cached-types": (
			<Panel title={<T id="nginxions.traffic.top.cached-types" />}>
				<TopList rows={rows(data, "cachedTypes")} filter={(v) => filter("contentType", v)} />
			</Panel>
		),
		"top.uncached-types": (
			<Panel title={<T id="nginxions.traffic.top.uncached-types" />}>
				<TopList rows={rows(data, "uncachedTypes")} filter={(v) => filter("contentType", v)} />
			</Panel>
		),
		"top.cache-statuses": (
			<Panel title={<T id="nginxions.traffic.top.cache-statuses" />} wide>
				<TopList rows={rows(data, "statuses")} filter={(v) => filter("cache", v)} />
			</Panel>
		),
	};
}

function Endpoints({ rows: list, filter }: { rows: OriginEndpoint[]; filter: TabProps["filter"] }) {
	const [q, setQ] = useState("");
	const shown = list.filter((r) => !q || `${r.host}${r.path}`.toLowerCase().includes(q.toLowerCase()));
	return (
		<>
			<SearchField placeholder={t("nginxions.traffic.endpoints.search")} value={q} onChange={setQ} />
			<DataTable
				key={q}
				rows={shown}
				rowKey={(r) => `${r.host} ${r.path}`}
				columns={[
					{
						label: t("nginxions.traffic.endpoints.path"),
						value: (r) => r.path,
						render: (r) => (
							<button
								type="button"
								title={r.path}
								className={hosts.nameLink}
								onClick={() => filter("path", r.path)}
							>
								{r.path}
							</button>
						),
					},
					{ label: t("nginxions.traffic.endpoints.host"), value: (r) => r.host },
					{ label: "p95", value: (r) => r.p95, render: (r) => formatMs(r.p95) },
					{ label: "4xx", value: (r) => r.rate4xx, render: (r) => formatPercent(r.rate4xx, 1) },
					{ label: "5xx", value: (r) => r.rate5xx, render: (r) => formatPercent(r.rate5xx, 1) },
					{ label: t("nginxions.traffic.endpoints.failed"), value: (r) => r.failed },
					{ label: t("nginxions.traffic.endpoints.requests"), value: (r) => r.requests },
				]}
			/>
			{!shown.length && <T id="nginxions.traffic.no-data" />}
		</>
	);
}

function OriginTab({ data, period, filter }: TabProps) {
	return {
		"kpi.reachability": (
			<Kpi
				color="emerald"
				label={<T id="nginxions.traffic.kpi.reachability" />}
				value={formatPercent(kpi(data, "reachability")?.value)}
			/>
		),
		"kpi.connection": (
			<Kpi
				color="blue"
				label={<T id="nginxions.traffic.kpi.connection" />}
				value={formatPercent(kpi(data, "connectionSuccess")?.value)}
			/>
		),
		"kpi.origin-p50": (
			<Kpi
				color="cyan"
				label={<T id="nginxions.traffic.kpi.origin-p50" />}
				value={formatMs(kpi(data, "p50")?.value)}
				series={kpi(data, "p50")?.series}
			/>
		),
		"kpi.origin-errors": (
			<Kpi
				color="rose"
				label={<T id="nginxions.traffic.kpi.origin-errors" />}
				value={formatPercent(kpi(data, "errorRate")?.value)}
			/>
		),
		"kpi.to-origin": (
			<Kpi
				color="violet"
				label={<T id="nginxions.traffic.kpi.to-origin" />}
				value={formatCount(kpi(data, "requests")?.value)}
				series={kpi(data, "requests")?.series}
			/>
		),
		"kpi.origin-bytes": (
			<Kpi
				color="cyan"
				label={<T id="nginxions.traffic.kpi.origin-bytes" />}
				value={formatBytes(kpi(data, "bytes")?.value)}
			/>
		),
		"origin-outcomes": (
			<Panel title={<T id="nginxions.traffic.origin-outcomes" />}>
				{area(
					data.timeline,
					period,
					[
						{ key: "reached", label: t("nginxions.traffic.series.reached"), color: "var(--series-1)" },
						{ key: "failed", label: t("nginxions.traffic.series.failed"), color: "var(--series-2)" },
					],
					{ stacked: true, aria: t("nginxions.traffic.origin-outcomes") },
				)}
			</Panel>
		),
		"origin-breakdown": (
			<Panel title={<T id="nginxions.traffic.origin-breakdown" />}>
				{area(
					data.timeline,
					period,
					[
						{
							key: "connectMs",
							label: t("nginxions.traffic.series.connect"),
							color: "var(--series-1)",
						},
						{ key: "upstreamMs", label: t("nginxions.traffic.series.wait"), color: "var(--series-5)" },
					],
					{ format: formatMs, legendTotal: "none", aria: t("nginxions.traffic.origin-breakdown") },
				)}
			</Panel>
		),
		"origin-percentiles": (
			<Panel title={<T id="nginxions.traffic.origin-percentiles" />}>
				{area(
					data.percentiles ?? [],
					period,
					[
						{ key: "p50", label: "p50", color: "var(--series-1)" },
						{ key: "p95", label: "p95", color: "var(--series-5)" },
						{ key: "p99", label: "p99", color: "var(--series-2)" },
					],
					{ format: formatMs, legendTotal: "none", aria: t("nginxions.traffic.origin-percentiles") },
				)}
			</Panel>
		),
		"origin-requests": (
			<Panel title={<T id="nginxions.traffic.origin-requests" />}>
				{area(
					data.timeline,
					period,
					[{ key: "toOrigin", label: t("nginxions.traffic.series.requests"), color: "var(--series-3)" }],
					{
						aria: t("nginxions.traffic.origin-requests"),
					},
				)}
			</Panel>
		),
		"origin-statuses": (
			<Panel title={<T id="nginxions.traffic.origin-statuses" />}>
				{bars(
					data.timeline,
					period,
					[
						{ key: "u2xx", label: "2xx", color: "var(--series-3)" },
						{ key: "u3xx", label: "3xx", color: "var(--series-1)" },
						{ key: "u4xx", label: "4xx", color: "var(--series-5)" },
						{ key: "u5xx", label: "5xx", color: "var(--series-2)" },
						{ key: "u1xx", label: "1xx", color: "var(--series-neutral)" },
					],
					t("nginxions.traffic.origin-statuses"),
				)}
			</Panel>
		),
		"top.origin-paths": (
			<Panel title={<T id="nginxions.traffic.top.origin-paths" />}>
				<TopList
					dimension={t("nginxions.traffic.endpoints.path")}
					rows={rows(data, "paths")}
					filter={(v) => filter("path", v)}
				/>
			</Panel>
		),
		"top.origin-statuses": (
			<Panel title={<T id="nginxions.traffic.top.origin-statuses" />}>
				<TopList rows={rows(data, "statuses")} />
			</Panel>
		),
		"top.origins": (
			<Panel title={<T id="nginxions.traffic.top.origins" />}>
				<TopList rows={rows(data, "origins")} filter={(v) => filter("origin", v)} />
			</Panel>
		),
		endpoints: (
			<Panel title={<T id="nginxions.traffic.endpoints" />} wide>
				<Endpoints rows={(data.top?.endpoints ?? []) as OriginEndpoint[]} filter={filter} />
			</Panel>
		),
	};
}

export const METRICS: Record<string, Partial<Record<Block, string[]>>> = {
	requests: {
		summary: ["kpi.requests", "kpi.bytes", "kpi.visits", "kpi.cache-hit", "kpi.5xx-rate"],
		timeline: ["requests-over-time", "bytes-over-time"],
		distribution: ["by-status", "by-cache"],
		map: ["geography"],
		explorer: [
			"top.paths",
			"top.ips",
			"top.hosts",
			"top.statuses",
			"top.browsers",
			"top.os",
			"top.devices",
			"top.protocols",
			"top.nodes",
			"top.agents",
		],
	},
	visitors: {
		summary: ["kpi.pageviews", "kpi.visits"],
		timeline: ["pageviews-over-time", "visits-over-time", "devices-over-time"],
		map: ["pageviews-by-country"],
		explorer: ["top.paths", "top.hosts", "top.referers", "top.os", "top.browsers", "top.agents"],
	},
	performance: {
		summary: ["kpi.origin-p50", "kpi.origin-p95", "kpi.total-p50", "kpi.total-p95"],
		timeline: ["origin-percentiles"],
		distribution: ["by-protocol"],
		explorer: ["top.tls", "top.paths-bytes", "top.slow-paths"],
	},
	security: {
		summary: [
			"kpi.requests",
			"kpi.mitigated",
			"kpi.mitigated-rate",
			"kpi.appsec",
			"kpi.crowdsec",
			"kpi.rate-limited",
		],
		timeline: ["outcomes-over-time", "attacks-over-time"],
		distribution: ["mitigations-by-answer", "security-actions"],
		map: ["attack-map"],
		explorer: [
			"top.attack-types",
			"top.attack-sources",
			"top.attack-paths",
			"top.mitigated-paths",
			"top.mitigated-ips",
		],
	},
	cache: {
		summary: ["kpi.cache-hit", "kpi.cached", "kpi.uncached", "kpi.cached-bytes", "kpi.bytes", "kpi.saved"],
		distribution: ["by-cache"],
		timeline: ["cached-vs-uncached", "bytes-cached-vs-uncached"],
		explorer: [
			"top.cached-paths",
			"top.uncached-paths",
			"top.cached-types",
			"top.uncached-types",
			"top.cache-statuses",
		],
	},
	origin: {
		summary: [
			"kpi.reachability",
			"kpi.connection",
			"kpi.origin-p50",
			"kpi.origin-errors",
			"kpi.to-origin",
			"kpi.origin-bytes",
		],
		timeline: ["origin-outcomes", "origin-breakdown", "origin-percentiles", "origin-requests"],
		distribution: ["origin-statuses"],
		explorer: ["top.origin-paths", "top.origin-statuses", "top.origins", "endpoints"],
	},
};
export type Block = "summary" | "map" | "timeline" | "distribution" | "explorer";
export const TAB_VIEWS = {
	requests: RequestsTab,
	visitors: VisitorsTab,
	performance: PerformanceTab,
	security: SecurityTab,
	cache: CacheTab,
	origin: OriginTab,
} as const;

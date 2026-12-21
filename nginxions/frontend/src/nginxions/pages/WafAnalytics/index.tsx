import { IconFilter, IconX } from "@tabler/icons-react";

import { useState, useRef, useEffect } from "react";

import { HasPermission } from "src/components";
import { T } from "src/locale";
import { VIEW } from "src/modules/Permissions";
import type { TrafficFilters } from "../../api";
import { countryName, formatBytes, formatMs } from "../../ui/charts/format";

import hostStyles from "../Hosts/Hosts.module.css";

import styles from "./Analytics.module.css";
import { FILTER_KEYS, PERIODS, TABS, t, useTrafficParams } from "./common";
import { LiveNow } from "./Live";
import { Dashboard, cards, selectedCards } from "./Dashboard";

const VIEWS = ["live", ...PERIODS] as const;

/** fields of "Add filter" (those with a list of choices get a select) */
const FILTER_FIELDS: { key: keyof TrafficFilters; choices?: string[]; placeholder?: string }[] = [
	{ key: "host", placeholder: "example.com" },
	{ key: "country", placeholder: "DE" },
	{ key: "ip", placeholder: "203.0.113.7" },
	{ key: "path", placeholder: "/api/" },
	{ key: "status", placeholder: "404, 5xx" },
	{ key: "method", choices: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] },
	{ key: "client", choices: ["human", "bot", "scanner"] },
	{ key: "device", choices: ["desktop", "mobile", "tablet", "bot", "other"] },
	{ key: "browser", placeholder: "Chrome" },
	{ key: "os", placeholder: "Windows" },
	{ key: "protocol", choices: ["HTTP/1.1", "HTTP/2.0", "HTTP/3.0"] },
	{ key: "cache", choices: ["HIT", "MISS", "EXPIRED", "BYPASS", "STALE"] },
	{ key: "origin", placeholder: "10.0.0.2:8080" },
	{ key: "originStatus", placeholder: "502, 5xx" },
	{ key: "referer", placeholder: "google.com" },
	{ key: "port", placeholder: "443" },
	{ key: "node", placeholder: "local, n-0123456789abcdef" },
	{ key: "unknown", choices: ["1"] },
	{ key: "mitigated", choices: ["1", "0"] },
];

/** the value of a filter as shown in its chip */
const filterValue = (key: keyof TrafficFilters, value: string) =>
	key === "country"
		? value
				.split(",")
				.map((c) => countryName(c.trim()))
				.join(", ")
		: key === "device" || key === "client"
			? value
					.split(",")
					.map((d) => t(`nginxions.traffic.${key}.${d.trim()}`))
					.join(", ")
			: key === "unknown"
				? t("nginxions.traffic.filter.unknown.yes")
				: key === "mitigated"
					? t(
							value === "1"
								? "nginxions.traffic.filter.mitigated.yes"
								: "nginxions.traffic.filter.mitigated.no",
						)
					: key === "minMs" || key === "maxMs"
						? formatMs(Number(value))
						: key === "minBytes" || key === "maxBytes"
							? formatBytes(Number(value))
							: value;

export const choiceLabel = (key: keyof TrafficFilters, value: string) =>
	key === "device" || key === "client" ? t(`nginxions.traffic.${key}.${value}`) : filterValue(key, value);

const groups: [string, (keyof TrafficFilters)[]][] = [
	["request", ["host", "path", "q", "method", "status", "port"]],
	["client", ["country", "ip", "client", "device", "browser", "os", "referer", "protocol", "tls"]],
	["server", ["origin", "originStatus", "node", "cache", "contentType", "mitigated", "unknown"]],
	["limits", ["minMs", "maxMs", "minBytes", "maxBytes"]],
];
const text = (key: string) => t(`nginxions.dashboard.${key}`);
const viewLabel = (p: string) => t(p === "live" ? "nginxions.analytics.live" : `nginxions.events.period.${p}`);
function Controls({ close }: { close: () => void }) {
	const { tab, period, filters, live, params, set } = useTrafficParams();
	const modal = useRef<HTMLDialogElement>(null);
	useEffect(() => {
		const node = modal.current;
		node?.showModal();
		return () => node?.close();
	}, []);
	const [draft, update] = useState(filters);
	const [view, changeView] = useState<string>(live ? "live" : period);
	const [metrics, showMetrics] = useState(false);
	const [chosen, choose] = useState(selectedCards(tab, params.get("cards")));
	const [search, find] = useState("");
	const defaults = selectedCards(tab, null);
	const apply = () => {
		const conditions = Object.fromEntries(FILTER_KEYS.map((key) => [key, draft[key]?.trim() || null]));
		set({
			...conditions,
			period: view === "24h" ? null : view,
			cards:
				chosen.map((c) => c.id).join(",") === defaults.map((c) => c.id).join(",")
					? null
					: chosen.map((c) => c.id).join(","),
		});
		close();
	};
	return (
		<dialog ref={modal} className={styles.dialog} aria-label={text("filters")} onCancel={close}>
			<form
				onSubmit={(e) => {
					e.preventDefault();
					apply();
				}}
			>
				<div className={styles.heading}>
					<h2>{text("filters")}</h2>
					<button className="btn btn-sm ms-auto" type="button" aria-label={t("cancel")} onClick={close}>
						<IconX size={17} />
					</button>
				</div>
				<div className={styles.heading}>
					<button
						type="button"
						className="btn btn-sm"
						aria-pressed={!metrics}
						onClick={() => showMetrics(false)}
					>
						{text("conditions")}
					</button>
					<button
						type="button"
						className="btn btn-sm"
						aria-pressed={metrics}
						onClick={() => showMetrics(true)}
					>
						{text("metrics")} · {chosen.length}/{cards.length}
					</button>
				</div>
				<div className={styles.content} key={String(metrics)}>
					{metrics ? (
						<>
							<input
								className="form-control"
								type="search"
								aria-label={text("search")}
								placeholder={text("search")}
								value={search}
								onChange={(e) => find(e.target.value)}
							/>
							<div className={styles.picker}>
								{TABS.map((x) => (
									<fieldset key={x}>
										<legend>{t(`nginxions.traffic.tab.${x}`)}</legend>
										{cards
											.filter(
												(c) =>
													c.tab === x &&
													t(`nginxions.traffic.${c.key}`)
														.toLowerCase()
														.includes(search.toLowerCase()),
											)
											.map((c) => (
												<label key={c.id}>
													<input
														type="checkbox"
														checked={chosen.includes(c)}
														disabled={chosen.includes(c) && chosen.length === 1}
														onChange={() =>
															choose(
																chosen.includes(c)
																	? chosen.filter((y) => y !== c)
																	: [...chosen, c],
															)
														}
													/>
													{t(`nginxions.traffic.${c.key}`)}
												</label>
											))}
									</fieldset>
								))}
							</div>
						</>
					) : (
						<>
							<div className={styles.heading}>
								<strong>{t("nginxions.events.period")}</strong>
								{VIEWS.map((p) => (
									<button
										type="button"
										key={p}
										className="btn btn-sm"
										aria-pressed={view === p}
										onClick={() => changeView(p)}
									>
										{viewLabel(p)}
									</button>
								))}
							</div>
							{groups.map(([group, keys]) => (
								<fieldset key={group} className={styles.fields}>
									<legend>{text(group)}</legend>
									{keys.map((key) => {
										const field = FILTER_FIELDS.find((f) => f.key === key);
										const value = draft[key] ?? "";
										const change = (v: string) => update((prev) => ({ ...prev, [key]: v }));
										const unit = key.endsWith("Ms")
											? text("ms")
											: key.endsWith("Bytes")
												? text("bytes")
												: "";
										return (
											<label key={key} htmlFor={`analytics-${key}`}>
												{key === "unknown"
													? text("unknown")
													: t(`nginxions.traffic.filter.${key}`)}
												{unit && ` (${unit})`}
												{field?.choices ? (
													<select
														name={key}
														id={`analytics-${key}`}
														className="form-select"
														value={value}
														onChange={(e) => change(e.target.value)}
													>
														<option value="">{text("any")}</option>
														{value && !field.choices.includes(value) && (
															<option value={value}>{value}</option>
														)}
														{field.choices.map((v) => (
															<option key={v} value={v}>
																{choiceLabel(key, v)}
															</option>
														))}
													</select>
												) : (
													<input
														className="form-control"
														type={unit ? "number" : "text"}
														min={unit ? 0 : undefined}
														step="any"
														name={key}
														id={`analytics-${key}`}
														placeholder={field?.placeholder}
														value={value}
														onChange={(e) => change(e.target.value)}
													/>
												)}
											</label>
										);
									})}
								</fieldset>
							))}
						</>
					)}
				</div>
				<div className={styles.heading}>
					<button
						className="btn btn-sm"
						type="button"
						onClick={() => {
							if (metrics) {
								choose(defaults);
								find("");
							} else {
								update({});
								changeView("24h");
							}
						}}
					>
						{text("reset")}
					</button>
					<button className="btn btn-sm ms-auto" type="button" onClick={close}>
						{t("cancel")}
					</button>
					<button className="btn btn-primary" type="submit">
						{t("nginxions.traffic.filter.apply")}
					</button>
				</div>
			</form>
		</dialog>
	);
}

export function FilterChips({
	filters,
	remove,
	clear,
}: {
	filters: TrafficFilters;
	remove: (key: keyof TrafficFilters) => void;
	clear: () => void;
}) {
	// the search is shown in its field
	const keys = FILTER_KEYS.filter((k) => k !== "q" && filters[k]);
	if (!keys.length) return null;
	return (
		<div className={styles.chips}>
			{keys.map((k) => (
				<span key={k} className={styles.chip}>
					<span className={styles.chipKey}>{t(`nginxions.traffic.filter.${k}`)}:</span>
					<span className={styles.chipValue}>{filterValue(k, String(filters[k]))}</span>
					<button
						type="button"
						className={styles.chipRemove}
						aria-label={t("nginxions.traffic.filter.remove", { name: t(`nginxions.traffic.filter.${k}`) })}
						onClick={() => remove(k)}
					>
						<IconX size={12} />
					</button>
				</span>
			))}
			<button type="button" className={styles.linkButton} onClick={clear}>
				<T id="nginxions.traffic.filter.clear" />
			</button>
		</div>
	);
}

export function AnalyticsPage() {
	const { live, period, filters, set } = useTrafficParams();
	const [open, toggle] = useState(false);
	const active = FILTER_KEYS.filter((k) => filters[k]);
	return (
		<div className={hostStyles.page}>
			<div className={styles.heading}>
				<h1 className={hostStyles.title}>
					<T id="nginxions.analytics" />
				</h1>
				<button type="button" aria-haspopup="dialog" className="btn ms-auto" onClick={() => toggle(true)}>
					<IconFilter size={17} />
					{text("filters")} · {viewLabel(live ? "live" : period)}
					{active.length > 0 && ` (${active.length})`}
				</button>
			</div>
			{open && <Controls close={() => toggle(false)} />}
			{active.length > 0 && (
				<div className={styles.chips}>
					{active.map((k) => (
						<span className={styles.chip} key={k}>
							{t(`nginxions.traffic.filter.${k}`)} ·{" "}
							<span className={styles.chipValue}>{filterValue(k, filters[k] ?? "")}</span>
						</span>
					))}
				</div>
			)}
			{live && <LiveNow host={filters.host ?? ""} />}
			<Dashboard filter={(key, value) => set({ [key]: value })} />
		</div>
	);
}
const WafAnalytics = () => (
	<HasPermission rbac="analytics" permission={VIEW} pageLoading loadingNoLogo>
		<AnalyticsPage />
	</HasPermission>
);

export default WafAnalytics;

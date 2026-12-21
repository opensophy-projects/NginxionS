// Agents → open-appsec → Learning: readiness of the hosts, the queue of what the agent is not sure about (and the
// suggestions of the tuning service), the history of labels with undo.
import {
	IconCheck,
	IconChevronLeft,
	IconChevronRight,
	IconPlayerSkipForward,
	IconShieldX,
} from "src/nginxions/ui/icons";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import cn from "classnames";
import { useEffect, useState } from "react";
import Alert from "react-bootstrap/Alert";
import { useSearchParams } from "react-router-dom";
import { LoadingPage } from "src/components";
import { intl, T } from "src/locale";
import { showError, showSuccess } from "src/notifications";
import { setWafHost, simulateWafHost } from "../api";
import { showConfirmModal } from "../modals/ConfirmModal";
import hostStyles from "../pages/Hosts/Hosts.module.css";
import eventStyles from "../pages/WafEvents/Events.module.css";
import { SimulationNote } from "../policy/Review";
import { useCan, useRbacMe } from "../rbac/hooks";
import { Pager } from "../ui/Lists";
import { SearchField } from "../ui/SearchField";
import { dateTime, timeAgo } from "../ui/time";
import {
	type Decision,
	getLabels,
	getLearningHosts,
	getLearningSnapshots,
	getQueue,
	labelQueue,
	type LearningHost,
	type QueueGroup,
	type Reason,
	recentShift,
	type Suggestion,
	undoLabel,
} from "./api";
import { showLabelModal } from "./LabelModal";
import { showLearnedModal } from "./LearnedModal";
import styles from "./Learning.module.css";
import { showProfilesModal } from "./ProfilesModal";
import { ShiftList, SNAPSHOTS_KEY, showSnapshotsModal } from "./SnapshotsModal";
import { showStartTrialModal, showTrialReportModal } from "./TrialModal";

const t = (id: string, values?: Record<string, any>) => intl.formatMessage({ id }, values);
const PAGE_SIZE = 25;
const PERIODS = ["24h", "7d", "30d"] as const;
const REASONS: Reason[] = ["blocked", "grey", "detected"];

const useRefresh = () => {
	const queryClient = useQueryClient();
	return () => {
		for (const key of ["nginxions-learning-queue", "nginxions-learning-labels", "nginxions-learning-hosts"]) {
			queryClient.invalidateQueries({ queryKey: [key] });
		}
	};
};

function Readiness({ host }: { host: LearningHost }) {
	const level = host.stats?.level ?? 0;
	return (
		<span
			className={styles.level}
			title={host.stats ? t(`nginxions.learning.recommendation.${host.stats.recommendation}`) : ""}
		>
			<span className={styles.levelBar} aria-hidden>
				{[1, 2, 3, 4, 5, 6].map((n) => (
					<span key={n} className={cn(styles.levelStep, n <= level && styles.levelStepOn)} />
				))}
			</span>
			<T id={`nginxions.learning.readiness.${host.stats?.readiness ?? "none"}`} />
		</span>
	);
}

function Hosts({
	manage,
	label,
	restore,
	nodes,
	allHosts,
}: {
	manage: boolean;
	label: boolean;
	restore: boolean;
	/** the profile for new nodes (waf_learning:sync) */
	nodes: boolean;
	allHosts: boolean;
}) {
	const refresh = useRefresh();
	const { data, isLoading, isError, error } = useQuery({
		queryKey: ["nginxions-learning-hosts"],
		queryFn: getLearningHosts,
		refetchInterval: 60000,
	});
	// a sharp shift of what the agent learned between its last two snapshots (snapshots of learning)
	const snapshots = useQuery({
		queryKey: [SNAPSHOTS_KEY],
		queryFn: getLearningSnapshots,
		refetchInterval: 300000,
		enabled: allHosts,
	});
	const shifted = snapshots.data ? recentShift(snapshots.data.snapshots) : null;
	const [busy, setBusy] = useState<number | null>(null);

	const switchToPrevent = async (host: LearningHost) => {
		await setWafHost(host.id, {
			enabled: true,
			mode: "prevent-learn",
			minimumConfidence: host.minimumConfidence as any,
		});
		showSuccess(t("nginxions.learning.prevent.done", { name: host.name }));
		refresh();
	};

	// first what blocking would have done with the events of the last 7 days (dry run), then the switch
	const prevent = async (host: LearningHost) => {
		setBusy(host.id);
		try {
			const simulation = await simulateWafHost(host.id, "prevent-learn", "7d");
			showConfirmModal({
				tTitle: "nginxions.learning.prevent.check",
				tConfirm: "nginxions.learning.prevent",
				onConfirm: () => switchToPrevent(host),
				children: <SimulationNote simulation={simulation} />,
			});
		} catch (err: any) {
			showError(err.message);
		}
		setBusy(null);
	};

	return (
		<div className={styles.section}>
			<div className={styles.sectionHead}>
				<div>
					<h2 className={styles.sectionTitle}>
						<T id="nginxions.learning.hosts" />
					</h2>
					<p className={styles.sectionText}>
						<T id="nginxions.learning.hosts.text" />
					</p>
				</div>
				{allHosts && (
					<div className="d-flex flex-wrap gap-2">
						<button
							type="button"
							className="btn btn-sm"
							onClick={() => showProfilesModal({ label, manage: restore, nodes })}
						>
							<T id="nginxions.learning.profiles.open" />
						</button>
						<button
							type="button"
							className="btn btn-sm"
							onClick={() => showSnapshotsModal({ label, manage: restore })}
						>
							<T id="nginxions.learning.snapshots.open" />
						</button>
					</div>
				)}
			</div>
			{shifted && (
				<Alert variant="warning">
					<T id="nginxions.learning.snapshots.warning" data={{ time: dateTime(shifted.takenOn) }} />
					<ShiftList snapshot={shifted} />
				</Alert>
			)}
			{data?.error && (
				<Alert variant="warning">
					<T id="nginxions.learning.tuning-error" data={{ error: data.error }} />
				</Alert>
			)}
			<div className={cn("card", hostStyles.tableCard)}>
				{isLoading ? (
					<LoadingPage noLogo />
				) : isError || !data ? (
					<div className="card-body">
						<Alert variant="danger" className="mb-0">
							{(error as Error)?.message}
						</Alert>
					</div>
				) : (
					<div className={hostStyles.scroller}>
						<table
							className={cn("table table-vcenter card-table", hostStyles.table, styles.responsiveTable)}
						>
							<thead>
								<tr>
									<th>
										<T id="nginxions.learning.host" />
									</th>
									<th>
										<T id="nginxions.learning.mode" />
									</th>
									<th>
										<T id="nginxions.learning.readiness" />
									</th>
									<th>
										<T id="nginxions.learning.labels" />
									</th>
									<th>
										<T id="nginxions.learning.false-positives" />
									</th>
									<th />
								</tr>
							</thead>
							<tbody>
								{data.hosts.length === 0 ? (
									<tr>
										<td colSpan={6} className={hostStyles.empty}>
											<T id="nginxions.learning.hosts.empty" />
										</td>
									</tr>
								) : (
									data.hosts.map((h) => (
										<tr key={h.id}>
											<td data-label={t("nginxions.learning.host")}>{h.name}</td>
											<td data-label={t("nginxions.learning.mode")}>
												<T id={`nginxions.learning.mode.${h.mode}`} />
											</td>
											<td data-label={t("nginxions.learning.readiness")}>
												<Readiness host={h} />
												<button
													type="button"
													className="btn btn-link btn-sm p-0 ms-2"
													onClick={() => showLearnedModal({ host: h })}
												>
													<T id="nginxions.learning.learned.open" />
												</button>
												{h.stats && (
													<div className={styles.muted}>
														<T
															id={`nginxions.learning.recommendation.${h.stats.recommendation}`}
														/>
													</div>
												)}
											</td>
											<td data-label={t("nginxions.learning.labels")} className={styles.num}>
												<T
													id="nginxions.learning.labels.value"
													data={{
														benign: h.labels.benign,
														malicious: h.labels.malicious,
														queue: h.queue,
													}}
												/>
												{h.enforced > 0 && (
													<div className={styles.muted}>
														<T
															id="nginxions.learning.enforced"
															data={{ count: h.enforced }}
														/>
													</div>
												)}
											</td>
											<td
												data-label={t("nginxions.learning.false-positives")}
												className={styles.num}
											>
												{h.falsePositives.before || h.falsePositives.after ? (
													<T
														id="nginxions.learning.false-positives.value"
														data={{
															before: h.falsePositives.before,
															after: h.falsePositives.after,
														}}
													/>
												) : (
													"—"
												)}
											</td>
											<td className="text-end">
												{h.trial ? (
													// a trial of blocking: running, or over and waiting for a decision
													<div className={styles.trial}>
														<span className={styles.muted}>
															<T
																id={`nginxions.learning.trial.${h.trial.state === "running" ? "until" : "over"}`}
																data={{ time: dateTime(h.trial.endsOn) }}
															/>
														</span>
														<button
															type="button"
															className={cn(
																"btn btn-sm",
																h.trial.state !== "running" && "btn-primary",
															)}
															onClick={() =>
																showTrialReportModal({
																	host: h,
																	manage,
																	onDone: refresh,
																})
															}
														>
															<T id="nginxions.learning.trial.report" />
														</button>
													</div>
												) : (
													<div className={styles.trial}>
														{h.readyToPrevent &&
															(manage ? (
																<button
																	type="button"
																	className="btn btn-sm btn-primary"
																	disabled={busy === h.id}
																	onClick={() => prevent(h)}
																>
																	<T id="nginxions.learning.prevent" />
																</button>
															) : (
																<span className={styles.ready}>
																	<T id="nginxions.learning.ready" />
																</span>
															))}
														{manage && !String(h.mode).startsWith("prevent") && (
															<button
																type="button"
																className="btn btn-sm"
																title={t("nginxions.learning.trial.start.text")}
																onClick={() =>
																	showStartTrialModal({ host: h, onDone: refresh })
																}
															>
																<T id="nginxions.learning.trial.start" />
															</button>
														)}
													</div>
												)}
											</td>
										</tr>
									))
								)}
							</tbody>
						</table>
					</div>
				)}
			</div>
		</div>
	);
}

const DECISION_ICON: Record<Decision, React.ReactNode> = {
	benign: <IconCheck size={14} />,
	malicious: <IconShieldX size={14} />,
	dismiss: <IconPlayerSkipForward size={14} />,
};

function LabelButtons({ onLabel }: { onLabel: (d: Decision) => void }) {
	return (
		<div className={styles.actions}>
			{(["benign", "malicious", "dismiss"] as Decision[]).map((d) => (
				<button
					key={d}
					type="button"
					className="btn btn-sm"
					title={t(`nginxions.learning.decision.${d}.text`)}
					aria-label={t(`nginxions.learning.decision.${d}`)}
					onClick={() => onLabel(d)}
				>
					{DECISION_ICON[d]}
					{/* the most frequent answer keeps its word, the others are icons with a hint: the row fits the card */}
					{d === "benign" && <T id={`nginxions.learning.decision.${d}`} />}
				</button>
			))}
		</div>
	);
}

function Queue({ label }: { label: boolean }) {
	const refresh = useRefresh();
	const [params, setParams] = useSearchParams();
	const asked = params.get("period") || "";
	const period = (PERIODS as readonly string[]).includes(asked) ? asked : "7d";
	const reason = (REASONS as string[]).includes(params.get("reason") || "") ? (params.get("reason") as Reason) : null;
	const q = params.get("q") || "";
	const page = Math.max(Number.parseInt(params.get("page") || "0", 10) || 0, 0);
	const [search, setSearch] = useState(q);
	const [selection, setSelection] = useState<{ id: string; rows: Set<number> }>({ id: "", rows: new Set() });

	const update = (changes: Record<string, string>) => {
		if (!("page" in changes)) setSelection({ id: "", rows: new Set() });
		const next = new URLSearchParams(params);
		for (const [key, value] of Object.entries(changes)) {
			if (value) next.set(key, value);
			else next.delete(key);
		}
		if (!("page" in changes)) next.delete("page");
		setParams(next, { replace: true });
	};
	useEffect(() => setSearch(q), [q]);
	// biome-ignore lint/correctness/useExhaustiveDependencies: runs when the typed text changes
	useEffect(() => {
		if (search === q) return;
		const timer = setTimeout(() => update({ q: search }), 400);
		return () => clearTimeout(timer);
	}, [search]);

	const { data, isLoading, isError, error, isFetching } = useQuery({
		queryKey: ["nginxions-learning-queue", period, reason, q, page],
		queryFn: () =>
			getQueue({
				period,
				reason: reason ?? undefined,
				q: q || undefined,
				limit: PAGE_SIZE,
				offset: page * PAGE_SIZE,
			}),
		refetchInterval: 60000,
	});
	const pages = data ? Math.max(Math.ceil(data.total / PAGE_SIZE), 1) : 1;
	const id = JSON.stringify([period, reason, q, data?.revision]);
	const selected = selection.id === id ? selection.rows : new Set<number>();
	const offset = data?.offset ?? 0;
	const shown = data?.items.map((_, i) => offset + i) ?? [];
	const allShown = shown.length > 0 && shown.every((i) => selected.has(i));
	const toggle = (positions: number[], checked: boolean) => {
		const rows = new Set(selected);
		for (const i of positions) {
			if (checked) rows.add(i);
			else rows.delete(i);
		}
		setSelection({ id, rows });
	};
	const selectPage = (inputId?: string) => (
		<input
			type="checkbox"
			className="form-check-input m-0"
			id={inputId}
			aria-label={t("nginxions.learning.bulk.page")}
			checked={allShown}
			ref={(el) => {
				if (el) el.indeterminate = !allShown && shown.some((i) => selected.has(i));
			}}
			disabled={!shown.length || !data?.revision}
			onChange={() => toggle(shown, !allShown)}
		/>
	);
	const markSelected = (decision: "benign" | "malicious") => {
		if (!data?.revision || !selected.size) return;
		const positions = [...selected];
		const action = `nginxions.learning.decision.${decision}`;
		showConfirmModal({
			tTitle: "nginxions.learning.bulk.title",
			tConfirm: action,
			danger: decision === "malicious",
			children: (
				<>
					<p>
						<T
							id="nginxions.learning.bulk.confirm"
							data={{ count: positions.length, decision: t(action) }}
						/>
					</p>
					<T id="nginxions.learning.bulk.effect" />
				</>
			),
			onConfirm: async () => {
				try {
					const result = await labelQueue({
						period,
						reason,
						q,
						revision: data.revision,
						positions,
						decision,
					});
					showSuccess(t("nginxions.learning.bulk.done", { count: result.count }));
					setSelection({ id, rows: new Set() });
					if (page > 0) update({ page: "" });
				} finally {
					refresh();
				}
			},
		});
	};
	const open = (group: QueueGroup, decision: Decision) => showLabelModal({ group, decision, onDone: refresh });
	const openSuggestion = (suggestion: Suggestion, decision: Decision) =>
		showLabelModal({ suggestion, decision, onDone: refresh });

	return (
		<div className={styles.section}>
			<div className={styles.sectionHead}>
				<div>
					<h2 className={styles.sectionTitle}>
						<T id="nginxions.learning.queue" />
					</h2>
					<p className={styles.sectionText}>
						<T id="nginxions.learning.queue.text" />
					</p>
				</div>
			</div>
			<div className={cn(hostStyles.toolbar, styles.toolbar)}>
				<SearchField value={search} onChange={setSearch} placeholder={t("nginxions.learning.search")} />
				<div className={eventStyles.periods} role="group" aria-label={t("nginxions.events.period")}>
					{PERIODS.map((p) => (
						<button
							key={p}
							type="button"
							className={cn(eventStyles.period, period === p && eventStyles.periodOn)}
							aria-pressed={period === p}
							onClick={() => update({ period: p === "7d" ? "" : p })}
						>
							<T id={`nginxions.audit.period.${p}`} />
						</button>
					))}
				</div>
				<div className={styles.reasons} role="group" aria-label={t("nginxions.learning.reason")}>
					{REASONS.map((r) => (
						<button
							key={r}
							type="button"
							className={cn(styles.reason, reason === r && styles.reasonOn)}
							aria-pressed={reason === r}
							title={t(`nginxions.learning.reason.${r}.text`)}
							onClick={() => update({ reason: reason === r ? "" : r })}
						>
							<T id={`nginxions.learning.reason.${r}`} />
							<span className={styles.reasonCount}>{data?.counts[r] ?? 0}</span>
						</button>
					))}
				</div>
			</div>

			<div className={cn("card", hostStyles.tableCard)}>
				{isLoading ? (
					<LoadingPage noLogo />
				) : isError || !data ? (
					<div className="card-body">
						<Alert variant="danger" className="mb-0">
							{(error as Error)?.message}
						</Alert>
					</div>
				) : (
					<>
						{label && data.items.length > 0 && (
							<div
								role="group"
								aria-label={t("nginxions.learning.bulk.title")}
								className={cn(styles.bulk, !selected.size && "d-md-none")}
							>
								<label
									htmlFor="learning-mobile-page"
									className="d-flex d-md-none align-items-center gap-2 m-0"
								>
									{selectPage("learning-mobile-page")}
									<T id="nginxions.learning.bulk.page" />
								</label>
								{selected.size > 0 && (
									<>
										<span aria-live="polite">
											<T
												id="nginxions.learning.bulk.selected"
												data={{ count: selected.size, total: data.total }}
											/>
										</span>
										{data.total > shown.length && selected.size < data.total && (
											<button
												type="button"
												className="btn btn-sm"
												onClick={() =>
													toggle(
														Array.from({ length: data.total }, (_, i) => i),
														true,
													)
												}
											>
												<T id="nginxions.learning.bulk.all" data={{ count: data.total }} />
											</button>
										)}
										<button
											type="button"
											className="btn btn-sm"
											onClick={() => setSelection({ id, rows: new Set() })}
										>
											<T id="nginxions.learning.bulk.clear" />
										</button>
										<div className={styles.bulkActions}>
											{(["benign", "malicious"] as const).map((decision) => (
												<button
													type="button"
													className="btn btn-sm"
													key={decision}
													onClick={() => markSelected(decision)}
												>
													{DECISION_ICON[decision]}
													<T id={`nginxions.learning.decision.${decision}`} />
												</button>
											))}
										</div>
									</>
								)}
							</div>
						)}
						<div className={hostStyles.scroller}>
							<table
								className={cn(
									"table table-vcenter card-table",
									hostStyles.table,
									styles.responsiveTable,
								)}
							>
								<thead>
									<tr>
										{label && (
											<th className={cn(hostStyles.check, "d-none d-md-table-cell")}>
												{selectPage()}
											</th>
										)}
										<th>
											<T id="nginxions.learning.what" />
										</th>
										<th>
											<T id="nginxions.learning.events" />
										</th>
										<th>
											<T id="nginxions.learning.score" />
										</th>
										<th>
											<T id="nginxions.learning.last" />
										</th>
										{label && <th />}
									</tr>
								</thead>
								<tbody>
									{data.items.length === 0 ? (
										<tr>
											<td colSpan={label ? 6 : 4} className={hostStyles.empty}>
												<T id="nginxions.learning.queue.empty" />
											</td>
										</tr>
									) : (
										data.items.map((g, i) => (
											<tr
												key={g.key}
												className={cn(selected.has(offset + i) && hostStyles.rowSelected)}
											>
												{label && (
													<td className={cn(hostStyles.check, styles.selectCell)}>
														<input
															type="checkbox"
															className="form-check-input m-0"
															aria-label={t("nginxions.learning.bulk.row", {
																number: offset + i + 1,
																host: g.hostName,
																path: g.uri,
															})}
															checked={selected.has(offset + i)}
															disabled={!data.revision}
															onChange={(event) =>
																toggle([offset + i], event.target.checked)
															}
														/>
													</td>
												)}
												<td data-label={t("nginxions.learning.what")} className={styles.what}>
													<div className={styles.whatHead}>
														<span className={cn(styles.badge, styles[g.reason])}>
															<T id={`nginxions.learning.reason.${g.reason}`} />
														</span>
														{g.new && (
															<span className={styles.newMark}>
																<T id="nginxions.learning.new" />
															</span>
														)}
														<span>{g.hostName}</span>
													</div>
													<div className={styles.url}>{g.uri || "/"}</div>
													{(g.parameter || g.indicators) && (
														<div className={styles.muted}>
															{g.parameter && (
																<>
																	<T id="nginxions.learning.parameter" />:{" "}
																	<span className={styles.mono}>{g.parameter}</span>
																</>
															)}
															{g.parameter && g.indicators ? " · " : ""}
															{g.indicators}
														</div>
													)}
												</td>
												<td
													data-label={t("nginxions.learning.events")}
													className={cn(styles.num, styles.wrap)}
												>
													<div>{g.events.toLocaleString(intl.locale)}</div>
													<div className={styles.muted}>
														<T
															id="nginxions.learning.events.value"
															data={{ sources: g.sources, blocked: g.blocked }}
														/>
													</div>
												</td>
												<td data-label={t("nginxions.learning.score")} className={styles.num}>
													{g.score ?? "—"}
												</td>
												<td
													data-label={t("nginxions.learning.last")}
													className={styles.num}
													title={g.last ? dateTime(g.last) : ""}
												>
													{g.last ? timeAgo(g.last) : "—"}
												</td>
												{label && (
													<td>
														<LabelButtons onLabel={(d) => open(g, d)} />
													</td>
												)}
											</tr>
										))
									)}
								</tbody>
							</table>
						</div>
						<div className={eventStyles.pager}>
							<span>
								<T id="nginxions.learning.queue.total" data={{ total: data.total }} />
							</span>
							{isFetching && <span className="spinner-border spinner-border-sm text-secondary" />}
							<div className={eventStyles.pagerButtons}>
								<span>
									<T id="nginxions.audit.page" data={{ page: page + 1, pages }} />
								</span>
								<button
									type="button"
									className={hostStyles.tool}
									disabled={page === 0}
									onClick={() => update({ page: page > 1 ? String(page - 1) : "" })}
								>
									<IconChevronLeft size={16} />
								</button>
								<button
									type="button"
									className={hostStyles.tool}
									disabled={page + 1 >= pages}
									onClick={() => update({ page: String(page + 1) })}
								>
									<IconChevronRight size={16} />
								</button>
							</div>
						</div>
					</>
				)}
			</div>

			{data && (data.suggestions.length > 0 || data.suggestionsError) && (
				<div className={styles.section}>
					<div className={styles.sectionHead}>
						<div>
							<h2 className={styles.sectionTitle}>
								<T id="nginxions.learning.suggestions" />
							</h2>
							<p className={styles.sectionText}>
								<T id="nginxions.learning.suggestions.text" />
							</p>
						</div>
					</div>
					{data.suggestionsError && (
						<Alert variant="warning">
							<T id="nginxions.learning.tuning-error" data={{ error: data.suggestionsError }} />
						</Alert>
					)}
					{data.suggestions.length > 0 && (
						<div className={cn("card", hostStyles.tableCard)}>
							<div className={hostStyles.scroller}>
								<table
									className={cn(
										"table table-vcenter card-table",
										hostStyles.table,
										styles.responsiveTable,
									)}
								>
									<thead>
										<tr>
											<th>
												<T id="nginxions.learning.severity" />
											</th>
											<th>
												<T id="nginxions.learning.what" />
											</th>
											<th>
												<T id="nginxions.learning.attacks" />
											</th>
											{label && <th />}
										</tr>
									</thead>
									<tbody>
										{data.suggestions.map((s) => (
											<tr key={`${s.asset}:${s.id}`}>
												<td data-label={t("nginxions.learning.severity")}>
													{s.severity || "—"}
												</td>
												<td data-label={t("nginxions.learning.what")} className={styles.what}>
													<div>{s.asset}</div>
													<div className={styles.muted}>
														<T id={`nginxions.learning.scope.${s.type}`} />:{" "}
														<span className={styles.mono}>{s.title}</span>
													</div>
												</td>
												<td data-label={t("nginxions.learning.attacks")}>
													{s.attackTypes.join(", ") || "—"}
												</td>
												{label && (
													<td>
														<LabelButtons onLabel={(d) => openSuggestion(s, d)} />
													</td>
												)}
											</tr>
										))}
									</tbody>
								</table>
							</div>
						</div>
					)}
				</div>
			)}
		</div>
	);
}

function History({ label }: { label: boolean }) {
	const refresh = useRefresh();
	const [page, setPage] = useState(0);
	const { data, isLoading, isError, isPlaceholderData, error } = useQuery({
		queryKey: ["nginxions-learning-labels", page],
		queryFn: () => getLabels({ limit: PAGE_SIZE, offset: page * PAGE_SIZE }),
		placeholderData: keepPreviousData,
	});
	const pages = data ? Math.max(Math.ceil(data.total / PAGE_SIZE), 1) : 1;

	const undo = async (id: number) => {
		try {
			await undoLabel(id);
			showSuccess(t("nginxions.learning.undo.done"));
			refresh();
		} catch (err: any) {
			showError(err.message);
		}
	};

	return (
		<div className={styles.section}>
			<div className={styles.sectionHead}>
				<div>
					<h2 className={styles.sectionTitle}>
						<T id="nginxions.learning.history" />
					</h2>
					<p className={styles.sectionText}>
						<T id="nginxions.learning.history.text" />
					</p>
				</div>
			</div>
			<div className={cn("card", hostStyles.tableCard)}>
				{isLoading ? (
					<LoadingPage noLogo />
				) : isError || !data ? (
					<div className="card-body">
						<Alert variant="danger" className="mb-0">
							{(error as Error)?.message}
						</Alert>
					</div>
				) : (
					<>
						<div className={hostStyles.scroller}>
							<table
								className={cn(
									"table table-vcenter card-table",
									hostStyles.table,
									styles.responsiveTable,
								)}
							>
								<thead>
									<tr>
										<th>
											<T id="nginxions.learning.when" />
										</th>
										<th>
											<T id="nginxions.learning.decision" />
										</th>
										<th>
											<T id="nginxions.learning.what" />
										</th>
										<th>
											<T id="nginxions.learning.effects" />
										</th>
										{label && <th />}
									</tr>
								</thead>
								<tbody aria-busy={isPlaceholderData}>
									{data.items.length === 0 ? (
										<tr>
											<td colSpan={label ? 5 : 4} className={hostStyles.empty}>
												<T id="nginxions.learning.history.empty" />
											</td>
										</tr>
									) : (
										data.items.map((l) => (
											<tr key={l.id} className={cn(l.undoneOn && "text-secondary")}>
												<td data-label={t("nginxions.learning.when")} className={styles.num}>
													<div title={dateTime(l.createdOn)}>{timeAgo(l.createdOn)}</div>
													<div className={styles.muted}>{l.user?.name ?? "—"}</div>
												</td>
												<td data-label={t("nginxions.learning.decision")}>
													<span className={cn(styles.badge, styles[l.decision])}>
														<T id={`nginxions.learning.decision.${l.decision}`} />
													</span>
													{l.undoneOn && (
														<div className={styles.muted}>
															<T
																id="nginxions.learning.undone"
																data={{
																	who: l.undoneBy?.name ?? "—",
																	when: timeAgo(l.undoneOn),
																}}
															/>
														</div>
													)}
												</td>
												<td data-label={t("nginxions.learning.what")} className={styles.what}>
													<div>{l.host}</div>
													{l.features.uri !== undefined && (
														<div className={styles.url}>{l.features.uri || "/"}</div>
													)}
													<div className={styles.muted}>
														{l.scopes.length
															? l.scopes
																	.map(
																		(s) =>
																			`${t(`nginxions.learning.scope.${s.type}`)}: ${s.value}`,
																	)
																	.join(" · ")
															: "—"}
													</div>
													{l.note && <div className={styles.muted}>{l.note}</div>}
												</td>
												<td
													data-label={t("nginxions.learning.effects")}
													className={styles.muted}
												>
													{l.undoneOn ? (
														"—"
													) : l.origin === "tuning" ? (
														<T id="nginxions.learning.effect.tuning" />
													) : l.decision === "dismiss" ? (
														<T id="nginxions.learning.effect.dismiss" />
													) : (
														<>
															<div>
																{l.syncError ? (
																	<span className="text-danger">
																		<T
																			id="nginxions.learning.effect.error"
																			data={{ error: l.syncError }}
																		/>
																	</span>
																) : l.syncedOn ? (
																	<T id="nginxions.learning.effect.synced" />
																) : (
																	<T id="nginxions.learning.effect.pending" />
																)}
															</div>
															{l.exception && (
																<div>
																	<T
																		id={
																			l.exceptionActive
																				? l.expiresOn
																					? "nginxions.learning.effect.exception.until"
																					: "nginxions.learning.effect.exception"
																				: "nginxions.learning.effect.exception.ended"
																		}
																		data={{
																			date: l.expiresOn
																				? dateTime(l.expiresOn)
																				: "",
																		}}
																	/>
																</div>
															)}
															{l.banned.length > 0 && (
																<div>
																	<T
																		id="nginxions.learning.effect.banned"
																		data={{
																			count: l.banned.length,
																			duration: l.banDuration,
																		}}
																	/>
																</div>
															)}
														</>
													)}
												</td>
												{label && (
													<td className="text-end">
														{!l.undoneOn && (
															<button
																type="button"
																className="btn btn-sm"
																disabled={isPlaceholderData}
																onClick={() => undo(l.id)}
															>
																<T id="nginxions.learning.undo" />
															</button>
														)}
													</td>
												)}
											</tr>
										))
									)}
								</tbody>
							</table>
						</div>
						<Pager
							total={<T id="nginxions.learning.history.total" data={{ total: data.total }} />}
							extra={
								<span className="text-nowrap" aria-live="polite">
									<T
										id="nginxions.audit.page"
										data={{ page: Math.floor(data.offset / PAGE_SIZE) + 1, pages }}
									/>
								</span>
							}
							newer={isPlaceholderData || page === 0 ? null : () => setPage(page - 1)}
							older={isPlaceholderData || page + 1 >= pages ? null : () => setPage(page + 1)}
						/>
					</>
				)}
			</div>
		</div>
	);
}

export function LearningTab() {
	const can = useCan();
	const { data: me } = useRbacMe();
	const label = can("waf_learning", "label");
	return (
		<div>
			<p className={styles.lead}>
				<T id="nginxions.learning.description" />
			</p>
			<Queue label={label} />
			<Hosts
				allHosts={me?.scope === "all"}
				manage={can("waf_policy") && (can("proxy_hosts", "manage") || can("waf_policy", "manage"))}
				label={label}
				restore={label && can("waf_policy", "manage")}
				nodes={can("waf_learning", "sync")}
			/>
			<History label={label} />
		</div>
	);
}

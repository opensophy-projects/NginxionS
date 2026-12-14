// WAF → Agent: settings of the open-appsec agent (fail-open) and the advanced ML model.
// Applied by restarting the agent (its entrypoint reads them), traffic is not interrupted with fail-open.
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import Alert from "react-bootstrap/Alert";
import { Button, HasPermission, Loading } from "src/components";
import { useLocaleState } from "src/context";
import { formatDateTime, intl, T } from "src/locale";
import { MANAGE } from "src/modules/Permissions";
import { showError, showSuccess } from "src/notifications";
import { previousWafModel, removeWafModel, setWafAgent, uploadWafModel, type WafAgentSettings } from "../../api";
import { useWafAgent } from "../../hooks";
import { showConfirmModal } from "../../modals/ConfirmModal";

const sameSettings = (a: WafAgentSettings, b: WafAgentSettings) =>
	JSON.stringify(a.failOpen) === JSON.stringify(b.failOpen) &&
	JSON.stringify(a.sourceBan) === JSON.stringify(b.sourceBan);

function SettingsCard() {
	const queryClient = useQueryClient();
	const { data, isLoading, error } = useWafAgent();
	const [form, setForm] = useState<WafAgentSettings | null>(null);
	const [saving, setSaving] = useState(false);

	useEffect(() => {
		if (data && !form) setForm({ failOpen: data.failOpen, sourceBan: data.sourceBan });
	}, [data, form]);

	if (isLoading || !form) return error ? <Alert variant="danger">{error.message}</Alert> : <Loading noLogo />;

	const changed = !!data && !sameSettings(form, data);
	const save = () =>
		showConfirmModal({
			tTitle: "nginxions.waf.agent-settings.save",
			tConfirm: "nginxions.waf.agent-settings.save",
			children: (
				<p>
					<T id="nginxions.waf.agent-settings.restart-warning" />
				</p>
			),
			onConfirm: async () => {
				setSaving(true);
				try {
					await setWafAgent(form, true);
					showSuccess(intl.formatMessage({ id: "nginxions.waf.agent-settings.saved" }));
				} catch (err: any) {
					showError(err.message);
				} finally {
					setSaving(false);
					queryClient.invalidateQueries({ queryKey: ["nginxions-waf-agent"] });
					queryClient.invalidateQueries({ queryKey: ["nginxions-waf"] });
				}
			},
		});

	return (
		<>
			{data?.restartRequired && (
				<Alert variant="warning">
					<T id="nginxions.waf.agent-settings.pending" />
				</Alert>
			)}
			<div className="row">
				<div className="col-md-6 mb-3">
					<label className="form-check form-switch">
						<input
							className="form-check-input"
							type="checkbox"
							checked={form.failOpen.enabled}
							onChange={(e) =>
								setForm({ ...form, failOpen: { ...form.failOpen, enabled: e.target.checked } })
							}
						/>
						<span className="form-check-label">
							<T id="nginxions.waf.agent-settings.fail-open" />
						</span>
					</label>
					<div className="form-hint mb-2">
						<T id={`nginxions.waf.agent-settings.fail-open.${form.failOpen.enabled ? "on" : "off"}`} />
					</div>
					<div className="input-group">
						<span className="input-group-text">
							<T id="nginxions.waf.agent-settings.fail-open-timeout" />
						</span>
						<input
							type="number"
							className="form-control"
							min={10}
							max={10000}
							value={form.failOpen.timeoutMs}
							onChange={(e) =>
								setForm({ ...form, failOpen: { ...form.failOpen, timeoutMs: Number(e.target.value) } })
							}
						/>
						<span className="input-group-text">
							<T id="nginxions.common.ms" />
						</span>
					</div>
				</div>
			</div>
			<div className="row">
				<div className="col-md-6 mb-3">
					<label className="form-check form-switch">
						<input
							className="form-check-input"
							type="checkbox"
							checked={form.sourceBan.enabled}
							onChange={(e) =>
								setForm({ ...form, sourceBan: { ...form.sourceBan, enabled: e.target.checked } })
							}
						/>
						<span className="form-check-label">
							<T id="nginxions.waf.agent-settings.source-ban" />
						</span>
					</label>
					<div className="form-hint mb-2">
						<T id={`nginxions.waf.agent-settings.source-ban.${form.sourceBan.enabled ? "on" : "off"}`} />
					</div>
					{form.sourceBan.enabled && (
						<>
							<div className="input-group mb-2">
								<span className="input-group-text">
									<T id="nginxions.waf.agent-settings.source-ban.events" />
								</span>
								<input
									type="number"
									className="form-control"
									min={1}
									max={1000}
									value={form.sourceBan.events}
									onChange={(e) =>
										setForm({
											...form,
											sourceBan: { ...form.sourceBan, events: Number(e.target.value) },
										})
									}
								/>
							</div>
							<div className="input-group mb-2">
								<span className="input-group-text">
									<T id="nginxions.waf.agent-settings.source-ban.minutes" />
								</span>
								<input
									type="number"
									className="form-control"
									min={1}
									max={1440}
									value={form.sourceBan.minutes}
									onChange={(e) =>
										setForm({
											...form,
											sourceBan: { ...form.sourceBan, minutes: Number(e.target.value) },
										})
									}
								/>
								<span className="input-group-text">
									<T id="nginxions.waf.agent-settings.source-ban.minutes-unit" />
								</span>
							</div>
							<div className="input-group">
								<span className="input-group-text">
									<T id="nginxions.waf.agent-settings.source-ban.duration" />
								</span>
								<input
									type="number"
									className="form-control"
									min={1}
									max={10080}
									value={form.sourceBan.durationMinutes}
									onChange={(e) =>
										setForm({
											...form,
											sourceBan: { ...form.sourceBan, durationMinutes: Number(e.target.value) },
										})
									}
								/>
								<span className="input-group-text">
									<T id="nginxions.waf.agent-settings.source-ban.minutes-unit" />
								</span>
							</div>
						</>
					)}
				</div>
			</div>
			{form.sourceBan.enabled && (
				<Row>
					<Col span={6}>
						<T id="nginxions.waf.agent-settings.source-ban.events" />
						<input
							type="number"
							min={1}
							max={1000}
							value={form.sourceBan.events}
							onChange={(e) =>
								setForm({ ...form, sourceBan: { ...form.sourceBan, events: Number(e.target.value) } })
							}
						/>
					</Col>
					<Col span={6}>
						<T id="nginxions.waf.agent-settings.source-ban.minutes" />
						<input
							type="number"
							min={1}
							max={1440}
							value={form.sourceBan.minutes}
							onChange={(e) =>
								setForm({ ...form, sourceBan: { ...form.sourceBan, minutes: Number(e.target.value) } })
							}
						/>
					</Col>
				</Row>
			)}
			<HasPermission rbac="waf_policy" permission={MANAGE} hideError>
				<Button
					actionType="primary"
					size="sm"
					disabled={!changed || form.failOpen.timeoutMs < 10 || form.failOpen.timeoutMs > 10000}
					isLoading={saving}
					onClick={save}
				>
					<T id="nginxions.waf.agent-settings.save" />
				</Button>
			</HasPermission>
		</>
	);
}

const formatSize = (bytes?: number) => (bytes ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : "—");

function ModelCard() {
	const queryClient = useQueryClient();
	const { locale } = useLocaleState();
	const { data } = useWafAgent();
	const input = useRef<HTMLInputElement>(null);
	const [uploading, setUploading] = useState(false);
	const [removing, setRemoving] = useState(false);

	const upload = async (file?: File) => {
		if (!file) return;
		setUploading(true);
		try {
			await uploadWafModel(file);
			showSuccess(intl.formatMessage({ id: "nginxions.waf.model.uploaded" }));
		} catch (err: any) {
			showError(err.message);
		} finally {
			setUploading(false);
			if (input.current) input.current.value = "";
			queryClient.invalidateQueries({ queryKey: ["nginxions-waf-agent"] });
		}
	};

	const back = () =>
		showConfirmModal({
			tTitle: "nginxions.waf.model.previous",
			tConfirm: "nginxions.waf.model.previous",
			children: (
				<p>
					<T id="nginxions.waf.model.previous-warning" />
				</p>
			),
			onConfirm: async () => {
				setRemoving(true);
				try {
					await previousWafModel();
					showSuccess(intl.formatMessage({ id: "nginxions.waf.model.previous-done" }));
				} catch (err: any) {
					showError(err.message);
				} finally {
					setRemoving(false);
					queryClient.invalidateQueries({ queryKey: ["nginxions-waf-agent"] });
				}
			},
		});

	const remove = () =>
		showConfirmModal({
			tTitle: "nginxions.waf.model.remove",
			tConfirm: "nginxions.waf.model.remove",
			children: (
				<p>
					<T id="nginxions.waf.model.remove-warning" />
				</p>
			),
			onConfirm: async () => {
				setRemoving(true);
				try {
					await removeWafModel();
					showSuccess(intl.formatMessage({ id: "nginxions.waf.model.removed" }));
				} catch (err: any) {
					showError(err.message);
				} finally {
					setRemoving(false);
					queryClient.invalidateQueries({ queryKey: ["nginxions-waf-agent"] });
				}
			},
		});

	return (
		<>
			<p className="text-secondary">
				<T id="nginxions.waf.model.description" />
			</p>
			<div className="d-flex flex-wrap align-items-center gap-2">
				<div className="flex-fill text-break">
					{data?.model.present ? (
						<span className="badge bg-green-lt text-wrap">
							<T
								id="nginxions.waf.model.present"
								data={{
									size: formatSize(data.model.size),
									date: data.model.modifiedOn ? formatDateTime(data.model.modifiedOn, locale) : "—",
								}}
							/>
						</span>
					) : (
						<span className="badge bg-secondary-lt">
							<T id="nginxions.waf.model.basic" />
						</span>
					)}
					{data?.model.sha256 && <div className="form-hint">SHA-256 {data.model.sha256.slice(0, 16)}…</div>}
					{data?.model.managed && (
						<div className="form-hint">
							<T id="nginxions.waf.model.managed" />
						</div>
					)}
				</div>
				<HasPermission rbac="waf_policy" permission={MANAGE} hideError>
					{!data?.model.managed && (
						<>
							<input
								ref={input}
								type="file"
								accept=".tgz,.tar.gz,application/gzip"
								className="d-none"
								onChange={(e) => upload(e.target.files?.[0])}
							/>
							<Button size="sm" isLoading={uploading} onClick={() => input.current?.click()}>
								<T id="nginxions.waf.model.upload" />
							</Button>
							{data?.model.present && (
								<Button size="sm" isLoading={removing} onClick={remove}>
									<T id="nginxions.waf.model.remove" />
								</Button>
							)}
							{data?.model.previous?.present && (
								<Button size="sm" isLoading={removing} onClick={back}>
									<T id="nginxions.waf.model.previous" />
								</Button>
							)}
						</>
					)}
				</HasPermission>
			</div>
		</>
	);
}

export function AgentSettingsCard() {
	return (
		<div className="card">
			<div className="card-header">
				<h3 className="card-title">
					<T id="nginxions.waf.agent-settings" />
				</h3>
			</div>
			<div className="card-body">
				<SettingsCard />
				<hr />
				<h4>
					<T id="nginxions.waf.model" />
				</h4>
				<ModelCard />
			</div>
		</div>
	);
}

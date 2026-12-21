import { IconDownload, IconRefresh } from "src/nginxions/ui/icons";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useHealth } from "src/hooks";
import { intl, T } from "src/locale";
import { checkRelease, getReleaseSettings, installRelease, type ReleaseCheck, setAutoUpdate } from "../api";
import { useCan, useRbacMe } from "../rbac/hooks";
import { Dropdown } from "./Dropdown";
import styles from "./Shell.module.css";

const releaseSettingsKey = ["nginxions-release"];
const releaseStatus = {
	available: "nginxions.release.available",
	current: "nginxions.release.current",
	unavailable: "nginxions.release.unavailable",
	unpublished: "nginxions.release.unpublished",
} satisfies Record<ReleaseCheck["status"], string>;

/**
 * The version of the installation, under the row of the switches of the sidebar.
 */
export function ReleaseVersion() {
	const current = useHealth().data?.version;
	if (!current) return null;
	return (
		<span className={styles.releaseVersion}>
			<T id="nginxions.release.version" data={{ version: current }} />
		</span>
	);
}

/**
 * The check of the updates, as the first of the three switches of the sidebar: the same look as the theme and the
 * language (an inset button that opens a menu upwards). The menu holds the check, the result of it, the link to
 * the notes of the release and the automatic updates.
 */
export function ReleaseInfo() {
	const [open, setOpen] = useState(false);
	const current = useHealth().data?.version;
	const { data: actor } = useRbacMe();
	const can = useCan();
	const global = actor?.admin || actor?.scope === "all";
	const canCheck = global && can("settings");
	const canManage = global && can("settings", "manage");
	const client = useQueryClient();
	const settings = useQuery({
		queryKey: releaseSettingsKey,
		queryFn: getReleaseSettings,
		enabled: open && !!canCheck,
		retry: false,
		refetchInterval: (query) => {
			const data = query.state.data;
			if (!data) return false;
			if (data.update?.phase === "queued" || data.update?.phase === "installing") return 3000;
			return data.canAutoUpdate && !data.canInstall ? 15000 : false;
		},
	});
	const check = useMutation({ mutationFn: checkRelease });
	const save = useMutation({
		mutationFn: setAutoUpdate,
		onSuccess: (value) => {
			client.setQueryData(releaseSettingsKey, value);
		},
	});
	const install = useMutation({
		mutationFn: installRelease,
		onSuccess: (value) => {
			client.setQueryData(releaseSettingsKey, value);
			check.reset();
		},
	});
	const tag = check.data?.tag;
	const update = settings.data?.update;
	const busy = install.isPending || update?.phase === "queued" || update?.phase === "installing";
	const available = check.data?.status === "available" && tag && tag !== settings.data?.current;
	const compatible = available && tag?.split(".")[0] === current?.split(".")[0] && /^V\d+\.\d+\.\d+$/.test(tag);
	const blocked =
		available && update?.tag === tag && (update?.phase === "incompatible" || update?.phase === "restored");

	if (!current) return null;

	// without the rights to check: the version alone, as before
	if (!canCheck) return null;

	const result = (
		<div className={styles.releaseMenu}>
			<div aria-live="polite">
				{check.isError ? <T id="nginxions.release.unavailable" /> : null}
				{check.data ? <T id={releaseStatus[check.data.status]} data={{ version: tag ?? "" }} /> : null}
				{available && tag && (
					<a
						href={`https://github.com/opensophy-projects/NginxionS/releases/tag/${encodeURIComponent(tag)}`}
						target="_blank"
						rel="noreferrer"
					>
						<T id="nginxions.release.notes" />
					</a>
				)}
			</div>
			{update && (!check.data || busy || blocked) && (
				<div role="status">
					{busy && <span className="spinner-border spinner-border-sm me-2" />}
					<T id={`nginxions.release.${update.phase}`} data={{ version: update.tag }} />
					{update.phase === "updated" && current !== update.tag && (
						<button
							className="btn btn-sm w-100 mt-2"
							type="button"
							onClick={() => window.location.reload()}
						>
							<T id="nginxions.release.reload" />
						</button>
					)}
				</div>
			)}
			{install.isError && (
				<div role="alert" className="text-danger">
					<T id="nginxions.release.install-error" />
				</div>
			)}
			{canManage && compatible && tag && settings.data?.canInstall && !blocked && !busy && (
				<>
					<button className="btn btn-primary btn-sm w-100" type="button" onClick={() => install.mutate(tag)}>
						<IconDownload size={16} />
						<T id="nginxions.release.install" data={{ version: tag }} />
					</button>
					<small>
						<T id="nginxions.release.restart" />
					</small>
				</>
			)}
			{canManage &&
				settings.data &&
				!busy &&
				(!settings.data.canInstall || (available && !compatible) || blocked) && (
					<div>
						{!blocked && (
							<T
								id={
									available && !compatible
										? "nginxions.release.incompatible"
										: "nginxions.release.host-required"
								}
							/>
						)}
						<a
							href="https://github.com/opensophy-projects/NginxionS/blob/work/docs/RELEASES.md"
							target="_blank"
							rel="noreferrer"
						>
							<T id="nginxions.release.guide" />
						</a>
					</div>
				)}
			{settings.data?.canAutoUpdate && canManage && (
				<label className={styles.releaseToggle}>
					<input
						type="checkbox"
						checked={settings.data.autoUpdate}
						disabled={save.isPending}
						onChange={(event) => save.mutate(event.target.checked)}
					/>
					<T id="nginxions.release.automatic" />
				</label>
			)}
			{settings.data?.canAutoUpdate && !canManage && (
				<T id={settings.data.autoUpdate ? "nginxions.release.auto-on" : "nginxions.release.auto-off"} />
			)}
			{settings.isError || save.isError ? <T id="nginxions.release.settings-error" /> : null}
		</div>
	);

	return (
		<span className={styles.toggleWrap}>
			<Dropdown
				inline
				up
				ariaLabel={intl.formatMessage({ id: "nginxions.release.check" })}
				triggerClassName={styles.toggle}
				menuClassName={styles.menuRelease}
				onToggle={setOpen}
				trigger={
					<span className={styles.releaseIcon}>
						<IconRefresh size={16} />
					</span>
				}
				items={[
					{
						key: "check",
						label: <T id="nginxions.release.check" />,
						icon: <IconRefresh size={16} />,
						disabled: check.isPending || busy,
						// the menu stays open: the answer of the check is in it
						keepOpen: true,
						onSelect: () => {
							install.reset();
							check.mutate();
						},
					},
				]}
				header={result}
			/>
		</span>
	);
}

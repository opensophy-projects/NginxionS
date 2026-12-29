// The auto-refresh switch of Events and Requests: the time to the next update and a button to refresh now.
import { IconRefresh } from "src/nginxions/ui/icons";
import cn from "classnames";
import { useEffect, useState } from "react";
import { intl, T } from "src/locale";
import styles from "./Events.module.css";

const t = (id: string, values?: Record<string, any>) => intl.formatMessage({ id }, values);

export function RefreshControl({
	follow,
	enabled,
	intervalMs,
	updatedAt,
	isFetching,
	onFollow,
	onRefresh,
}: {
	follow: boolean;
	/** auto refresh is armed for the current view: first page, open period */
	enabled: boolean;
	intervalMs: number;
	/** dataUpdatedAt of the query: the countdown starts again when new rows arrive */
	updatedAt: number;
	isFetching: boolean;
	onFollow: (value: boolean) => void;
	onRefresh: () => void;
}) {
	const active = follow && enabled;
	const [seconds, setSeconds] = useState(Math.ceil(intervalMs / 1000));

	// biome-ignore lint/correctness/useExhaustiveDependencies: updatedAt restarts the countdown when new rows arrive
	useEffect(() => {
		if (!active) return;
		setSeconds(Math.ceil(intervalMs / 1000));
		const deadline = Date.now() + intervalMs;
		const timer = window.setInterval(() => {
			setSeconds(Math.max(0, Math.ceil((deadline - Date.now()) / 1000)));
		}, 250);
		return () => window.clearInterval(timer);
	}, [active, intervalMs, updatedAt]);

	return (
		<div className={styles.refresh}>
			<label className="form-check form-switch m-0">
				<input
					className="form-check-input"
					type="checkbox"
					checked={follow}
					onChange={(e) => onFollow(e.target.checked)}
				/>
				<span className="form-check-label">
					<T id="nginxions.waf.events.follow" />
				</span>
			</label>
			{active && (
				<span
					className={styles.refreshCountdown}
					role="timer"
					aria-label={t("nginxions.waf.events.next-refresh", { seconds })}
				>
					<T id="nginxions.waf.events.refresh-in" data={{ seconds }} />
				</span>
			)}
			<button
				type="button"
				className={styles.refreshButton}
				aria-label={t("nginxions.waf.events.refresh")}
				title={t("nginxions.waf.events.refresh")}
				disabled={isFetching}
				onClick={onRefresh}
			>
				<IconRefresh size={16} className={cn(isFetching && styles.refreshSpin)} />
			</button>
		</div>
	);
}

// Sidebar of opensophy.com/docs (content/ContentSidebar): brand, user menu, collapsible groups with a guide line, a hover highlight sliding between items and an accent
// line next to the active page; theme and language at the bottom.
import { WidgetIcon } from "@solar-icons/react/bold-duotone/widget";
import { HomeIcon } from "@solar-icons/react/bold-duotone/home";
import { ServerCogIcon } from "@solar-icons/react/bold-duotone/server-cog";
import { GlobalIcon } from "@solar-icons/react/bold-duotone/global";
import { ServerIcon } from "@solar-icons/react/bold-duotone/server";
import { KeyIcon } from "@solar-icons/react/bold-duotone/key";
import { ChartSquareIcon } from "@solar-icons/react/bold-duotone/chart-square";
import { GraphUpIcon } from "@solar-icons/react/bold-duotone/graph-up";
import { PulseIcon } from "@solar-icons/react/bold-duotone/pulse";
import { ForbiddenCircleIcon } from "@solar-icons/react/bold-duotone/forbidden-circle";
import { HistoryIcon } from "@solar-icons/react/bold-duotone/history";
import { DiplomaVerifiedIcon } from "@solar-icons/react/bold-duotone/diploma-verified";
import { ShieldIcon } from "@solar-icons/react/bold-duotone/shield";
import { ShieldCheckIcon } from "@solar-icons/react/bold-duotone/shield-check";
import { RadarIcon } from "@solar-icons/react/bold-duotone/radar";
import { WindowFrameIcon } from "@solar-icons/react/bold-duotone/window-frame";
import { RoutingIcon } from "@solar-icons/react/bold-duotone/routing";
import { SettingsIcon } from "@solar-icons/react/bold-duotone/settings";
import { UsersGroupRoundedIcon } from "@solar-icons/react/bold-duotone/users-group-rounded";
import { ShieldUserIcon } from "@solar-icons/react/bold-duotone/shield-user";
import { BellIcon } from "@solar-icons/react/bold-duotone/bell";
import { TuningIcon } from "@solar-icons/react/bold-duotone/tuning";
import { MagnifierIcon } from "@solar-icons/react/bold-duotone/magnifier";
import { AltArrowRightIcon } from "@solar-icons/react/bold-duotone/alt-arrow-right";

import cn from "classnames";
import { type CSSProperties, useEffect, useMemo, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useUser } from "src/hooks";
import { intl, T } from "src/locale";
import { useCan } from "../rbac/hooks";
import { Brand, LocaleSwitch, ThemeToggle, UserMenu } from "./Controls";
import { containsActive, isActivePath, type NavItem, navigation, visibleItems } from "./menu";
import { ReleaseInfo, ReleaseVersion } from "./ReleaseInfo";
import styles from "./Shell.module.css";

// Solar Icons by 480 Design, CC BY 4.0. See public/solar-icons.txt.
const icons: Record<string, typeof WidgetIcon> = {
	overview: WidgetIcon,
	"overview-status": HomeIcon,
	services: ServerCogIcon,
	hosts: GlobalIcon,
	"hosts-list": ServerIcon,
	access: KeyIcon,
	analytics: ChartSquareIcon,
	"waf-analytics": GraphUpIcon,
	"waf-events": PulseIcon,
	blocks: ForbiddenCircleIcon,
	audit: HistoryIcon,
	certificates: DiplomaVerifiedIcon,
	agents: ShieldIcon,
	"agent-openappsec": ShieldCheckIcon,
	crowdsec: RadarIcon,
	"block-page": WindowFrameIcon,
	nodes: RoutingIcon,
	administration: SettingsIcon,
	users: UsersGroupRoundedIcon,
	roles: ShieldUserIcon,
	notifications: BellIcon,
	settings: TuningIcon,
};
interface Indicator {
	top: number;
	height: number;

	visible: boolean;
}
const hidden: Indicator = { top: 0, height: 0, visible: false };

interface Props {
	/** closes the mobile drawer when opening a page or an account dialog */
	onLeave?: () => void;
}

export function Sidebar({ onLeave }: Props) {
	const { pathname } = useLocation();
	const [search, setSearch] = useState("");
	const { data: me } = useUser("me");
	const [expanded, setExpanded] = useState<Record<string, boolean>>({});
	const [hover, setHover] = useState<Indicator>(hidden);
	const nav = useRef<HTMLElement>(null);

	const can = useCan();
	const items = useMemo(() => visibleItems(navigation, me, can), [me, can]);

	// a group with the active page opens when the page changes (it can be closed afterwards)
	useEffect(() => {
		const open: Record<string, boolean> = {};
		const walk = (list: NavItem[]) => {
			for (const item of list) {
				if (item.items && containsActive(item, pathname)) {
					open[item.id] = true;
					walk(item.items);
				}
			}
		};
		walk(navigation);
		setExpanded((prev) => ({ ...prev, ...open }));
	}, [pathname]);

	const query = search.trim().toLocaleLowerCase();
	const matches = (item: NavItem) => intl.formatMessage({ id: item.label }).toLocaleLowerCase().includes(query);
	const results = items.flatMap((item) => {
		const links = item.items ?? [item];
		if (query) return matches(item) ? links : links.filter(matches);
		return links.length === 1 ? links : [item];
	});
	const showHover = (node: HTMLElement) => {
		if (!nav.current) return;
		const navRect = nav.current.getBoundingClientRect();
		const rect = node.getBoundingClientRect();
		setHover({ top: rect.top - navRect.top, height: rect.height, visible: true });
	};
	const hideHover = () => setHover((h) => ({ ...h, visible: false }));

	const leave = () => {
		setSearch("");
		hideHover();
		onLeave?.();
	};
	const isOpen = (item: NavItem) => expanded[item.id] ?? containsActive(item, pathname);

	const renderItem = (item: NavItem, depth: number) => {
		const Icon = icons[item.id] ?? WidgetIcon;
		const hoverHandlers = {
			onMouseEnter: (e: React.MouseEvent<HTMLElement>) => showHover(e.currentTarget),
			onFocus: (e: React.FocusEvent<HTMLElement>) => showHover(e.currentTarget),
		};
		if (item.items) {
			const open = isOpen(item);
			return (
				<div key={item.id} style={{ display: "flex", flexDirection: "column" }}>
					<button
						type="button"
						className={cn(
							styles.item,
							open && styles.itemOpen,
							!open && containsActive(item, pathname) && styles.itemActive,
						)}
						aria-expanded={open}
						onClick={() => setExpanded((prev) => ({ ...prev, [item.id]: !open }))}
						{...hoverHandlers}
					>
						<Icon size={depth ? 16 : 18} aria-hidden="true" />
						<T id={item.label} />
						<AltArrowRightIcon aria-hidden="true" size={16} className={styles.chevron} />
					</button>
					<div className={cn(styles.panel, open && styles.panelOpen)}>
						<div className={styles.panelInner} inert={!open}>
							<div className={cn(styles.children, depth > 0 && styles.childrenNested)}>
								{item.items.map((child) => renderItem(child, depth + 1))}
							</div>
						</div>
					</div>
				</div>
			);
		}
		const to = item.to as string;
		const current = isActivePath(to, pathname);
		return (
			<Link
				key={item.id}
				to={to}
				data-active={current}
				aria-current={current ? "page" : undefined}
				className={cn(styles.item, current && styles.itemActive)}
				style={{ justifyContent: "flex-start" }}
				onClick={leave}
				{...hoverHandlers}
			>
				<Icon size={depth ? 16 : 18} aria-hidden="true" />
				<T id={item.label} />
			</Link>
		);
	};

	return (
		<aside className={styles.aside} aria-label={intl.formatMessage({ id: "nginxions.nav.menu" })}>
			<Link to="/" className={styles.brand} onClick={leave}>
				<Brand />
			</Link>

			<div className={styles.controls}>
				<UserMenu onAction={onLeave} />
				<label className={styles.search}>
					<MagnifierIcon size={17} aria-hidden="true" />
					<input
						type="search"
						value={search}
						aria-label={intl.formatMessage({ id: "nginxions.nav.search" })}
						placeholder={intl.formatMessage({ id: "nginxions.nav.search" })}
						onChange={(e) => {
							setSearch(e.target.value);
							hideHover();
						}}
						onKeyDown={(e) => {
							if (e.key === "Escape" && search) {
								e.preventDefault();
								setSearch("");
							}
						}}
					/>
				</label>
			</div>

			<div className={styles.navScroll}>
				<nav
					ref={nav}
					className={styles.nav}
					aria-label={intl.formatMessage({ id: "nginxions.nav.menu" })}
					onMouseLeave={hideHover}
					onBlur={(e) => {
						if (!nav.current?.contains(e.relatedTarget as Node)) hideHover();
					}}
					style={
						{
							"--hover-top": `${hover.top}px`,
							"--hover-height": `${hover.height}px`,
							"--hover-opacity": hover.visible ? 1 : 0,
						} as CSSProperties
					}
				>
					{results.map((item) => renderItem(item, 0))}
					{!results.length && (
						<span role="status" className={styles.empty}>
							<T id="empty-search" />
						</span>
					)}
				</nav>
			</div>

			<div className={styles.bottom}>
				{/* the three switches of the sidebar: the check of the updates, the theme and the language */}
				<div className={styles.bottomControls}>
					<ReleaseInfo />
					<ThemeToggle />
					<LocaleSwitch />
				</div>
				<ReleaseVersion />
			</div>
		</aside>
	);
}

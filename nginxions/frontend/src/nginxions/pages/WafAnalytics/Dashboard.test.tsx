import { plotSeries } from "./EvilCharts";
import { AnalyticsPage } from "./index";
import { describe, it, expect, vi, beforeAll, afterEach } from "vitest";
import { cleanup, fireEvent, screen } from "@testing-library/react";
import { traffic } from "../../test/fixtures";
import { mockApi, renderApp, settle } from "../../test/harness";
import type { Traffic } from "../../api";
import { TABS, t, TopList } from "./common";
import { METRICS, TAB_VIEWS } from "./tabs";
import { Dashboard, cards, profile, selectedCards } from "./Dashboard";
beforeAll(mockApi);
afterEach(cleanup);
describe("traffic dashboard", () => {
	it.each([true, false])("keeps the overview in sync with the main plot (bars: %s)", (columns) => {
		const data = [
			{ t: "a", x: 2, y: 4 },
			{ t: "b", x: null, y: 8 },
		];
		const series = [
			{ key: "x", label: "X" },
			{ key: "y", label: "Y" },
		];
		for (const stacked of [false, true]) {
			const { main, overview } = plotSeries(data, series, columns, stacked, "#fff");
			expect(overview).toHaveLength(2);
			for (const [i, s] of main.entries()) {
				expect(s.type).toBe(columns ? "bar" : "line");
				expect(overview[i]).toMatchObject({
					type: s.type,
					data: s.data,
					color: s.color,
					name: s.name,
					xAxisIndex: 1,
					yAxisIndex: 1,
					silent: true,
				});
				expect(Boolean(s.stack)).toBe(stacked);
				expect(Boolean(overview[i].stack)).toBe(stacked);
				if (stacked) expect(overview[i].stack).not.toBe(s.stack);
			}
		}
	});
	it("exposes all 86 original views including repeated metrics in distinct scopes", () => {
		const counts = [20, 12, 9, 16, 14, 15];
		for (const [index, tab] of TABS.entries()) {
			const catalog = Object.values(METRICS[tab]).flat();
			const views = TAB_VIEWS[tab]({
				data: { ...traffic, tab } as unknown as Traffic,
				period: "24h",
				navigate: vi.fn(),
				filter: vi.fn(),
				mapOf: "attacks",
				setMapOf: vi.fn(),
			});
			expect(catalog).toHaveLength(counts[index]);
			expect(catalog.sort()).toEqual(Object.keys(views).sort());
		}
	});
	it("keeps a shared metric selection and ignores stale ids", () => {
		const state = profile(
			"visitors",
			new URLSearchParams("map=security:attack-map&timeline=bad&explorer=origin:endpoints"),
		);
		expect(state.map((s) => s.item.id)).toEqual([
			"visitors:pageviews-over-time",
			"security:attack-map",
			"requests:by-status",
			"origin:endpoints",
		]);
	});
	it("offers all 57 views and compares time series without leaving the dashboard", async () => {
		const filter = vi.fn();
		await renderApp(<Dashboard filter={filter} />);
		await settle();
		for (const { block, list } of profile("requests", new URLSearchParams())) {
			const selector = screen.getByRole("combobox", {
				name: t(`nginxions.dashboard.${block}`),
			}) as HTMLSelectElement;
			expect(Array.from(selector.options, (option) => option.value)).toEqual(list.map(({ id }) => id));
		}
		expect(profile("requests", new URLSearchParams()).flatMap(({ list }) => list)).toHaveLength(57);
		expect(screen.getAllByText(t("nginxions.traffic.requests-over-time"))).toHaveLength(1);
		fireEvent.click(await screen.findByText("/login"));
		expect(filter).toHaveBeenCalledWith("path", "/login");
		fireEvent.click(screen.getByText(t("nginxions.dashboard.compare")));
		expect(screen.getAllByRole("combobox", { name: t("nginxions.dashboard.compare") })).toHaveLength(1);
	});
	it("pages through ranks and sorts the entire result before pagination", async () => {
		const rows = Array.from({ length: 23 }, (_, i) => ({ value: `/page-${i}`, requests: i + 1, bytes: 0 }));
		await renderApp(<TopList rows={rows} />);
		expect(screen.getAllByRole("row")).toHaveLength(11);
		fireEvent.click(screen.getByRole("button", { name: t("nginxions.dashboard.next") }));
		expect(screen.getByText("/page-12")).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: t("nginxions.traffic.endpoints.requests") }));
		expect(screen.getByText("/page-0")).toBeInTheDocument();
		fireEvent.change(screen.getByRole("searchbox"), { target: { value: "/page-22" } });
		expect(screen.getAllByRole("row")).toHaveLength(2);
	});
	it("selects all views or just the security group", async () => {
		await renderApp(<AnalyticsPage />);
		await settle();
		fireEvent.click(screen.getByRole("button", { name: new RegExp(t("nginxions.dashboard.filters")) }));
		fireEvent.click(screen.getByText(/\/57/));
		fireEvent.click(screen.getByText(t("nginxions.dashboard.all")));
		const checked = () => document.querySelectorAll("fieldset input:checked").length;
		expect(checked()).toBe(57);
		fireEvent.click(screen.getByText(t("nginxions.dashboard.compact")));
		fireEvent.click(screen.getByRole("button", { name: t("nginxions.traffic.tab.security") }));
		expect(checked()).toBe(10);
		fireEvent.click(screen.getByText(t("nginxions.traffic.filter.apply")));
		await settle();
		expect(document.querySelectorAll("section > div > h2")).toHaveLength(10);
	});
	it("starts in live mode and keeps an explicit 24h selection separate", async () => {
		await renderApp(<AnalyticsPage />);
		await settle();
		const open = () =>
			fireEvent.click(screen.getByRole("button", { name: new RegExp(t("nginxions.dashboard.filters")) }));
		const period = (id: string) => screen.getByRole("button", { name: t(id) });
		open();
		expect(period("nginxions.analytics.live")).toHaveAttribute("aria-pressed", "true");
		fireEvent.click(period("nginxions.events.period.24h"));
		fireEvent.click(period("nginxions.traffic.filter.apply"));
		await settle();
		expect(screen.getByText(t("nginxions.dashboard.autoRefresh"))).toBeInTheDocument();
		open();
		expect(period("nginxions.events.period.24h")).toHaveAttribute("aria-pressed", "true");
	});
	it("merges saved duplicates and preserves distinct visit counters", () => {
		const chosen = selectedCards(
			"requests",
			"security:kpi.requests,requests:kpi.requests,visitors:kpi.visits,requests:kpi.visits,origin:kpi.connection,origin:kpi.reachability",
		);
		expect(chosen.map((c) => c.key)).toEqual([
			"kpi.requests",
			"kpi.visitor-visits",
			"kpi.visits",
			"kpi.reachability",
		]);
	});
	it("edits all 24 cards and batches traffic filters in one dialog", async () => {
		await renderApp(<AnalyticsPage />);
		await settle();
		fireEvent.click(screen.getByRole("button", { name: new RegExp(t("nginxions.dashboard.filters")) }));
		const host = screen.getByPlaceholderText("example.com");
		fireEvent.change(host, { target: { value: "cdn.example.com" } });
		fireEvent.click(screen.getByText(/\/24/));
		const boxes = screen.getAllByRole("checkbox").filter((box) => box.closest("fieldset"));
		expect(boxes).toHaveLength(24);
		const tips = screen
			.getAllByRole("button", { name: t("nginxions.common.what-is-it") })
			.filter((b) => b.closest("fieldset"));
		expect(tips).toHaveLength(24);
		for (const [i, tip] of tips.entries()) {
			fireEvent.mouseEnter(tip);
			expect(screen.getByRole("tooltip")).toHaveTextContent(t(`nginxions.traffic.${cards[i].key}.info`));
			fireEvent.mouseLeave(tip);
		}
		expect(boxes[5]).not.toBeChecked();
		fireEvent.click(boxes[5]);
		await settle();
		expect(boxes[5]).toBeChecked();
		fireEvent.click(screen.getByText(t("nginxions.traffic.filter.apply")));
		await settle();
		expect(screen.getByText("cdn.example.com")).toBeInTheDocument();
		expect(screen.queryByRole("dialog")).toBeNull();
	});
});

import { describe, it, expect, vi, beforeAll, afterEach } from "vitest";
import { cleanup, fireEvent, screen } from "@testing-library/react";
import { traffic } from "../../test/fixtures";
import { mockApi, renderApp, settle } from "../../test/harness";
import type { Traffic } from "../../api";
import { TABS, t } from "./common";
import { METRICS, TAB_VIEWS } from "./tabs";
import { Dashboard, profile } from "./Dashboard";
beforeAll(mockApi);
afterEach(cleanup);
describe("traffic dashboard", () => {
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
	it("switches scopes, pins a KPI and compares time series without leaving the dashboard", async () => {
		const filter = vi.fn();
		await renderApp(<Dashboard filter={filter} />);
		await settle();
		fireEvent.click(await screen.findByText("/login"));
		expect(filter).toHaveBeenCalledWith("path", "/login");
		fireEvent.click(screen.getByText(t("nginxions.dashboard.compare")));
		expect(screen.getAllByRole("combobox", { name: t("nginxions.dashboard.compare") })).toHaveLength(1);
		fireEvent.click(screen.getByText(/· 29/));
		const boxes = screen.getAllByRole("checkbox");
		expect(boxes).toHaveLength(29);
		fireEvent.click(boxes[5]);
		await settle();
		expect(boxes[5]).toBeChecked();
	});
});

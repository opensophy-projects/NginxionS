import type { UserPermissions } from "src/api/backend";
import { describe, expect, it } from "vitest";
import { containsActive, type NavItem, navigation, visibleItems } from "./menu";

const permissions: UserPermissions = {
	visibility: "user",
	proxyHosts: "hidden",
	redirectionHosts: "hidden",
	deadHosts: "hidden",
	streams: "hidden",
	certificates: "hidden",
	accessLists: "hidden",
};
const sectionOf = (items: NavItem[], path: string) => items.find((item) => containsActive(item, path));
const none = () => false;

describe("sidebar navigation", () => {
	it("does not show restricted pages and sections before user permissions load", () => {
		const items = visibleItems(navigation, undefined, none);
		expect(items.map((item) => [item.id, item.items?.[0].to])).toEqual([["overview", "/"]]);
		expect(sectionOf(items, "/system/services")).toBeUndefined();
	});

	it("shows only permitted analytics pages", () => {
		const items = visibleItems(
			navigation,
			{ permissions },
			(resource) => resource === "analytics" || resource === "audit_log",
		);
		expect(items.find((item) => item.id === "analytics")?.items?.map((link) => link.to)).toEqual([
			"/waf/analytics",
			"/audit-log",
		]);
		expect(sectionOf(items, "/waf/analytics")?.id).toBe("analytics");
	});
	it("keeps only the permitted link", () => {
		const me = { permissions: { ...permissions, accessLists: "view" } };
		const items = visibleItems(navigation, me, none);
		const hosts = sectionOf(items, "/access");
		expect(hosts?.items?.[0].to).toBe("/access");
		expect(hosts?.items?.map((item) => item.id)).toEqual(["access"]);
		expect(sectionOf(items, "/hosts")).toBeUndefined();
	});

	it("shows the unified hosts page for any allowed host type and certificates for PKI readers", () => {
		const me = { permissions: { ...permissions, streams: "view" } };
		const items = visibleItems(navigation, me, (resource) => resource === "pki");
		expect(sectionOf(items, "/hosts")?.items?.[0].to).toBe("/hosts");
		expect(items.find((item) => item.id === "certificates")?.to).toBe("/certificates");
	});

	it("marks real descendant paths active and drops recursively empty groups", () => {
		const groups: NavItem[] = [
			{
				id: "restricted",
				label: "restricted",
				items: [{ id: "hidden", label: "hidden", to: "/hidden", rbac: "admin" }],
			},
			{ id: "nodes", label: "nodes", items: [{ id: "nodes-list", label: "nodes.list", to: "/agents/nodes" }] },
		];
		const items = visibleItems(groups, undefined, none);
		expect(items.map((item) => item.id)).toEqual(["nodes"]);
		expect(containsActive(items[0], "/agents/nodes/one")).toBe(true);
		expect(containsActive(items[0], "/agents/nodes-backup")).toBe(false);
	});
});

import { describe, expect, it } from "vitest";
import {
	actionsFor,
	activeCount,
	DEFAULT_FILTERS,
	filtersFromParams,
	filtersToParams,
	filtersToQuery,
	forKind,
	switchTabParams,
	withoutValue,
	withValue,
} from "./filters";

describe("event filters", () => {
	it("defaults: attacks of the last 24 h, nothing in the URL", () => {
		const f = filtersFromParams(new URLSearchParams(""));
		expect(f).toEqual(DEFAULT_FILTERS);
		expect(filtersToParams(f).toString()).toBe("");
		expect(filtersToQuery(f)).toEqual({ kind: "agents", period: "24h" });
	});

	it("round trip through the URL, other parameters kept", () => {
		const f = {
			...DEFAULT_FILTERS,
			period: "7d" as const,
			kind: "all" as const,
			important: true,
			q: "union select",
			host: ["app.example.com"],
			ip: ["203.0.113.7", "198.51.100.1"],
			action: ["Prevent"],
			severity: ["Critical", "High"],
			type: ["SQL Injection"],
			minScore: "6",
			maxScore: "9.5",
		};
		const params = filtersToParams(f, new URLSearchParams("tab=x"));
		expect(params.get("tab")).toBe("x");
		expect(params.get("ip")).toBe("203.0.113.7,198.51.100.1");
		expect(filtersFromParams(params)).toEqual(f);
		expect(filtersToQuery(f)).toEqual({
			kind: "all",
			period: "7d",
			important: true,
			q: "union select",
			host: "app.example.com",
			ip: "203.0.113.7,198.51.100.1",
			action: "Prevent",
			severity: "Critical,High",
			type: "SQL Injection",
			minScore: "6",
			maxScore: "9.5",
		});
		expect(activeCount(f)).toBe(10);
	});

	it("custom period needs a start; bad values are dropped", () => {
		expect(filtersFromParams(new URLSearchParams("period=custom")).period).toBe("24h");
		const custom = filtersFromParams(new URLSearchParams("period=custom&from=2026-10-27T00:00:00.000Z"));
		expect(filtersToQuery(custom)).toEqual({ kind: "agents", from: "2026-10-27T00:00:00.000Z" });
		const bad = filtersFromParams(new URLSearchParams("period=year&kind=x&min=abc&max=99999&from=no"));
		expect([bad.period, bad.kind, bad.minScore, bad.maxScore, bad.from]).toEqual(["24h", "agents", "", "", ""]);
	});

	it("values are added once and removed", () => {
		const one = withValue(DEFAULT_FILTERS, "ip", "203.0.113.7");
		expect(withValue(one, "ip", "203.0.113.7")).toBe(one);
		expect(withoutValue(one, "ip", "203.0.113.7").ip).toEqual([]);
	});
	it("opens links of before (kind=crowdsec) as the agents filtered by one agent", () => {
		const f = filtersFromParams(new URLSearchParams("kind=crowdsec"));
		expect([f.kind, f.agent]).toEqual(["agents", ["crowdsec"]]);
		expect(filtersToQuery(f)).toMatchObject({ kind: "agents", agent: "crowdsec" });
	});
});

describe("filters of a kind", () => {
	it("mTLS keeps host and address, drops what its events do not have", () => {
		const f = { ...DEFAULT_FILTERS, host: ["a.test"], ip: ["203.0.113.7"], type: ["SQL Injection"], minScore: "5" };
		const m = forKind(f, "mtls");
		expect(m.host).toEqual(["a.test"]);
		expect(m.ip).toEqual(["203.0.113.7"]);
		expect(m.type).toEqual([]);
		expect(m.minScore).toBe("");
	});
	it("the actions follow the chosen agents", () => {
		const f = { ...DEFAULT_FILTERS, agent: ["crowdsec"], action: ["Prevent", "ban"] };
		expect(actionsFor(f)).not.toContain("Prevent");
		expect(forKind(f, "agents").action).toEqual(["ban"]);
	});
	it("swaps a period written backwards", () => {
		const f = filtersFromParams(
			new URLSearchParams("period=custom&from=2026-11-05T00:00:00.000Z&to=2026-11-04T00:00:00.000Z"),
		);
		expect([f.from, f.to]).toEqual(["2026-11-04T00:00:00.000Z", "2026-11-05T00:00:00.000Z"]);
	});
});

describe("filters of the Events tabs", () => {
	const memoryStorage = () => {
		const data = new Map<string, string>();
		return {
			getItem: (key: string) => data.get(key) ?? null,
			setItem: (key: string, value: string) => {
				data.set(key, value);
			},
		};
	};

	it("remembers the filters of each tab when switching between Agents, Requests and All", () => {
		const storage = memoryStorage();
		const agents = new URLSearchParams("kind=agents&period=7d&action=Prevent&host=app.example.com&q=select");
		const requests = switchTabParams("agents", "requests", agents, storage);
		expect(requests.get("kind")).toBe("requests");
		expect(requests.get("period")).toBe("7d");
		expect(requests.get("host")).toBe("app.example.com");
		expect(requests.get("action")).toBeNull();
		expect(requests.get("q")).toBeNull();
		requests.set("status", "4xx");
		requests.set("method", "POST");
		const back = switchTabParams("requests", "agents", requests, storage);
		expect(back.get("kind")).toBeNull();
		expect(back.get("period")).toBe("7d");
		expect(back.get("action")).toBe("Prevent");
		expect(back.get("host")).toBe("app.example.com");
		expect(back.get("q")).toBe("select");
		expect(back.get("status")).toBeNull();
		const again = switchTabParams("agents", "requests", back, storage);
		expect(again.get("kind")).toBe("requests");
		expect(again.get("status")).toBe("4xx");
		expect(again.get("method")).toBe("POST");
		expect(again.get("action")).toBeNull();
		const all = switchTabParams("requests", "all", again, storage);
		expect(all.get("kind")).toBe("all");
		expect(all.get("period")).toBe("7d");
		expect(all.get("host")).toBe("app.example.com");
		expect(all.get("status")).toBeNull();
		expect(all.get("method")).toBeNull();
	});

	it("keeps an empty saved state instead of inheriting the previous tab filters", () => {
		const storage = memoryStorage();
		switchTabParams("requests", "agents", new URLSearchParams("kind=requests"), storage);
		const next = switchTabParams(
			"agents",
			"requests",
			new URLSearchParams("kind=agents&period=7d&host=app.example.com&action=Prevent"),
			storage,
		);
		expect(next.toString()).toBe("kind=requests");
	});

	it("a tab visited for the first time inherits period, host and address only", () => {
		const storage = memoryStorage();
		const next = switchTabParams(
			"agents",
			"all",
			new URLSearchParams("kind=agents&period=30d&from=x&host=app.example.com&ip=203.0.113.7&action=Prevent"),
			storage,
		);
		expect(next.get("kind")).toBe("all");
		expect(next.get("period")).toBe("30d");
		expect(next.get("from")).toBe("x");
		expect(next.get("host")).toBe("app.example.com");
		expect(next.get("ip")).toBe("203.0.113.7");
		expect(next.get("action")).toBeNull();
	});
});

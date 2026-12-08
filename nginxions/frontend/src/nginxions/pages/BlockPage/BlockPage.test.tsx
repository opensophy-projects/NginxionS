// Agents → Response pages: one panel. The page is chosen in the list, the chosen page is edited below it, and the page
// as the visitor sees it is on the right. The page of 403 has three ways to be changed: the settings of the refusal in
// the interface, the HTML of the page itself, or the YAML of the settings.
import { cleanup, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { changeLocale } from "src/locale";
import BlockPage from "./index";
import { mockApi, renderApp, settle } from "../../test/harness";

beforeAll(mockApi);
afterEach(cleanup);

const page = async () => {
	await renderApp(<BlockPage />);
	await settle();
};

describe("response pages", () => {
	it("the list of the pages and the page of 403 are in one panel", async () => {
		await changeLocale("en");
		await page();
		// the list of the pages
		const list = screen.getByLabelText("Page") as HTMLSelectElement;
		expect(list).toBeTruthy();
		const values = [...list.options].map((o) => o.value);
		expect(values).toContain("403");
		expect(values).toContain("413");
		expect(values).toContain("default");
		// the builder of the page of 403 is open, with its three ways to change it
		expect(screen.getByRole("button", { name: "Settings" })).toBeTruthy();
		expect(screen.getByRole("button", { name: "HTML" })).toBeTruthy();
		expect(screen.getByRole("button", { name: "YAML" })).toBeTruthy();
		// the settings of the refusal on the left
		expect(screen.getByLabelText("Title")).toBeTruthy();
		expect(screen.getByLabelText("Text")).toBeTruthy();
		// the page as the visitor sees it on the right
		const preview = document.querySelector("[role='img']") as HTMLElement;
		expect(preview).toBeTruthy();
		expect(preview.shadowRoot?.querySelector(".page")?.textContent).toContain("Access denied");
	});

	it("the page of an error shows the text of the server, not the placeholders", async () => {
		await changeLocale("en");
		await page();
		const list = screen.getByLabelText("Page") as HTMLSelectElement;
		list.value = "413";
		list.dispatchEvent(new Event("change", { bubbles: true }));
		await waitFor(() => {
			const preview = document.querySelector("[role='img']") as HTMLElement;
			expect(preview?.shadowRoot?.querySelector(".page")?.textContent).toContain("Bad request");
		});
		const preview = document.querySelector("[role='img']") as HTMLElement;
		expect(preview?.shadowRoot?.querySelector(".page")?.textContent).not.toContain("{{");
	});

	it("the section of the default site is gone from the settings", async () => {
		await changeLocale("en");
		const settings = await import("src/pages/Settings/Layout");
		const layout = document.createElement("div");
		document.body.append(layout);
		await renderApp(<settings.default />);
		await settle();
		const items = [...document.querySelectorAll(".list-group-item")].map((i) => i.textContent?.trim());
		expect(items).not.toContain("Default Site");
		expect(items).toContain("General");
	});
});

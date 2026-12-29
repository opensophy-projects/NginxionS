// Agents → Response pages: one panel. The page is chosen in the list, the chosen page is edited below it, and the page
// as the visitor sees it is on the right. The page of 403 has three ways to be changed: the settings of the refusal in
// the interface, the HTML of the page itself, or the YAML of the settings.
import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { changeLocale } from "src/locale";
import { mockApi, renderApp, settle } from "../../test/harness";
import { BlockPageForm } from "./Builder";
import BlockPage from "./index";

beforeAll(mockApi);
afterEach(cleanup);

const page = async () => {
	await renderApp(<BlockPage />);
	await screen.findByRole("button", { name: "HTML" });
};

/** the text of the page as it is drawn in the preview */
const previewText = () =>
	(document.querySelector("[data-testid='page-preview']") as HTMLElement | null)?.shadowRoot?.querySelector(".page")
		?.textContent ?? "";

describe("response pages", () => {
	it("translates the original 403 text but preserves an edited message", async () => {
		await changeLocale("en");
		await renderApp(
			<BlockPageForm
				manage
				onPreview={() => {}}
				initial={{
					enabled: true,
					language: "ru",
					title: "Access denied",
					text: "The security system of this site has blocked your request. If you think this is a mistake, contact the administrator and give them the request ID below.",
					accent: "#ff0000",
					contact: "",
					details: true,
				}}
			/>,
		);
		const title = screen.getByLabelText("Title") as HTMLInputElement;
		const text = screen.getByLabelText("Text") as HTMLTextAreaElement;
		const language = screen.getByLabelText("Page language");
		expect(title.value).toBe("Доступ заблокирован");
		expect(text.value).toContain("Система защиты");
		fireEvent.change(language, { target: { value: "en" } });
		expect(title.value).toBe("Access denied");
		fireEvent.change(text, { target: { value: "Please contact support." } });
		fireEvent.change(language, { target: { value: "ru" } });
		expect(text.value).toBe("Please contact support.");
		expect(title.value).toBe("Access denied");
	});

	it("the list of the pages and the page of 403 are in one panel", async () => {
		await changeLocale("en");
		await page();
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
		// the ways are marked with the key of their translation: the test of the interface finds them by it
		for (const mode of ["gui", "html", "code"]) {
			expect(document.querySelector(`[data-translation-id="nginxions.block-page.mode.${mode}"]`)).toBeTruthy();
		}
		// the settings of the refusal on the left
		expect(screen.getByLabelText("Title")).toBeTruthy();
		expect(screen.getByLabelText("Text")).toBeTruthy();
	});

	it("the preview of the page of 403 follows the text of the editor", async () => {
		await changeLocale("en");
		await page();
		// the HTML of the page of 403 is the second way to change it
		fireEvent.click(screen.getByRole("button", { name: "HTML" }));
		const editor = screen.getByLabelText("Built-in HTML") as HTMLTextAreaElement;
		fireEvent.change(editor, { target: { value: "<h1>draft-marker</h1>" } });
		await waitFor(() => expect(previewText()).toContain("draft-marker"));
	});

	it("the preview of a page of an error shows the text of the server, not the placeholders", async () => {
		await changeLocale("en");
		await page();
		const list = screen.getByLabelText("Page") as HTMLSelectElement;
		list.value = "413";
		fireEvent.change(list, { bubbles: true });
		await waitFor(() => expect(previewText()).toContain("Bad request"));
		expect(previewText()).not.toContain("{{");
	});

	it("the section of the default site is gone from the settings", async () => {
		await changeLocale("en");
		const settings = await import("src/pages/Settings/Layout");
		await renderApp(<settings.default />);
		await settle();
		const items = [...document.querySelectorAll(".list-group-item")].map((i) => i.textContent?.trim());
		expect(items).not.toContain("Default Site");
		expect(items).toContain("General");
	});
});

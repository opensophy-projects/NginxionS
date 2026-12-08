import { cleanup, render } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { get } from "../../api/backend/base";
import PagePreview from "./PagePreview";

afterEach(cleanup);

vi.mock("src/locale", () => ({
	intl: { formatMessage: ({ id }: { id: string }) => id },
	T: () => null,
}));

const answer = (payload: unknown) => {
	vi.stubGlobal(
		"fetch",
		vi.fn(
			async () =>
				new Response(JSON.stringify(payload), { status: 200, headers: { "Content-Type": "application/json" } }),
		),
	);
};

test("the placeholders of the page are filled in with the values of the server", () => {
	const { container } = render(
		<PagePreview html={"<p>{{host}} · {{ip}}</p>"} variables={{ host: "app.example.com", ip: "203.0.113.7" }} />,
	);
	const frame = container.querySelector("[role='img']") as HTMLElement;
	expect(frame).toBeTruthy();
	const page = frame.shadowRoot?.querySelector(".page");
	expect(page?.textContent).toContain("app.example.com");
	expect(page?.textContent).toContain("203.0.113.7");
});

test("the placeholders without a value stay as they are", () => {
	const { container } = render(<PagePreview html={"<p>{{unknown_key}}</p>"} />);
	const frame = container.querySelector("[role='img']") as HTMLElement;
	const page = frame.shadowRoot?.querySelector(".page");
	expect(page?.textContent).toContain("{{unknown_key}}");
});

test("the styles of the page do not reach the panel and the styles of the panel do not reach the page", () => {
	const { container } = render(<PagePreview html={"<style>body { color: red }</style><main>403</main>"} />);
	const frame = container.querySelector("[role='img']") as HTMLElement;
	const root = frame.shadowRoot;
	expect(root).toBeTruthy();
	expect(root?.querySelector("style")).toBeNull();
	expect(root?.querySelector(".page")).toBeTruthy();
	expect(root?.querySelector("main")?.textContent).toBe("403");
});

test("the page the API answers shows the text of the server, not the placeholders", async () => {
	answer({
		html: "<h1>{{en_title}}</h1><p>{{en_text}}</p><h1>{{ru_title}}</h1><p>{{ru_text}}</p>",
		custom: false,
		variables: {
			en_title: "Bad request",
			en_text: "The server could not understand the request of the browser.",
			ru_title: "Неверный запрос",
			ru_text: "Сервер не смог разобрать запрос браузера.",
		},
	});
	const page = await get({ url: "/nginxions/response-pages/400" });
	const { container } = render(<PagePreview html={page.html} variables={page.variables} />);
	const text = (container.querySelector("[role='img']") as HTMLElement).shadowRoot?.querySelector(
		".page",
	)?.textContent;
	expect(text).toContain("Bad request");
	expect(text).toContain("Неверный запрос");
	expect(text).not.toContain("{{");
});

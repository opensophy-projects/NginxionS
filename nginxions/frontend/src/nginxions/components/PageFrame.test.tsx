// The pages of NginxionS: the HTML of the page and the placeholders nginx fills in ({{en_title}}, {{ru_text}}…). The
// names of the placeholders come from the server as they are (snake case): camelized, they were never filled in and
// the preview showed the placeholders instead of the text.
import { cleanup, render } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { PageFrame } from "./PagePreview";

afterEach(cleanup);

const html = `
<style>body { color: red }</style>
<section lang="en"><h1>{{en_title}}</h1><p>{{en_text}}</p></section>
<section lang="ru"><h1>{{ru_title}}</h1><p>{{ru_text}}</p></section>
`;

const variables = {
	en_title: "Bad request",
	en_text: "The server could not understand the request of the browser.",
	ru_title: "Неверный запрос",
	ru_text: "Сервер не смог разобрать запрос браузера.",
};

test("the placeholders of the page are filled in with the values of the server", () => {
	const { container } = render(<PageFrame html={html} variables={variables} />);
	const page = (container.querySelector("[role='img']") as HTMLElement).shadowRoot?.querySelector(".page");
	expect(page?.textContent).toContain("Bad request");
	expect(page?.textContent).toContain("The server could not understand the request of the browser.");
	expect(page?.textContent).toContain("Неверный запрос");
	expect(page?.textContent).toContain("Сервер не смог разобрать запрос браузера.");
	expect(page?.textContent).not.toContain("{{");
});

test("the page keeps the placeholders the server did not fill in", () => {
	const { container } = render(<PageFrame html={"<p>{{unknown}}</p>"} variables={variables} />);
	const page = (container.querySelector("[role='img']") as HTMLElement).shadowRoot?.querySelector(".page");
	expect(page?.textContent).toContain("{{unknown}}");
});

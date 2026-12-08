// The page as the visitor sees it: in a shadow root, so that the styles of the page stay inside and the styles of
// the panel do not reach it (and the other way round). The page has no scripts; its markup is parsed by DOMParser
// (which runs none) and the inline <style> (refused by the CSP of the panel) goes in as a constructed sheet, with the
// selectors of the document (:root, body, 100vh) moved to the box of the preview.
import { useLayoutEffect, useRef } from "react";
import { intl, T } from "src/locale";
import styles from "../pages/BlockPage/BlockPage.module.css";

const STYLE = /<style>([\s\S]*?)<\/style>/gi;

/** the values nginx fills in, for the preview */
export const EXAMPLES: Record<string, string> = {
	host: "app.example.com",
	ip: "203.0.113.7",
	time: "2026-10-30T12:00:00+00:00",
	id: "4f2c9e1a7b3d48e6a0c5d2f1e8b7a6c9",
};

/** the placeholders of the page filled in with the values of the server (and with the examples) */
export function fill(html: string, variables?: Record<string, string>) {
	const data = { ...EXAMPLES, ...variables };
	return (html ?? "").replace(/\{\{(\w+)\}\}/g, (token, key) => (Object.hasOwn(data, key) ? data[key] : token));
}

/** the page in the box of the preview: only the box, without the caption */
export function PageFrame({ html, variables }: { html: string; variables?: Record<string, string> }) {
	const ref = useRef<HTMLDivElement>(null);
	const filled = fill(html, variables);
	useLayoutEffect(() => {
		const host = ref.current;
		if (!host) return;
		const root = host.shadowRoot ?? host.attachShadow({ mode: "open" });
		const css = [...filled.matchAll(STYLE)]
			.map((m) => m[1])
			.join("\n")
			.replaceAll(":root", ":host")
			.replace(/\bbody\b/g, ".page")
			.replaceAll("100vh", "100%");
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(css);
		root.adoptedStyleSheets = [sheet];
		const doc = new DOMParser().parseFromString(filled.replace(STYLE, ""), "text/html");
		const page = document.createElement("div");
		page.className = "page";
		page.append(...doc.body.childNodes);
		root.replaceChildren(page);
	}, [filled]);
	return (
		<div
			ref={ref}
			role="img"
			data-testid="page-preview"
			aria-label={intl.formatMessage({ id: "nginxions.block-page.preview" })}
			className={styles.frame}
		/>
	);
}

export default function PagePreview({ html, variables }: { html: string; variables?: Record<string, string> }) {
	return (
		<figure className="mt-3">
			<figcaption className="form-label">
				<T id="nginxions.block-page.preview" />
			</figcaption>
			<PageFrame html={html} variables={variables} />
		</figure>
	);
}

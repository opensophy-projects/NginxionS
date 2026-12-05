import { useMemo } from "react";
import { intl, T } from "src/locale";
import styles from "../pages/BlockPage/BlockPage.module.css";

const examples: Record<string, string> = {
	host: "app.example.com",
	ip: "203.0.113.7",
	time: "2026-10-30T12:00:00+00:00",
	id: "4f2c9e1a7b3d48e6a0c5d2f1e8b7a6c9",
};

// Parse in an inert template. The serialized document is displayed only as an image:
// SVG image mode disables scripts, external resources and interactive navigation.
function imageSource(html: string, variables?: Record<string, string>) {
	const data = { ...examples, ...variables };
	const template = document.createElement("template");
	template.innerHTML = html.replace(/\{\{(\w+)\}\}/g, (token, key: string) => data[key] ?? token);
	const widget = template.content.querySelector("#captcha[data-sitekey]");
	if (widget) widget.textContent = `☐ ${intl.formatMessage({ id: "nginxions.crowdsec.decision.captcha" })}`;
	const serializer = new XMLSerializer();
	const markup = Array.from(template.content.childNodes, (node) => serializer.serializeToString(node)).join("");
	const image =
		'<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%"><foreignObject width="100%" height="100%"><body xmlns="http://www.w3.org/1999/xhtml" style="min-height:100%;box-sizing:border-box">' +
		markup +
		"</body></foreignObject></svg>";
	return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(image)}`;
}

export default function PagePreview({ html, variables }: { html: string; variables?: Record<string, string> }) {
	const src = useMemo(() => imageSource(html, variables), [html, variables]);
	return (
		<figure className="mt-3">
			<figcaption className="form-label">
				<T id="nginxions.block-page.preview" />
			</figcaption>
			<img className={styles.frame} src={src} alt={intl.formatMessage({ id: "nginxions.block-page.preview" })} />
		</figure>
	);
}

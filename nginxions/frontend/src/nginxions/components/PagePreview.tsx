import { type DefaultTreeAdapterTypes, parseFragment } from "parse5";
import { useMemo } from "react";
import { intl, T } from "src/locale";
import styles from "../pages/BlockPage/BlockPage.module.css";

const examples: Record<string, string> = {
	host: "app.example.com",
	ip: "203.0.113.7",
	time: "2026-10-30T12:00:00+00:00",
	id: "4f2c9e1a7b3d48e6a0c5d2f1e8b7a6c9",
};

// Keep the template out of browser HTML sinks. Only presentation markup goes into the SVG image.
const elements = new Set(
	"a abbr address article aside b bdi bdo blockquote br button caption cite code col colgroup dd del details div dl dt em fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 header hr i img input kbd label legend li main mark nav ol p pre s samp section small span strong style sub summary sup table tbody td tfoot th thead time tr u ul".split(
		" ",
	),
);
const attributes = new Set(
	"alt class colspan dir height hidden id lang placeholder role rowspan style title type value width".split(" "),
);

function xml(value: string) {
	return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

function imageSource(html: string, variables?: Record<string, string>) {
	const data: Record<string, string> = { ...examples, ...variables };
	const interpolate = (value: string) =>
		value.replace(/\{\{(\w+)\}\}/g, (token, key: string) => (Object.hasOwn(data, key) ? data[key] : token));

	function render(node: DefaultTreeAdapterTypes.ChildNode, depth: number): string {
		if (depth > 256) return "";
		if ("value" in node) return xml(interpolate(node.value));
		if (!("tagName" in node) || node.namespaceURI !== "http://www.w3.org/1999/xhtml") return "";
		const tag = node.tagName;
		if (!elements.has(tag)) return "";
		const attrs = node.attrs.filter(
			({ name, value }) =>
				attributes.has(name) ||
				(tag === "img" && name === "src" && /^data:image\/(png|jpeg|gif|webp);base64,/i.test(value)),
		);
		const captcha =
			node.attrs.some((a) => a.name === "id" && a.value === "captcha") &&
			node.attrs.some((a) => a.name === "data-sitekey");
		const children = captcha
			? xml(`☐ ${intl.formatMessage({ id: "nginxions.crowdsec.decision.captcha" })}`)
			: node.childNodes.map((child) => render(child, depth + 1)).join("");
		const properties = attrs.map(({ name, value }) => ` ${name}="${xml(interpolate(value))}"`).join("");
		return `<${tag}${properties}>${children}</${tag}>`;
	}

	const markup = parseFragment(html)
		.childNodes.map((node) => render(node, 0))
		.join("");
	const image =
		'<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%"><foreignObject width="100%" height="100%"><body xmlns="http://www.w3.org/1999/xhtml" style="min-height:100%;box-sizing:border-box">' +
		markup +
		"</body></foreignObject></svg>";
	return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(image.toWellFormed())}`;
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

import { cleanup, render } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import PagePreview from "./PagePreview";

afterEach(cleanup);

vi.mock("src/locale", () => ({
	intl: { formatMessage: ({ id }: { id: string }) => id },
	T: () => null,
}));

test("the image keeps template layout and treats placeholder values as text", () => {
	const { getByRole } = render(
		<PagePreview
			html={'<style>p {color:red}</style><p title="{{host}}">{{host}}<br>ok</p>'}
			variables={{ host: '<strong>"A&B"</strong>' }}
		/>,
	);
	const image = decodeURIComponent(getByRole("img").getAttribute("src") || "");
	expect(image).toContain("<style>p {color:red}</style>");
	expect(image).toContain('title="&lt;strong&gt;&quot;A&amp;B&quot;&lt;/strong&gt;"');
	expect(image).toContain("&lt;/strong&gt;<br></br>ok");
});

test("the preview omits active elements, event attributes and external images and substitutes the CAPTCHA", () => {
	const { getByRole } = render(
		<PagePreview
			html={
				'<script>active()</script><iframe src="external"></iframe><img onload="active()" src="external"><div id="captcha" data-sitekey="key"></div>'
			}
		/>,
	);
	const image = decodeURIComponent(getByRole("img").getAttribute("src") || "");
	expect(image).not.toMatch(/active\(\)|<iframe|onload|external/);
	expect(image).toContain("☐ nginxions.crowdsec.decision.captcha");
});

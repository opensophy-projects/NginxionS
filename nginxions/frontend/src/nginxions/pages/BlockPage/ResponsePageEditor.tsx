// The editor of the HTML of a page of NginxionS (Agents → Response pages): the built-in HTML of the page, the
// placeholders nginx fills in, the buttons to save the page and to restore the built-in one. The page as the visitor
// sees it is drawn by the panel around this editor.
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { intl, T } from "src/locale";
import { showError, showSuccess } from "src/notifications";
import { type ResponsePage, putResponsePage } from "../../api";

export default function ResponsePageEditor({ id, page, manage }: { id: string; page: ResponsePage; manage: boolean }) {
	const [html, setHtml] = useState(page?.html ?? "");
	const [busy, setBusy] = useState(false);
	const cache = useQueryClient();
	const save = async (value: string | null) => {
		setBusy(true);
		try {
			const result = await putResponsePage(id, value);
			cache.setQueryData(["response-page", id], result);
			setHtml(result.html);
			showSuccess(intl.formatMessage({ id: "nginxions.block-page.saved" }));
		} catch (err) {
			showError((err as Error).message);
		} finally {
			setBusy(false);
		}
	};
	return (
		<fieldset disabled={busy || !manage}>
			<label className="form-label" htmlFor="response-html">
				<T id={page?.custom ? "settings.default-site.html" : "nginxions.pages.stock"} />
			</label>
			<textarea
				id="response-html"
				className="form-control font-monospace"
				rows={16}
				maxLength={24000}
				value={html}
				onChange={(e) => setHtml(e.target.value)}
			/>
			{id === "403" && (
				<p className="form-hint">
					<T id="nginxions.pages.403-hint" />
				</p>
			)}
			{id === "captcha" && (
				<p className="form-hint">
					<T id="nginxions.pages.captcha-hint" />
				</p>
			)}
			{manage && (
				<div className="btn-list mt-3">
					<button
						className="btn btn-primary"
						type="button"
						disabled={!html.trim() || html === page?.html}
						onClick={() => save(html)}
					>
						<T id="save" />
					</button>
					<button className="btn" type="button" disabled={!page?.custom} onClick={() => save(null)}>
						<T id="nginxions.pages.restore" />
					</button>
				</div>
			)}
		</fieldset>
	);
}

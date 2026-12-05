import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Loading } from "src/components";
import { intl, T } from "src/locale";
import { showError, showSuccess } from "src/notifications";
import DefaultSite from "src/pages/Settings/DefaultSite";
import { getResponsePage, getResponsePages, putResponsePage, type ResponsePage } from "../../api";
import { useCan } from "../../rbac/hooks";
import PagePreview from "../../components/PagePreview";

function Editor({ id, page, manage }: { id: string; page: ResponsePage; manage: boolean }) {
	const [html, setHtml] = useState(page.html);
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
				<T id={page.custom ? "settings.default-site.html" : "nginxions.pages.stock"} />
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
						disabled={!html.trim() || html === page.html}
						onClick={() => save(html)}
					>
						<T id="save" />
					</button>
					<button className="btn" type="button" disabled={!page.custom} onClick={() => save(null)}>
						<T id="nginxions.pages.restore" />
					</button>
				</div>
			)}
			<PagePreview html={html} variables={page.variables} />
		</fieldset>
	);
}

export default function Templates() {
	const can = useCan();
	const [id, setId] = useState(new URLSearchParams(location.search).get("page") === "default" ? "default" : "403");
	const ids = useQuery({ queryKey: ["response-pages"], queryFn: getResponsePages });
	const page = useQuery({
		queryKey: ["response-page", id],
		queryFn: () => getResponsePage(id),
		enabled: id !== "default",
	});
	return (
		<section className="card card-body mb-3">
			<label className="form-label" htmlFor="response-selection">
				<T id="nginxions.pages.choose" />
			</label>
			<select
				className="form-select mb-3"
				id="response-selection"
				value={id}
				onChange={(e) => setId(e.target.value)}
			>
				<option value="default">
					<T id="settings.default-site" />
				</option>
				{(ids.data ?? []).map((key) => (
					<option key={key} value={key}>
						<T id={`nginxions.pages.kind.${key}`} />
					</option>
				))}
			</select>
			{ids.error && <div role="alert">{ids.error.message}</div>}
			{id === "default" ? (
				<fieldset disabled={!can("settings", "manage")}>
					<DefaultSite />
				</fieldset>
			) : page.error ? (
				<div role="alert">{page.error.message}</div>
			) : page.data ? (
				<Editor key={id} id={id} page={page.data} manage={can("settings", "manage")} />
			) : (
				<Loading noLogo />
			)}
		</section>
	);
}

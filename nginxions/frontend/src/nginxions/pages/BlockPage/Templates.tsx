// Agents → Response pages: one panel for every page NginxionS answers with.
//
// The page is chosen in the list at the top; the chosen page is edited below it. The page of 403 has three ways to
// be changed — the settings of the refusal in the interface, the YAML of the same settings, or the HTML of the page
// itself; every other page has its HTML. On the right is the page as the visitor sees it.
//
// The layout is the same everywhere: the settings on the left, the page as it will look on the right.
import { useQuery } from "@tanstack/react-query";
import cn from "classnames";
import { useState } from "react";
import { Loading } from "src/components";
import { intl, T, TText } from "src/locale";
import DefaultSite from "src/pages/Settings/DefaultSite";
import { getResponsePage, getResponsePages } from "../../api";
import { PageFrame } from "../../components/PagePreview";
import { useCan } from "../../rbac/hooks";
import { BlockPageCode, BlockPageForm, useBlockPage } from "./Builder";
import own from "./BlockPage.module.css";
import ResponsePageEditor from "./ResponsePageEditor";

/** the three ways to change the page of 403 */
type Mode = "gui" | "html" | "code";

/** the page of 403 in the panel: the settings of the refusal on the left, the page as it will look on the right */
function Block403({ manage, managePage }: { manage: boolean; managePage: boolean }) {
	const { data, isLoading, error } = useBlockPage();
	const [mode, setMode] = useState<Mode>("gui");
	const [preview, setPreview] = useState<string | null>(null);
	const page = useQuery({
		queryKey: ["response-page", "403"],
		queryFn: () => getResponsePage("403"),
	});
	if (isLoading) return <Loading noLogo />;
	if (!data) return <div role="alert">{(error as Error)?.message}</div>;
	return (
		<div className={own.layout}>
			<div className={own.form}>
				<div
					className={own.toggle}
					role="group"
					aria-label={intl.formatMessage({ id: "nginxions.agent.view" })}
				>
					{(["gui", "html", "code"] as const).map((v) => (
						<button
							key={v}
							type="button"
							className={cn(own.toggleItem, mode === v && own.toggleOn)}
							aria-pressed={mode === v}
							onClick={() => setMode(v)}
						>
							<T id={`nginxions.block-page.mode.${v}`} />
						</button>
					))}
				</div>
				<div className="mt-3">
					{mode === "gui" ? (
						<BlockPageForm
							key={JSON.stringify(data.settings)}
							initial={data.settings}
							manage={manage}
							onPreview={setPreview}
						/>
					) : mode === "code" ? (
						<BlockPageCode manage={manage} />
					) : page.error ? (
						<div role="alert">{page.error.message}</div>
					) : page.data ? (
						<ResponsePageEditor id="403" page={page.data} manage={managePage} onPreview={setPreview} />
					) : (
						<Loading noLogo />
					)}
				</div>
			</div>
			<div className={own.preview}>
				<div className={own.previewHead}>
					<T id="nginxions.block-page.preview" />
				</div>
				{!data.settings.enabled ? (
					<p className="text-secondary small p-3 mb-0">
						<T id="nginxions.block-page.off" />
					</p>
				) : (
					<PageFrame html={preview ?? data.preview} />
				)}
			</div>
		</div>
	);
}

/** a page of NginxionS with its HTML: the HTML on the left, the page as the visitor sees it on the right */
function PageWithHtml({ id }: { id: string }) {
	const can = useCan();
	const [draft, setDraft] = useState<string | null>(null);
	const page = useQuery({
		queryKey: ["response-page", id],
		queryFn: () => getResponsePage(id),
	});
	if (page.error) return <div role="alert">{page.error.message}</div>;
	if (!page.data) return <Loading noLogo />;
	return (
		<div className={own.layout}>
			<div className={own.form}>
				<ResponsePageEditor id={id} page={page.data} manage={can("settings", "manage")} onPreview={setDraft} />
			</div>
			<div className={own.preview}>
				<div className={own.previewHead}>
					<T id="nginxions.block-page.preview" />
				</div>
				<PageFrame html={draft ?? page.data.html} variables={page.data.variables} />
			</div>
		</div>
	);
}

export function Templates() {
	const can = useCan();
	const [id, setId] = useState(new URLSearchParams(location.search).get("page") === "default" ? "default" : "403");
	const ids = useQuery({ queryKey: ["response-pages"], queryFn: getResponsePages });
	return (
		<section className="card mb-3">
			<div className="card-body">
				<label className="form-label" htmlFor="response-selection">
					<T id="nginxions.pages.choose" />
				</label>
				<select
					className={cn("form-select mb-3", own.pageSelect)}
					id="response-selection"
					value={id}
					onChange={(e) => setId(e.target.value)}
				>
					<option value="default">
						<TText id="settings.default-site" />
					</option>
					{(ids.data ?? []).map((key) => (
						<option key={key} value={key}>
							<TText id={`nginxions.pages.kind.${key}`} />
						</option>
					))}
				</select>
				{ids.error && <div role="alert">{ids.error.message}</div>}
				{id === "default" ? (
					<fieldset disabled={!can("settings", "manage")}>
						<DefaultSite />
					</fieldset>
				) : id === "403" ? (
					<Block403 manage={can("waf_policy", "manage")} managePage={can("settings", "manage")} />
				) : (
					<PageWithHtml key={id} id={id} />
				)}
			</div>
		</section>
	);
}

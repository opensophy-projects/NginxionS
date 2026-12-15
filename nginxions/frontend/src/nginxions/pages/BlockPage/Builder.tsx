// Agents → Response pages: the builder of the page of 403 — what a visitor sees when a request is refused by
// open-appsec, the CrowdSec bouncer or an access list, instead of the page of the agent ("Application Security has
// detected an attack"). The settings in the interface or as code (YAML); the page as it will look is on the right.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Button } from "src/components";
import { intl, T } from "src/locale";
import { showError, showSuccess } from "src/notifications";
import {
	type BlockPageSettings,
	getBlockPage,
	getBlockPageCode,
	previewBlockPage,
	putBlockPageCode,
	setBlockPage,
} from "../../api";
import { CodePane } from "../../policy/CodePane";
import { useCan } from "../../rbac/hooks";

const t = (id: string, values?: Record<string, any>) => intl.formatMessage({ id }, values);
// Only translate the original pair of texts. An administrator's own wording is never replaced.
const stock = {
	en: {
		title: "Access denied",
		text: "The security system of this site has blocked your request. If you think this is a mistake, contact the administrator and give them the request ID below.",
	},
	ru: {
		title: "Доступ заблокирован",
		text: "Система защиты сайта заблокировала ваш запрос. Если вы считаете, что произошла ошибка, свяжитесь с администратором сайта и сообщите номер запроса.",
	},
};

const localizeStock = (settings: BlockPageSettings, language: "en" | "ru") => {
	const standard = Object.values(stock).some(({ title, text }) => settings.title === title && settings.text === text);
	return { ...settings, language, ...(standard ? stock[language] : {}) };
};

export const QUERY = ["nginxions-block-page"];

/** the settings of the page of 403, and the page as it will look (the server renders it) */
export function useBlockPage() {
	const { data, isLoading, error } = useQuery({ queryKey: QUERY, queryFn: getBlockPage });
	return { data, isLoading, error };
}

/**
 * The settings of the page of 403 in the interface: the title, the text, the contact, the colour, the language of
 * the labels and the details of the request. The page follows the form a moment after typing stops.
 */
export function BlockPageForm({
	initial,
	manage,
	onPreview,
}: {
	initial: BlockPageSettings;
	manage: boolean;
	/** the page as it will look with the settings of the form (the server renders it) */
	onPreview: (html: string) => void;
}) {
	const queryClient = useQueryClient();
	const [form, setForm] = useState(() => localizeStock(initial, initial.language ?? "en"));
	const [saving, setSaving] = useState(false);
	const set = (patch: Partial<BlockPageSettings>) => setForm({ ...form, ...patch });
	const changed = JSON.stringify(form) !== JSON.stringify(initial);

	// the preview follows the form a moment after typing stops
	useEffect(() => {
		const timer = setTimeout(
			() =>
				previewBlockPage(form)
					.then((r) => onPreview(r.preview))
					.catch(() => onPreview("")),
			300,
		);
		return () => clearTimeout(timer);
	}, [form, onPreview]);

	const save = async () => {
		setSaving(true);
		try {
			await setBlockPage(form);
			queryClient.invalidateQueries({ queryKey: QUERY });
			showSuccess(t("nginxions.block-page.saved"));
		} catch (err: any) {
			showError(err.message);
		}
		setSaving(false);
	};

	return (
		<fieldset disabled={!manage}>
			<label className="form-check form-switch">
				<input
					className="form-check-input"
					type="checkbox"
					checked={form.enabled}
					onChange={(e) => set({ enabled: e.target.checked })}
				/>
				<span className="form-check-label">
					<T id="nginxions.block-page.enabled" />
				</span>
			</label>
			<p className="text-secondary small">
				<T id="nginxions.block-page.enabled.hint" />
			</p>
			<div className="mb-3">
				<label className="form-label" htmlFor="bp-title">
					<T id="nginxions.block-page.title" />
				</label>
				<input
					id="bp-title"
					className="form-control"
					maxLength={200}
					value={form.title}
					onChange={(e) => set({ title: e.target.value })}
				/>
			</div>
			<div className="mb-3">
				<label className="form-label" htmlFor="bp-text">
					<T id="nginxions.block-page.text" />
				</label>
				<textarea
					id="bp-text"
					className="form-control"
					rows={4}
					maxLength={2000}
					value={form.text}
					onChange={(e) => set({ text: e.target.value })}
				/>
				<div className="form-hint">
					<T id="nginxions.block-page.text.hint" />
				</div>
			</div>
			<div className="mb-3">
				<label className="form-label" htmlFor="bp-contact">
					<T id="nginxions.block-page.contact" />
				</label>
				<input
					id="bp-contact"
					className="form-control"
					maxLength={500}
					value={form.contact}
					placeholder={t("nginxions.block-page.contact.placeholder")}
					onChange={(e) => set({ contact: e.target.value })}
				/>
			</div>
			<div className="row">
				<div className="col-auto mb-3">
					<label className="form-label" htmlFor="bp-accent">
						<T id="nginxions.block-page.accent" />
					</label>
					<input
						id="bp-accent"
						type="color"
						className="form-control form-control-color"
						value={form.accent}
						onChange={(e) => set({ accent: e.target.value })}
					/>
				</div>
				<div className="col-auto mb-3">
					<label className="form-label" htmlFor="bp-language">
						<T id="nginxions.block-page.language" />
					</label>
					<select
						id="bp-language"
						className="form-select"
						value={form.language ?? "en"}
						onChange={(e) => setForm(localizeStock(form, e.target.value as "en" | "ru"))}
					>
						<option value="ru">Русский</option>
						<option value="en">English</option>
					</select>
				</div>
				<div className="col mb-3 d-flex align-items-end">
					<label className="form-check">
						<input
							className="form-check-input"
							type="checkbox"
							checked={form.details}
							onChange={(e) => set({ details: e.target.checked })}
						/>
						<span className="form-check-label">
							<T id="nginxions.block-page.details" />
						</span>
					</label>
				</div>
			</div>
			{manage && (
				<Button className="btn-primary" onClick={save} disabled={!changed || saving} isLoading={saving}>
					<T id="save" />
				</Button>
			)}
		</fieldset>
	);
}

/** the settings of the page of 403 as YAML (the same thing the form edits) */
export function BlockPageCode({ manage }: { manage: boolean }) {
	const queryClient = useQueryClient();
	return (
		<CodePane
			id="block-page"
			manage={manage}
			load={async () => (await getBlockPageCode()).content}
			check={(content) => putBlockPageCode(content, true)}
			apply={async (content) => {
				const r = await putBlockPageCode(content, false);
				if (!r.valid) throw new Error(r.error);
				queryClient.invalidateQueries({ queryKey: QUERY });
			}}
		/>
	);
}

/** may the current user change the page of 403 */
export function useCanBuild() {
	const can = useCan();
	return can("waf_policy", "manage");
}

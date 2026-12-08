import cn from "classnames";
import { useState } from "react";
import { Navigate } from "react-router-dom";
import { T } from "src/locale";
import { useCan } from "src/nginxions/rbac/hooks";
// NginxionS: sections of NginxionS (env settings of NPMplus, retention of events), see src/nginxions/system
import { NGINXIONS_SETTINGS_SECTIONS, RestartBanner } from "src/nginxions/system/sections";

export default function Layout() {
	// NginxionS: the selected section; ?section=<id> opens one (a link "Settings → ACME" from a certificate form)
	const [section, setSection] = useState(
		() => new URLSearchParams(window.location.search).get("section") || "nginxions-general",
	);
	const can = useCan();
	// NginxionS: ACME moved to Certificates → ACME; old links ?section=nginxions-acme lead there
	if (section === "nginxions-acme") return <Navigate to="/certificates?section=acme" replace />;
	// NginxionS: the default site (the page for an unknown host) moved to Agents → Response pages: the section
	// "default-site" of NPMplus is gone, its old address leads to the pages of the answer.
	if (section === "default-site") return <Navigate to="/agents/block-page?page=default" replace />;
	// Taken from https://preview.tabler.io/settings.html
	// Refer to that when updating this content

	return (
		<div className="card mt-4">
			<div className="card-status-top bg-teal" />
			<div className="card-table">
				<div className="card-header">
					<div className="row w-full">
						<h2 className="mt-1 mb-0">
							<T id="settings" />
						</h2>
					</div>
				</div>
				<div className="row g-0">
					<div className="col-12 col-md-3 border-end">
						<div className="card-body mt-0 pt-0">
							<div className="list-group list-group-transparent">
								{/* NginxionS: sections of NginxionS; the section of the default site of NPMplus is gone */}
								{NGINXIONS_SETTINGS_SECTIONS.map((s) => (
									<a
										key={s.id}
										href="#"
										className={cn(
											"list-group-item list-group-item-action d-flex align-items-center",
											{
												active: section === s.id,
											},
										)}
										onClick={(e) => {
											e.preventDefault();
											setSection(s.id);
										}}
									>
										<T id={s.label} />
									</a>
								))}
							</div>
						</div>
					</div>
					<div className="col-12 col-md-9 d-flex flex-column">
						<RestartBanner />
						{NGINXIONS_SETTINGS_SECTIONS.find((s) => s.id === section)?.render(can("settings", "manage"))}
					</div>
				</div>
			</div>
		</div>
	);
}

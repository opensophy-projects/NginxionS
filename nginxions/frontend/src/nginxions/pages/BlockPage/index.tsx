// Agents → Response pages: the pages NginxionS answers with.
//
// One panel: the page is chosen in the list, the chosen page is edited below it — the HTML of the page, or (for the
// page of 403) the settings of the refusal in the interface or as YAML. On the right is the page as the visitor sees
// it. The settings on the left, the page on the right: the same everywhere.
import { HasPermission } from "src/components";
import { T } from "src/locale";
import { VIEW } from "src/modules/Permissions";
import hostStyles from "../Hosts/Hosts.module.css";
import { Templates } from "./Templates";

const BlockPage = () => (
	<HasPermission rbac="settings|waf_policy" permission={VIEW} pageLoading loadingNoLogo allHosts>
		<div className={hostStyles.page}>
			<div className={hostStyles.head}>
				<div>
					<h1 className={hostStyles.title}>
						<T id="nginxions.block-page" />
					</h1>
					<p className={hostStyles.subtitle}>
						<T id="nginxions.block-page.description" />
					</p>
				</div>
			</div>
			<HasPermission rbac="settings" permission={VIEW} allHosts hideError>
				<Templates />
			</HasPermission>
		</div>
	</HasPermission>
);
export default BlockPage;

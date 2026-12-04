import { parseRowId } from "../row-id.js";
import errs from "../error.js";

export default (req, res, next) => {
	if (req.params.user_id === "me" && res.locals.access) {
		req.params.user_id = res.locals.access.token.get("attrs")?.id;
		if (req.params.user_id === undefined) {
			return next(new errs.PermissionError("Permission Denied"));
		}
	} else {
		req.params.user_id = parseRowId(req.params.user_id);
	}
	next();
};

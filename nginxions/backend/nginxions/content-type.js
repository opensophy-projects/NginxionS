import { MIMEType } from "node:util";
import errs from "../lib/error.js";

// Reject invalid media types before any upload, JSON or URL-encoded body parser runs.
export function validateContentType(req, _res, next) {
	const value = req.headers["content-type"];
	if (value === undefined) return next();
	let type;
	try {
		type = new MIMEType(value);
	} catch {
		return next(new errs.ValidationError("Invalid Content-Type"));
	}
	if (type.essence === "multipart/form-data" && !type.params.get("boundary")) {
		return next(new errs.ValidationError("Missing multipart boundary"));
	}
	return next();
}

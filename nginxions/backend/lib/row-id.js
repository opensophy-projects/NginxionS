import errs from "./error.js";

export const MAX_ID = 2147483647;
export const validId = (id) => /^[1-9][0-9]{0,9}$/.test(id) && Number(id) <= MAX_ID;

export function parseRowId(value) {
	if (!validId(value)) throw new errs.ValidationError("Invalid ID");
	return Number(value);
}

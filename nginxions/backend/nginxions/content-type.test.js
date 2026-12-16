import assert from "node:assert/strict";
import { test } from "node:test";
import { validateContentType } from "./content-type.js";

const check = (value) => validateContentType({ headers: { "content-type": value } }, null, (err) => err);

test("invalid media types and multipart without a boundary are client errors", () => {
	for (const value of ["", ";", "application", "multipart/form-data", 'multipart/form-data; boundary=""']) {
		assert.equal(check(value).status, 400);
	}
});

test("requests without a body type and valid API media types reach their parsers", () => {
	for (const value of [
		undefined,
		"application/json; charset=utf-8",
		"application/x-www-form-urlencoded",
		'multipart/form-data; boundary="example"',
		"application/octet-stream",
	]) {
		assert.equal(check(value), undefined);
	}
});

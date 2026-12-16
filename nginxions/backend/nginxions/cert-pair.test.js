import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { assertCertificateFiles, assertKeyMatches, assembleChain } from "./cert-pair.js";

const pair = (dir, name) => {
	execFileSync(
		"openssl",
		[
			"req",
			"-x509",
			"-newkey",
			"ec",
			"-pkeyopt",
			"ec_paramgen_curve:P-256",
			"-nodes",
			"-keyout",
			path.join(dir, `${name}.key`),
			"-out",
			path.join(dir, `${name}.crt`),
			"-days",
			"2",
			"-subj",
			`/CN=${name}`,
		],
		{ stdio: "ignore" },
	);
	return [readFileSync(path.join(dir, `${name}.crt`), "utf8"), readFileSync(path.join(dir, `${name}.key`), "utf8")];
};

test("a key of another certificate is refused, its own is taken", () => {
	const dir = mkdtempSync(path.join(tmpdir(), "pair-"));
	const [a, aKey] = pair(dir, "a");
	const [, bKey] = pair(dir, "b");
	assert.doesNotThrow(() => assertKeyMatches(a, aKey));
	assert.throws(() => assertKeyMatches(a, bKey), /does not match/);
	// a chain: the first certificate counts
	assert.doesNotThrow(() => assertKeyMatches(a + a, aKey));
});

test("an incomplete certificate cannot be assigned to a host", async (t) => {
	const dir = mkdtempSync(path.join(tmpdir(), "cert-files-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	await assert.rejects(assertCertificateFiles(dir), { status: 400 });
	writeFileSync(path.join(dir, "fullchain.pem"), "chain");
	writeFileSync(path.join(dir, "privkey.pem"), "");
	await assert.rejects(assertCertificateFiles(dir), { status: 400 });
	writeFileSync(path.join(dir, "privkey.pem"), "key");
	await assertCertificateFiles(dir);
});

test("separate CA files and fullchain PEM yield the same ordered certificate chain", (t) => {
	const dir = mkdtempSync(path.join(tmpdir(), "chain-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const [root] = pair(dir, "root");
	const issue = (name, issuer) => {
		pair(dir, name);
		const run = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: "ignore" });
		run("req", "-new", "-key", `${name}.key`, "-subj", `/CN=${name}`, "-out", "request");
		writeFileSync(
			path.join(dir, "ext"),
			name === "intermediate" ? "basicConstraints=critical,CA:TRUE" : "basicConstraints=CA:FALSE",
		);
		run(
			"x509",
			"-req",
			"-in",
			"request",
			"-CA",
			`${issuer}.crt`,
			"-CAkey",
			`${issuer}.key`,
			"-CAcreateserial",
			"-days",
			"1",
			"-extfile",
			"ext",
			"-out",
			`${name}.crt`,
		);
		return readFileSync(path.join(dir, `${name}.crt`), "utf8");
	};
	const intermediate = issue("intermediate", "root");
	const leaf = issue("leaf", "intermediate");
	const bundle = leaf + intermediate + root;
	assert.equal(assembleChain([leaf, root, intermediate]), bundle);
	assert.equal(assembleChain([bundle, root]), bundle);
	assert.equal(assembleChain([leaf, intermediate]), leaf + intermediate);
	assert.throws(() => assembleChain([leaf, root]));
	assert.throws(() => assembleChain([leaf, "junk"]));
});

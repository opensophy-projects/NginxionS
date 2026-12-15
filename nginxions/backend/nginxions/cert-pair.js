// NginxionS: an uploaded certificate and its key must belong together. Upstream checked each file on its own, so a key of
// another certificate was accepted and nginx then failed on every host using it ("key values mismatch").
import { createPrivateKey, X509Certificate } from "node:crypto";
import { stat } from "node:fs/promises";
import errs from "../lib/error.js";
import { firstPemCertificate } from "./pem.js";

/** throws when the key is not the one of the certificate (the first certificate of a chain) */
export const assertKeyMatches = (certificatePem, keyPem) => {
	const first = firstPemCertificate(certificatePem);
	if (!first) return;
	let matches = false;
	try {
		matches = new X509Certificate(first).checkPrivateKey(createPrivateKey(keyPem));
	} catch {
		matches = false;
	}
	if (!matches) {
		throw new errs.ValidationError(
			"The key does not match the certificate: upload the key the certificate was issued for",
		);
	}
};

// A custom certificate can exist in the database before the administrator uploads its files.
// Do not attach that placeholder to a host and break unrelated nginx reloads.
export async function assertCertificateFiles(directory) {
	for (const name of ["fullchain.pem", "privkey.pem"]) {
		const file = await stat(`${directory}/${name}`).catch((err) => {
			if (err.code === "ENOENT") return null;
			throw err;
		});
		if (!file?.isFile() || !file.size) throw new errs.ValidationError("Certificate or private key is missing");
	}
}

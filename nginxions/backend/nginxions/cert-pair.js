// NginxionS: an uploaded certificate and its key must belong together. Upstream checked each file on its own, so a key of
// another certificate was accepted and nginx then failed on every host using it ("key values mismatch").
import { createPrivateKey, X509Certificate } from "node:crypto";
import { stat } from "node:fs/promises";
import errs from "../lib/error.js";
import { firstPemCertificate, pemCertificates } from "./pem.js";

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

// A bundle can be supplied as one PEM or as separate files in arbitrary CA order.
// Validate the links, not public trust: private CAs and omitted roots are supported.
export function assembleChain(parts) {
	const invalid = () =>
		new errs.ValidationError("Expected a PEM certificate followed by its intermediate and optional root CAs");
	const certs = new Map();
	for (const part of parts) {
		const blocks = pemCertificates(part);
		if (!blocks.length || blocks.length > 16 || blocks.join("").replace(/\s/g, "") !== part.replace(/\s/g, ""))
			throw invalid();
		for (const block of blocks) {
			let cert;
			try {
				cert = new X509Certificate(block);
			} catch {
				throw invalid();
			}
			certs.set(cert.fingerprint256, cert);
		}
	}
	if (!certs.size || certs.size > 16) throw invalid();
	let current = certs.values().next().value;
	const chain = [];
	while (current) {
		chain.push(current.toString().trim());
		certs.delete(current.fingerprint256);
		if (!certs.size) break;
		const issuer = [...certs.values()].find((c) => c.ca && current.checkIssued(c) && current.verify(c.publicKey));
		if (!issuer || Date.parse(issuer.validFrom) > Date.now() || Date.parse(issuer.validTo) < Date.now())
			throw invalid();
		current = issuer;
	}
	return `${chain.join("\n")}\n`;
}

import { Resolver } from "node:dns/promises";
import { get } from "node:https";
import { BlockList, isIP } from "node:net";
import { domainToASCII } from "node:url";
import errs from "../lib/error.js";

const invalid = () =>
	new errs.ValidationError("Expected an IP, CIDR, domain or public HTTPS list (one IP or CIDR per line)");
const limit = 10000;
export function isNetwork(value) {
	if (typeof value !== "string" || value.includes("%")) return false;
	const [ip, bits, ...rest] = value.split("/");
	const family = isIP(ip);
	return (
		!!family &&
		!rest.length &&
		(bits === undefined || (/^(0|[1-9]\d{0,2})$/.test(bits) && Number(bits) <= (family === 4 ? 32 : 128)))
	);
}

export function parseList(text) {
	const result = new Set();
	for (const line of text.split("\n")) {
		const value = line.split("#", 1)[0].trim();
		if (!value) continue;
		if (!isNetwork(value)) throw invalid();
		result.add(value);
		if (result.size > limit) throw invalid();
	}
	if (!result.size) throw invalid();
	return [...result];
}

const reserved = new BlockList();
for (const cidr of [
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/3",
	"2001::/23",
	"2001:db8::/32",
	"2002::/16",
	"3fff::/20",
]) {
	const [ip, bits] = cidr.split("/");
	reserved.addSubnet(ip, Number(bits), isIP(ip) === 4 ? "ipv4" : "ipv6");
}
const global6 = new BlockList();
global6.addSubnet("2000::", 3, "ipv6");
export const publicAddress = (ip) =>
	isIP(ip) === 4 ? !reserved.check(ip) : isIP(ip) === 6 && global6.check(ip, "ipv6") && !reserved.check(ip, "ipv6");

async function addresses(host) {
	if (isIP(host)) return [host];
	const resolver = new Resolver({ timeout: 1800, tries: 2 });
	const answers = await Promise.allSettled([resolver.resolve4(host), resolver.resolve6(host)]);
	const ips = answers.flatMap((a) => (a.status === "fulfilled" ? a.value : []));
	if (
		!ips.length ||
		answers.some((a) => a.status === "rejected" && !["ENODATA", "ENOTFOUND"].includes(a.reason.code))
	)
		throw invalid();
	return [...new Set(ips)].sort();
}

async function download(url) {
	const ips = await addresses(url.hostname.replace(/^\[|\]$/g, ""));
	if (!ips.every(publicAddress)) throw invalid();
	// Pin the checked destination while retaining the original Host and TLS name. No redirects.
	const ip = ips.find((value) => isIP(value) === 4) ?? ips[0];
	return new Promise((resolve, reject) => {
		const request = get(
			url,
			{
				agent: false,
				family: isIP(ip),
				lookup: (_host, _opts, done) => done(null, ip, isIP(ip)),
				signal: AbortSignal.timeout(6000),
			},
			(res) => {
				if (res.statusCode !== 200) {
					res.destroy();
					reject(invalid());
					return;
				}
				const chunks = [];
				let size = 0;
				res.on("data", (chunk) => {
					size += chunk.length;
					if (size > 1024 * 1024) res.destroy(invalid());
					else chunks.push(chunk);
				});
				res.on("error", reject);
				res.on("end", () => resolve(Buffer.concat(chunks).toString()));
			},
		);
		request.on("error", reject);
	});
}

export async function resolveSource(address, lookup = addresses, fetchList = download) {
	if (address === "all" || isNetwork(address)) return {};
	try {
		if (!address || /[\s\\]/.test(address)) throw invalid();
		if (/^https:\/\//i.test(address)) {
			const url = new URL(address);
			if (url.username || url.password || url.hash || url.port) throw invalid();
			return { resolved: parseList(await fetchList(url)) };
		}
		if (/[/@:#?%]/.test(address)) throw invalid();
		const host = domainToASCII(address).replace(/\.$/, "");
		if (
			!host.includes(".") ||
			host.length > 253 ||
			isIP(host) ||
			!host.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
		)
			throw invalid();
		const resolved = await lookup(host);
		if (!resolved.length || !resolved.every((ip) => isIP(ip))) throw invalid();
		return { resolved };
	} catch {
		throw new errs.ValidationError(
			"Cannot resolve access source. Check the domain or public HTTPS list (one IP or CIDR per line).",
		);
	}
}

export async function prepareClients(clients) {
	const sources = new Map();
	for (const client of clients) {
		client.address = client.address.trim();
		if (client.address !== "all" && !isNetwork(client.address)) sources.set(client.address, null);
	}
	if (clients.filter((c) => sources.has(c.address)).length > 16)
		throw new errs.ValidationError("Maximum 16 dynamic sources per access list");
	await Promise.all([...sources.keys()].map(async (address) => sources.set(address, await resolveSource(address))));
	for (const client of clients) client.meta = sources.get(client.address) ?? {};
}

// The template may only receive validated IP literals, even for replicated ACLs.
export function expandClient({ address, directive, meta }) {
	if (!["allow", "deny"].includes(directive)) throw invalid();
	if (isNetwork(address)) return [{ address, directive }];
	const values = meta?.resolved;
	if (!Array.isArray(values) || !values.length || values.length > limit || !values.every(isNetwork)) throw invalid();
	return values.map((ip) => ({ address: ip, directive }));
}

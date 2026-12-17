// Version metadata and user consent for the host updater. One-time requests use the shared data volume. No Docker access.
import { mkdir, mkdtemp, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";

const RELEASE_API = "https://api.github.com/repos/opensophy-projects/NginxionS/releases/latest";
const RELEASE_TAG = /^[Vv](0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
const CACHE_MS = 60_000;
export const currentVersion = process.env.NGINXIONS_BUILD_VERSION || "develop";

const parts = (tag) => (typeof tag === "string" ? RELEASE_TAG.exec(tag)?.slice(1).map(Number) : undefined);

export function newerRelease(current, tag) {
	const next = parts(tag);
	if (!next) return false;
	const installed = parts(current);
	if (!installed) return true;
	const index = next.findIndex((value, i) => value !== installed[i]);
	return index !== -1 && next[index] > installed[index];
}

export function createReleaseService({
	current = currentVersion,
	hostUpdater = process.env.NGINXIONS_HOST_UPDATER === "true",
	directory = "/data/nginxions",
	request = fetch,
	now = Date.now,
} = {}) {
	const canAutoUpdate = hostUpdater && !!parts(current);
	const marker = join(directory, "auto-update");
	let cached;
	let pending;

	const manual = join(directory, "update-now");
	const manualStatus = async () => {
		if (!canAutoUpdate) return {};
		const heartbeat = await stat(join(directory, "updater-ready")).catch(() => null);
		const canInstall = !!heartbeat && now() - heartbeat.mtimeMs < 120000;
		const record = await readFile(manual, "utf8").catch((e) => {
			if (e.code !== "ENOENT") throw e;
			return "";
		});
		const [phase, tag, time] = record.trim().split(" ");
		if (
			!parts(tag) ||
			!/^\d+$/.test(time) ||
			!["queued", "installing", "failed", "incompatible", "restored", "updated"].includes(phase)
		)
			return { canInstall };
		const age = now() - Number(time) * 1000;
		const expired = (phase === "queued" && age >= 120000) || (phase === "installing" && age >= 2100000);
		return { canInstall, update: { tag, phase: expired ? "failed" : phase } };
	};
	const status = async () => {
		let autoUpdate = false;
		if (canAutoUpdate) {
			try {
				autoUpdate = (await readFile(marker, "utf8")) === "true\n";
			} catch (error) {
				if (error.code !== "ENOENT") throw error;
			}
		}
		return { current, canAutoUpdate, autoUpdate, ...(await manualStatus()) };
	};

	const check = async () => {
		if (cached && now() < cached.expires) return cached.result;
		if (!pending) {
			pending = (async () => {
				let result;
				try {
					const response = await request(RELEASE_API, {
						headers: { Accept: "application/vnd.github+json", "User-Agent": "NginxionS" },
						redirect: "error",
						signal: AbortSignal.timeout(5000),
					});
					if (response.status === 404) {
						result = { status: "unpublished" };
					} else {
						if (!response.ok) throw new Error("Release metadata is unavailable");
						const release = await response.json();
						const tag = release?.tag_name;
						if (release?.draft || release?.prerelease || !parts(tag))
							throw new Error("Invalid stable release");
						result = { status: newerRelease(current, tag) ? "available" : "current", tag };
					}
				} catch {
					result = { status: "unavailable" };
				}
				cached = { result, expires: now() + CACHE_MS };
				return result;
			})().finally(() => {
				pending = undefined;
			});
		}
		return pending;
	};

	const persist = async (target, content) => {
		await mkdir(directory, { recursive: true });
		const temporary = await mkdtemp(join(directory, ".update-"));
		try {
			const file = join(temporary, "state");
			await writeFile(file, content, { mode: 0o600 });
			await rename(file, target);
		} finally {
			await rm(temporary, { recursive: true });
		}
	};
	const setAutoUpdate = async (enabled) => {
		if (!canAutoUpdate || typeof enabled !== "boolean") throw new Error("Host updater unavailable");
		await persist(marker, enabled ? "true\n" : "false\n");
		return status();
	};
	let submitting = false;
	const install = async (tag) => {
		if (
			submitting ||
			!canAutoUpdate ||
			!parts(tag) ||
			!tag.startsWith("V") ||
			!newerRelease(current, tag) ||
			parts(current)[0] !== parts(tag)[0]
		)
			return null;
		submitting = true;
		try {
			const { canInstall, update } = await manualStatus();
			if (!canInstall || ["queued", "installing"].includes(update?.phase)) return null;
			const latest = await check();
			if (latest.status !== "available" || latest.tag !== tag) return null;
			await persist(manual, `queued ${tag} ${Math.floor(now() / 1000)}\n`);
			return status();
		} finally {
			submitting = false;
		}
	};
	return { status, check, setAutoUpdate, install };
}

export const releaseService = createReleaseService();

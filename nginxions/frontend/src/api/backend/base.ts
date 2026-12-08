import { QueryClient } from "@tanstack/react-query";
import { camelizeKeys, decamelize, decamelizeKeys } from "humps";
import queryString, { type StringifiableRecord } from "query-string";
import AuthStore from "src/modules/AuthStore";
// NginxionS: errors for answers that are not JSON
import { isNotJson, notJsonError } from "src/nginxions/apiErrors";

const queryClient = new QueryClient();
const contentTypeHeader = "Content-Type";

/**
 * NginxionS: the names the server sends as they are.
 *
 * The columns of the database are in snake case and the interface of NPMplus reads the answers camelized
 * (domain_names → domainNames). A few names of NginxionS the interface reads as they are: camelizing them broke
 * the placeholders of the pages ({{en_title}}, {{ru_text}}), the switch of the online updates of ClamAV and the
 * answer of the hub of CrowdSec. They keep their names here.
 */
const AS_SENT = new Set(["data_files", "en_text", "en_title", "online_updates", "ru_text", "ru_title"]);

/** the answer of the API with the names as the interface reads them */
function toInterfaceNames(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(toInterfaceNames);
	if (value === null || typeof value !== "object") return value;
	const result: Record<string, unknown> = {};
	for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
		// a name that stays as it is, or the camelized one (the columns of the database are in snake case)
		const name = AS_SENT.has(key) ? key : Object.keys(camelizeKeys({ [key]: item }))[0];
		result[name] = toInterfaceNames(item);
	}
	return result;
}

interface BuildUrlArgs {
	url: string;
	params?: StringifiableRecord;
}

function decamelizeParams(params?: StringifiableRecord): StringifiableRecord | undefined {
	if (!params) {
		return undefined;
	}
	const result: StringifiableRecord = {};
	for (const [key, value] of Object.entries(params)) {
		result[decamelize(key)] = value;
	}

	return result;
}

function buildUrl({ url, params }: BuildUrlArgs) {
	const endpoint = url.replace(/^\/|\/$/g, "");
	const baseUrl = `/api/${endpoint}`;
	const apiUrl = queryString.stringifyUrl({
		url: baseUrl,
		query: decamelizeParams(params),
	});
	return apiUrl;
}

function buildBody(data?: Record<string, any>): string | undefined {
	if (data) {
		return JSON.stringify(decamelizeKeys(data));
	}
}

async function processResponse(response: Response, reload = true) {
	// NginxionS: an answer that is not JSON came from in front of the API (the protection of the proxy host the panel
	// is opened through, a page of nginx): say who refused instead of a JSON parse error, and keep the session
	if (isNotJson(response) && response.status !== 204) {
		throw notJsonError(response);
	}
	const payload = await response.json();
	if (!response.ok) {
		// NginxionS: a role-based refusal is an operation error, not an expired session.
		if (
			response.status === 401 ||
			(response.status === 403 && payload.error?.message === "Invalid or expired token")
		) {
			AuthStore.clear();
			queryClient.clear();
			if (reload) {
				window.location.reload();
			}
		}
		const error = new Error(
			typeof payload.error.messageI18n !== "undefined" ? payload.error.messageI18n : payload.error.message,
		);
		(error as any).payload = payload;
		throw error;
	}
	return toInterfaceNames(payload) as any;
}

interface GetArgs {
	url: string;
	reload?: boolean;
	params?: queryString.StringifiableRecord;
}

async function baseGet({ url, params }: GetArgs, abortController?: AbortController) {
	const apiUrl = buildUrl({ url, params });
	const method = "GET";
	const signal = abortController?.signal;
	const response = await fetch(apiUrl, { method, signal });
	return response;
}

export async function get(args: GetArgs, abortController?: AbortController) {
	return processResponse(await baseGet(args, abortController), args.reload);
}

export async function download({ url, params }: GetArgs, filename = "download.file") {
	const res = await fetch(buildUrl({ url, params }));
	const bl = await res.blob();
	const u = window.URL.createObjectURL(bl);
	const a = document.createElement("a");
	a.href = u;
	a.download = filename;
	a.click();
	window.URL.revokeObjectURL(u);
}

interface PostArgs {
	url: string;
	params?: queryString.StringifiableRecord;
	data?: any;
}

export async function post({ url, params, data }: PostArgs, abortController?: AbortController) {
	const apiUrl = buildUrl({ url, params });
	const method = "POST";

	let headers: Record<string, string> = {};

	let body: string | FormData | undefined;
	// Check if the data is an instance of FormData
	// If data is FormData, let the browser set the Content-Type header
	if (data instanceof FormData) {
		body = data;
	} else {
		// If data is JSON, set the Content-Type header to 'application/json'
		headers = {
			[contentTypeHeader]: "application/json",
		};
		body = buildBody(data);
	}

	const signal = abortController?.signal;
	const response = await fetch(apiUrl, { method, headers, body, signal });
	return processResponse(response);
}

interface PutArgs {
	url: string;
	params?: queryString.StringifiableRecord;
	data?: Record<string, any>;
}
export async function put({ url, params, data }: PutArgs, abortController?: AbortController) {
	const apiUrl = buildUrl({ url, params });
	const method = "PUT";
	const headers = {
		[contentTypeHeader]: "application/json",
	};
	const signal = abortController?.signal;
	const body = buildBody(data);
	const response = await fetch(apiUrl, { method, headers, body, signal });
	return processResponse(response);
}

interface DeleteArgs {
	url: string;
	params?: queryString.StringifiableRecord;
}
export async function del({ url, params }: DeleteArgs, abortController?: AbortController) {
	const apiUrl = buildUrl({ url, params });
	const method = "DELETE";
	const signal = abortController?.signal;
	const response = await fetch(apiUrl, { method, signal });
	return processResponse(response);
}

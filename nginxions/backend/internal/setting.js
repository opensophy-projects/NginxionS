import { writeFile } from "node:fs/promises";
import errs from "../lib/error.js";
import settingModel from "../models/setting.js";
import internalNginx from "./nginx.js";

const internalSetting = {
	/**
	 * @param  {Access}  access
	 * @param  {Object}  data
	 * @param  {String}  data.id
	 * @return {Promise}
	 */
	update: (access, data) => {
		return access
			.can("settings:update", data.id)
			.then((/*access_data*/) => {
				return internalSetting.get(access, { id: data.id });
			})
			.then((row) => {
				if (row.id !== data.id) {
					// Sanity check that something crazy hasn't happened
					throw new errs.InternalValidationError(
						`Setting could not be updated, IDs do not match: ${row.id} !== ${data.id}`,
					);
				}

				if (row.id === "default-site") {
					const value = data.value ?? row.value;
					const meta = data.meta ?? row.meta;
					if (value === "html" && typeof meta?.html !== "string") {
						throw new errs.ValidationError("meta.html: the page of the default site is missing");
					}
					if (value === "redirect") {
						const target = meta?.redirect;
						if (
							typeof target !== "string" ||
							!/^https?:\/\//i.test(target) ||
							!URL.canParse(target) ||
							/[\s\p{Cc}"'\\`${};]/u.test(target)
						) {
							throw new errs.ValidationError("meta.redirect: expected an HTTP or HTTPS URL");
						}
					}
				}

				return settingModel.query().where({ id: data.id }).patch(data);
			})
			.then(() => {
				return internalSetting.get(access, {
					id: data.id,
				});
			})
			.then(async (row) => {
				if (row.id === "default-site") {
					// write the html if we need to
					if (row.value === "html") {
						await writeFile("/data/html/index.html", row.meta.html, { encoding: "utf8" });
					}

					// Configure nginx (one transaction with the other writers of the nginx configs)
					return internalNginx.withLock(() =>
						internalNginx
							.deleteConfig("default")
							.then(() => {
								return internalNginx.generateConfig("default", row);
							})
							.then(() => {
								return internalNginx.test();
							})
							.then(() => {
								return internalNginx.reload();
							})
							.then(() => {
								return row;
							})
							.catch((err) => {
								// NginxionS: the error goes back to the request (it was an unhandled rejection: the answer was
								// 200 while the default site was gone) and says why
								return internalNginx
									.deleteConfig("default")
									.then(() => {
										return internalNginx.test();
									})
									.then(() => {
										return internalNginx.reload();
									})
									.then(() => {
										// I'm being slack here I know..
										throw new errs.ValidationError(
											`Could not reconfigure Nginx: ${err?.message || err}`,
										);
									});
							}),
					);
				}
				return row;
			});
	},

	/**
	 * @param  {Access}   access
	 * @param  {Object}   data
	 * @param  {String}   data.id
	 * @return {Promise}
	 */
	get: (access, data) => {
		return access
			.can("settings:get", data.id)
			.then(() => {
				return settingModel.query().where("id", data.id).first();
			})
			.then((row) => {
				if (row) {
					return row;
				}
				throw new errs.ItemNotFoundError(data.id);
			});
	},

	/**
	 * This will only count the settings
	 *
	 * @param   {Access}  access
	 * @returns {*}
	 */
	getCount: (access) => {
		return access
			.can("settings:list")
			.then(() => {
				return settingModel.query().count("id as count").first();
			})
			.then((row) => {
				return Number.parseInt(row.count, 10);
			});
	},

	/**
	 * All settings
	 *
	 * @param   {Access}  access
	 * @returns {Promise}
	 */
	getAll: (access) => {
		return access.can("settings:list").then(() => {
			return settingModel.query().orderBy("description", "ASC");
		});
	},
};

export default internalSetting;

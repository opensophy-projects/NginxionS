import { createIntl, createIntlCache, useIntl } from "react-intl";
import langEn from "./lang/en.json";
import langList from "./lang/lang-list.json";
import langRu from "./lang/ru.json";

// first item of each array should be the language code,
// not the country code
// Remember when adding to this list, also update check-locales.js script
const localeOptions = [
	["en", "en-US", langEn],
	["ru", "ru-RU", langRu],
];

const loadMessages = (locale?: string): typeof langList & typeof langEn => {
	const thisLocale = (locale || "en").slice(0, 2);

	// ensure this lang exists in localeOptions above, otherwise fallback to en
	if (thisLocale === "en" || !localeOptions.some(([code]) => code === thisLocale)) {
		return Object.assign({}, langList, langEn);
	}

	return Object.assign({}, langList, langEn, localeOptions.find(([code]) => code === thisLocale)?.[2]);
};

// NginxionS: the interface is in English and Russian only, so the flag of the language is its code. The special
// cases of NPMplus (Japan, China, Vietnam, Korea, Czechia, Ireland) went with their languages.
const getFlagCodeForLocale = (locale?: string) => {
	const thisLocale = (locale || "en").slice(0, 2);
	return thisLocale.toUpperCase();
};

const getLocale = (short = false) => {
	let loc = window.localStorage.getItem("locale");
	if (!loc) loc = document.documentElement.lang;
	if (short) return loc.slice(0, 2);
	// finally, fallback
	if (!loc) loc = "en";
	return loc;
};

const cache = createIntlCache();

const initialMessages = loadMessages(getLocale());
let intl = createIntl({ locale: getLocale(), messages: initialMessages }, cache);

const changeLocale = (locale: string): void => {
	const messages = loadMessages(locale);
	intl = createIntl({ locale, messages }, cache);
	window.localStorage.setItem("locale", locale);
	document.documentElement.lang = locale;
};

// This is a translation component that wraps the translation in a span with a data
// attribute so devs can inspect the element to see the translation ID
const T = ({
	id,
	data,
	tData,
}: {
	id: string;
	data?: Record<string, string | number | undefined>;
	tData?: Record<string, string>;
}) => {
	const currentIntl = useIntl();
	const translatedData: Record<string, string> = {};
	if (tData) {
		// iterate over tData and translate each value
		Object.entries(tData).forEach(([key, value]) => {
			translatedData[key] = currentIntl.formatMessage({ id: value });
		});
	}
	return (
		<span data-translation-id={id}>
			{currentIntl.formatMessage(
				{ id },
				{
					...data,
					...translatedData,
				},
			)}
		</span>
	);
};

// NginxionS: a translation without a wrapper: inside an <option> a <span> is not allowed (the browser breaks the
// markup of the list), and the text of an option needs no element around it.
const TText = ({
	id,
	data,
	tData,
}: {
	id: string;
	data?: Record<string, string | number | undefined>;
	tData?: Record<string, string>;
}) => {
	const currentIntl = useIntl();
	const translatedData: Record<string, string> = {};
	if (tData) {
		// iterate over tData and translate each value
		Object.entries(tData).forEach(([key, value]) => {
			translatedData[key] = currentIntl.formatMessage({ id: value });
		});
	}
	return currentIntl.formatMessage(
		{ id },
		{
			...data,
			...translatedData,
		},
	);
};

//console.log("L:", localeOptions);

export { localeOptions, getFlagCodeForLocale, getLocale, createIntl, changeLocale, intl, T, TText };

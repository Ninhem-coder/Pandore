/**
 * Interface translation — pure functions, no React (tested in `i18n.test.js`).
 *
 * Messages are flat `{ key: template }` dictionaries, one per language. A template may hold
 * `{name}` placeholders. A key with a numeric `count` variable can have plural forms
 * `<key>.one` / `<key>.other`, chosen with `Intl.PluralRules` for the language. Both languages
 * have the same keys (checked in `i18n.test.js`); an unknown key is returned as is.
 *
 * Only the language in use is downloaded: call `loadLang` before translating in a language
 * (`main.jsx` does it before the first render, `I18nProvider` before switching).
 */

export const DEFAULT_LANG = "fr";
export const STORAGE_KEY = "pandore.lang";

export const LANGUAGES = [
  { code: "fr", label: "Français" },
  { code: "en", label: "English" },
];

export const LOCALES = { fr: "fr-FR", en: "en-US" };

const LOADERS = {
  fr: () => import("./messages/fr/index.js"),
  en: () => import("./messages/en/index.js"),
};

/** Dictionaries loaded so far, by language. */
export const MESSAGES = {};

export async function loadLang(lang) {
  const code = normalizeLang(lang);
  MESSAGES[code] ??= (await LOADERS[code]()).default;
}

export function normalizeLang(value) {
  return Object.hasOwn(LOCALES, value) ? value : DEFAULT_LANG;
}

/** Language chosen in this browser, French by default. */
export function storedLang() {
  try {
    return normalizeLang(localStorage.getItem(STORAGE_KEY));
  } catch {
    return DEFAULT_LANG;
  }
}

function lookup(lang, key) {
  return MESSAGES[lang]?.[key];
}

export function translate(lang, key, vars) {
  const code = normalizeLang(lang);
  let template;
  if (vars && typeof vars.count === "number") {
    const form = new Intl.PluralRules(LOCALES[code]).select(vars.count);
    template = lookup(code, `${key}.${form}`) ?? lookup(code, `${key}.other`);
  }
  template ??= lookup(code, key) ?? key;
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name) => (name in vars ? String(vars[name]) : match));
}

let currentLang = DEFAULT_LANG;

/** Called by `I18nProvider` whenever the language changes (and by `main.jsx` at start-up). */
export function setCurrentLang(lang) {
  currentLang = normalizeLang(lang);
}

export function getLang() {
  return currentLang;
}

export function currentLocale() {
  return LOCALES[currentLang];
}

/**
 * Translation in the current language, for code that is not a shell component: page content,
 * label tables, selectors, exports. Page content is remounted when the language changes (see
 * Dashboard.jsx), so values computed with `tr` never go stale there. Shell components that stay
 * mounted (sidebar, masthead) use `t` from `useI18n()` instead.
 */
export function tr(key, vars) {
  return translate(currentLang, key, vars);
}

/**
 * Object whose values are translated on read: `labels.compliant` returns `tr("<prefix>.compliant")`.
 * Lets label tables keep their `TABLE[value]` call sites.
 */
export function localizedTable(prefix, keys) {
  const table = {};
  for (const key of keys) {
    Object.defineProperty(table, key, { enumerable: true, get: () => tr(`${prefix}.${key}`) });
  }
  return Object.freeze(table);
}

/** "généré le 22/10/2026 à 09:14" / "generated on 10/22/2026 at 09:14 AM". */
export function formatStamp(lang, date) {
  const code = normalizeLang(lang);
  const locale = LOCALES[code];
  return translate(code, "masthead.stamp", {
    date: date.toLocaleDateString(locale, { day: "2-digit", month: "2-digit", year: "numeric" }),
    time: date.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" }),
  });
}

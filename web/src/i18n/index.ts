// Translations. The app speaks German and English; the choice is the user's
// preference web.language (Settings → Appearance), cached per device, else
// the browser's language, else German. See core.tsx for the engine.
//
// A feature keeps its words next to its code, in features/<name>/i18n.ts:
//
//   import { defineMessages, type Translation } from "@/i18n";
//   const en = {
//     "list.empty": "No messages",
//     "list.count": { one: "{count} message", other: "{count} messages" },
//     "reader.from": "From {name}",
//   } as const;
//   const de: Translation<typeof en> = { ... };   // tsc fails on a missing or extra key
//   export const { useT, t } = defineMessages(en, de);
//
// and uses them in components:
//
//   const t = useT();
//   t("list.count", { count: 3 })        // "3 messages" / "3 Nachrichten"
//   t("action.save")                     // the shared words of common.ts work too
//   t.rich("x", { b: s => <b>{s}</b> })  // "<b>bold</b> {link}" with nodes
//   t.date(iso, "dateTime"), t.number(n), t.bytes(n), t.list(names), t.error(e)
//
// useT() re-renders the component when the language changes; the plain t is
// for helpers that run while a component renders (it reads the current
// locale on every call).

import { setErrorTranslator, setFieldTranslator } from "@/api/client";
import { en as commonEn, de as commonDe } from "./common";
import { getLocale, makeErrorText, makeTranslator, useLocale, type Locale, type Messages, type PlainKey, type Translation, type Translator } from "./core";

export {
  I18nProvider, LANGUAGE_NAMES, LOCALES, browserLocale, getLocale, readLanguageChoice, resolveLocale, saveLanguageChoice,
  useLanguageChoice, useLocale, LocaleScope, useLocalePaths,
  type DateInput, type LocalePaths, type DateStyle, type Formatters, type LanguageChoice, type Locale, type Messages, type PlainKey, type Plural, type RichVars,
  type Translation, type Translator,
} from "./core";

type CommonEn = typeof commonEn;
const common: Record<Locale, Messages> = { en: commonEn, de: commonDe satisfies Translation<CommonEn> };

const errorText = makeErrorText((l, k) => common[l][k]);
setErrorTranslator(errorText);
// Field codes (internal/httpapi FieldCodes) in the user's language.
setFieldTranslator(code => {
  const v = common[getLocale()]["field." + code];
  return typeof v === "string" ? v : undefined;
});

/** A shared key that needs no vars. */
export type CommonKey = PlainKey<CommonEn>;

/** A feature's words plus the shared ones (the feature's win on a clash). */
export type WithCommon<E extends Messages> = Omit<CommonEn, keyof E> & E;

/**
 * Makes a dictionary's useT() hook and live t(). de must have exactly the
 * keys of en (Translation<typeof en>); a key a component asks for that is in
 * neither is a type error. Unknown keys at runtime show as the key itself.
 */
export function defineMessages<E extends Messages>(en: E, de: Translation<E>) {
  const own: Record<Locale, Messages> = { en, de };
  const lookup = (l: Locale, k: string) => own[l][k] ?? common[l][k] ?? own.en[k] ?? common.en[k];
  const perLocale = new Map<Locale, Translator<WithCommon<E>>>();
  const forLocale = (l: Locale) => {
    let tr = perLocale.get(l);
    if (!tr) { tr = makeTranslator<WithCommon<E>>(lookup, errorText, l); perLocale.set(l, tr); }
    return tr;
  };
  return {
    /** t for components: re-renders with the language. */
    useT: (): Translator<WithCommon<E>> => forLocale(useLocale()),
    /** t for helpers: translates with the current locale at call time. */
    t: makeTranslator<WithCommon<E>>(lookup, errorText, "live"),
  };
}

/** The shared words only (shell, UI kit, providers). */
export const { useT, t } = defineMessages({} as Record<never, string>, {} as Record<never, string>);

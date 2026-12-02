// The i18n engine: the active locale, typed dictionaries with interpolation
// and plurals, rich text, and Intl formatting. No dependencies. Import from
// "@/i18n"; feature dictionaries are made with defineMessages (index.ts).

import { createContext, Fragment, useContext, useEffect, useLayoutEffect, useState, type ReactNode } from "react";
import { ApiError } from "@/api/client";

export type Locale = "de" | "en";
/** What the user chose: a locale, or "" for automatic (the browser's language, else German). */
export type LanguageChoice = Locale | "";
export const LOCALES: readonly Locale[] = ["de", "en"];
/** Each language named in itself, for pickers. */
export const LANGUAGE_NAMES: Record<Locale, string> = { de: "Deutsch", en: "English" };

// ---------------------------------------------------------------- dictionaries

/** Plural forms, chosen by Intl.PluralRules from vars.count. zero, when given, wins for 0. */
export type Plural = {
  readonly zero?: string; readonly one?: string; readonly two?: string;
  readonly few?: string; readonly many?: string; readonly other: string;
};
export type Messages = { readonly [key: string]: string | Plural };

/** A second language for a dictionary: exactly the keys of the English one, plurals stay plurals. */
export type Translation<E extends Messages> = { [K in keyof E]: E[K] extends string ? string : Plural };

/** The {placeholders} of a message. */
type VarsIn<S> = S extends `${string}{${infer P}}${infer R}` ? P | VarsIn<R> : never;
type EntryVars<V> = V extends string ? VarsIn<V> : V extends Plural ? VarsIn<Exclude<V[keyof V], undefined>> | "count" : never;
export type VarValue = string | number;
/** Keys whose message takes no vars: for tables of labels (t(item.label)). */
export type PlainKey<E extends Messages> = { [K in keyof E & string]: [EntryVars<E[K]>] extends [never] ? K : never }[keyof E & string];

type Args<V> = [EntryVars<V>] extends [never]
  ? [vars?: Record<string, VarValue>]
  : [vars: { [P in EntryVars<V>]: VarValue } & Record<string, VarValue>];

/** For t.rich: a node for {name}, or a function wrapping <tag>text</tag>. */
export type RichVars = Record<string, ReactNode | ((chunk: ReactNode) => ReactNode)>;

export type DateStyle =
  | "date"      // 25. Nov. 2026 / 25 Nov 2026
  | "dateTime"  // 25. Nov. 2026, 14:05
  | "time"      // 14:05
  | "day"       // 25. Nov.
  | "long"      // Mi., 25. Nov. 2026, 14:05
  | "longDate"; // 25. November 2026
export type DateInput = string | number | Date;

/** Locale-aware formatting, shared by every translator. */
export type Formatters = {
  readonly locale: Locale;
  number: (n: number, opts?: Intl.NumberFormatOptions) => string;
  /** A date in one of the house styles or with Intl options. Invalid input gives "". */
  date: (v: DateInput, style?: DateStyle | Intl.DateTimeFormatOptions) => string;
  /** 1,5 MB / 1.5 MB (binary units, as the server counts). */
  bytes: (n: number) => string;
  /** "a, b und c" / "a, b and c". */
  list: (items: string[], type?: "conjunction" | "disjunction") => string;
  /** A sentence for any thrown value: known API error codes translated, else the server's text. */
  error: (e: unknown) => string;
};

export type Translator<E extends Messages> = Formatters & {
  <K extends keyof E & string>(key: K, ...args: Args<E[K]>): string;
  /** Like t(), but vars may be React nodes and <tag>text</tag> calls vars.tag(text). */
  rich: <K extends keyof E & string>(key: K, vars?: RichVars) => ReactNode;
};

// ---------------------------------------------------------------- the locale

const STORAGE_KEY = "uplance-lang";
const CHANGED = "uplance-lang-changed";

/** The device's stored choice ("" = automatic). */
export function readLanguageChoice(): LanguageChoice {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    return v === "de" || v === "en" ? v : "";
  } catch {
    return "";
  }
}

/** The first of the browser's languages we have, else German. */
export function browserLocale(): Locale {
  const list = typeof navigator === "undefined" ? [] : navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const l of list) {
    const p = (l ?? "").toLowerCase().slice(0, 2);
    if (p === "de" || p === "en") return p;
  }
  return "de";
}

export function resolveLocale(choice: LanguageChoice): Locale {
  return choice || browserLocale();
}

/** Stores the device's choice and tells every useLanguageChoice (this tab; other tabs get a storage event). */
export function saveLanguageChoice(choice: LanguageChoice) {
  try {
    if (choice) localStorage.setItem(STORAGE_KEY, choice);
    else localStorage.removeItem(STORAGE_KEY);
  } catch { /* private mode: lasts until reload */ }
  window.dispatchEvent(new CustomEvent<LanguageChoice>(CHANGED, { detail: choice }));
}

let current: Locale = resolveLocale(readLanguageChoice());
if (typeof document !== "undefined") document.documentElement.lang = current;

/** The active locale, for code outside components (helpers called while rendering). */
export function getLocale(): Locale {
  return current;
}

const LocaleContext = createContext<Locale>(current);

/** The device's choice, kept in step with the settings page, the quiet switch and other tabs. */
export function useLanguageChoice(): LanguageChoice {
  const [choice, setChoice] = useState(readLanguageChoice);
  useEffect(() => {
    const local = (e: Event) => setChoice((e as CustomEvent<LanguageChoice>).detail);
    const other = (e: StorageEvent) => { if (e.key === STORAGE_KEY || e.key === null) setChoice(readLanguageChoice()); };
    window.addEventListener(CHANGED, local);
    window.addEventListener("storage", other);
    return () => { window.removeEventListener(CHANGED, local); window.removeEventListener("storage", other); };
  }, []);
  return choice;
}

/** Provides the locale to the app and keeps <html lang> right. Outermost, so toasts and dialogs translate too. */
export function I18nProvider({ children }: { children: ReactNode }) {
  const locale = resolveLocale(useLanguageChoice());
  current = locale; // before the children render, so helpers read the new locale
  useLayoutEffect(() => { document.documentElement.lang = locale; }, [locale]);
  return <LocaleContext.Provider value={locale}>{children}</LocaleContext.Provider>;
}

/** The active locale; re-renders the caller when it changes. */
export function useLocale(): Locale {
  return useContext(LocaleContext);
}

/** The same page in each language (/vergleich and /compare). */
export type LocalePaths = Record<Locale, string>;
const LocalePathsContext = createContext<LocalePaths | null>(null);

/**
 * Pins the locale of a subtree: the public guides, whose path names their
 * language (/vergleich German, /compare English), so a search engine and a
 * shared link get the language of the URL whatever the visitor's setting.
 * paths: the page in each language; the DE/EN switch (LanguageSwitch) goes
 * there as well as saving the choice. <html lang> follows while mounted
 * (after the provider's effect, which sets the app's).
 */
export function LocaleScope({ locale, paths, children }: { locale: Locale; paths: LocalePaths; children: ReactNode }) {
  const app = useContext(LocaleContext);
  useEffect(() => {
    document.documentElement.lang = locale;
    return () => { document.documentElement.lang = current; };
  }, [locale, app]);
  return (
    <LocaleContext.Provider value={locale}>
      <LocalePathsContext.Provider value={paths}>{children}</LocalePathsContext.Provider>
    </LocaleContext.Provider>
  );
}

/** Inside a LocaleScope: the page in each language; null elsewhere. */
export function useLocalePaths(): LocalePaths | null {
  return useContext(LocalePathsContext);
}

// ---------------------------------------------------------------- formatting

const cache = new Map<string, Intl.NumberFormat | Intl.DateTimeFormat | Intl.PluralRules | Intl.ListFormat>();
function cached<T extends Intl.NumberFormat | Intl.DateTimeFormat | Intl.PluralRules | Intl.ListFormat>(key: string, make: () => T): T {
  let v = cache.get(key) as T | undefined;
  if (!v) { v = make(); cache.set(key, v); }
  return v;
}

const DATE_STYLES: Record<DateStyle, Intl.DateTimeFormatOptions> = {
  date: { dateStyle: "medium" },
  dateTime: { dateStyle: "medium", timeStyle: "short" },
  time: { timeStyle: "short" },
  day: { month: "short", day: "numeric" },
  long: { weekday: "short", year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" },
  longDate: { year: "numeric", month: "long", day: "numeric" },
};

function numberFmt(locale: Locale, opts?: Intl.NumberFormatOptions) {
  return cached("n" + locale + JSON.stringify(opts ?? {}), () => new Intl.NumberFormat(locale, opts));
}

function formatters(locale: Locale, errorText: (e: unknown) => string): Formatters {
  return {
    locale,
    number: (n, opts) => numberFmt(locale, opts).format(n),
    date: (v, style = "date") => {
      const d = v instanceof Date ? v : new Date(v);
      if (Number.isNaN(d.getTime())) return "";
      const opts = typeof style === "string" ? DATE_STYLES[style] : style;
      return cached("d" + locale + JSON.stringify(opts), () => new Intl.DateTimeFormat(locale, opts)).format(d);
    },
    bytes: n => {
      if (!(n > 0)) return `0 B`;
      const units = ["B", "KB", "MB", "GB", "TB"];
      let i = 0;
      let v = n;
      while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
      const digits = i > 0 && v < 10 ? 1 : 0;
      return `${numberFmt(locale, { maximumFractionDigits: digits, minimumFractionDigits: 0 }).format(v)} ${units[i]}`;
    },
    list: (items, type = "conjunction") => cached("l" + locale + type, () => new Intl.ListFormat(locale, { type })).format(items),
    error: errorText,
  };
}

// ---------------------------------------------------------------- messages

type Lookup = (locale: Locale, key: string) => string | Plural | undefined;

function interpolate(locale: Locale, template: string, vars?: Record<string, VarValue>): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (m, name: string) => {
    const v = vars[name];
    if (v === undefined) return m;
    return typeof v === "number" && name === "count" ? numberFmt(locale).format(v) : String(v);
  });
}

function select(locale: Locale, entry: string | Plural, count: unknown): string {
  if (typeof entry === "string") return entry;
  const n = typeof count === "number" ? count : Number(count);
  if (n === 0 && entry.zero !== undefined) return entry.zero;
  const cat = cached("p" + locale, () => new Intl.PluralRules(locale)).select(Number.isFinite(n) ? n : 0) as keyof Plural;
  return entry[cat] ?? entry.other;
}

/** Splits a template into text, {name} and <tag>chunk</tag> (not nested). */
function richText(template: string, vars: RichVars, keyPrefix = ""): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /<(\w+)>([\s\S]*?)<\/\1>|\{(\w+)\}/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(template))) {
    if (m.index > last) out.push(template.slice(last, m.index));
    const key = keyPrefix + i++;
    if (m[1] !== undefined) {
      const wrap = vars[m[1]];
      const inner = richText(m[2], vars, key + ".");
      out.push(<Fragment key={key}>{typeof wrap === "function" ? wrap(inner) : inner}</Fragment>);
    } else {
      const v = vars[m[3]];
      out.push(<Fragment key={key}>{v === undefined ? m[0] : typeof v === "function" ? v(m[3]) : v}</Fragment>);
    }
    last = re.lastIndex;
  }
  if (last < template.length) out.push(template.slice(last));
  return out;
}

/** Builds the t() of one dictionary for one locale (live = follows getLocale() on every call). */
export function makeTranslator<E extends Messages>(lookup: Lookup, errorText: (e: unknown) => string, locale: Locale | "live"): Translator<E> {
  const loc = () => (locale === "live" ? current : locale);
  const text = (key: string, vars?: Record<string, VarValue>) => {
    const l = loc();
    const entry = lookup(l, key);
    if (entry === undefined) return key;
    return interpolate(l, select(l, entry, vars?.count), vars);
  };
  const t = ((key: string, vars?: Record<string, VarValue>) => text(key, vars)) as unknown as Translator<E>;
  const rich = (key: string, vars: RichVars = {}) => {
    const l = loc();
    const entry = lookup(l, key);
    if (entry === undefined) return key;
    const count = vars.count;
    const s = select(l, entry, count);
    const plain: Record<string, VarValue> = {};
    if (typeof count === "number") plain.count = count;
    return <>{richText(interpolate(l, s, plain), vars)}</>;
  };
  if (locale === "live") {
    // Each formatter reads the locale when it is called.
    const f = (k: keyof Formatters) => (...a: unknown[]) => (formatters(current, errorText)[k] as (...x: unknown[]) => unknown)(...a);
    Object.defineProperties(t, {
      locale: { get: () => current },
      number: { value: f("number") }, date: { value: f("date") }, bytes: { value: f("bytes") },
      list: { value: f("list") }, error: { value: errorText }, rich: { value: rich },
    });
  } else {
    Object.assign(t, formatters(locale, errorText), { rich });
  }
  return t;
}

/** Translates an API error by its code (lookup "error.<code>"), else the server's text. */
export function makeErrorText(lookup: Lookup): (e: unknown) => string {
  return (e: unknown) => {
    const l = current;
    if (e instanceof ApiError) {
      const entry = lookup(l, "error." + e.code);
      if (entry !== undefined) {
        const minutes = e.retryAfter ? Math.max(1, Math.ceil(e.retryAfter / 60)) : 0;
        // The answer's fields fill the rest (signature_required: {documents}).
        return interpolate(l, select(l, entry, minutes), { ...e.fields, count: minutes });
      }
      if (e.code.startsWith("http_")) {
        // No JSON error body (a proxy's error page): say so in the user's language.
        const http = lookup(l, "error.http");
        if (typeof http === "string") return interpolate(l, http, { status: e.status });
      }
      if (e.message) return e.message;
    } else if (e instanceof Error && e.message) {
      return e.message;
    }
    const generic = lookup(l, "error.generic");
    return typeof generic === "string" ? generic : "Something went wrong.";
  };
}

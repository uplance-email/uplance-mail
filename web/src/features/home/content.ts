import { useEffect, useState } from "react";
import type { IconName } from "@/components/ui";
import type { Locale } from "@/i18n";
import defaults from "./defaults.json";

/**
 * The editable homepage content (internal/homecontent, GET /api/public/home;
 * admins edit it on /admin/home). Plain text only, always rendered as text.
 * defaults.json is the server's built-in copy (a Go test keeps them equal).
 */
export type HomeSections = { steps: boolean; features: boolean; status: boolean; community: boolean };
export type HomeHero = { title: string; text: string; primary: string; secondary: string };
export type HomeStep = { title: string; text: string };
export type HomeFeature = { icon: IconName; title: string; text: string };
export type HomeLink = { label: string; url: string };
export type HomeLang = { hero: HomeHero; steps: HomeStep[]; features: HomeFeature[]; links: HomeLink[] };
export type HomeContent = { sections: HomeSections; de: HomeLang; en: HomeLang };

export const DEFAULT_CONTENT = defaults as HomeContent;

const TIMEOUT_MS = 4000;

// The admin's unsaved draft for the preview tab (/admin/home → "Open preview").
// localStorage, since a tab opened with noopener gets no copy of sessionStorage.
const PREVIEW_KEY = "uplance.homePreview";
const PREVIEW_MAX_AGE_MS = 60 * 60 * 1000;
export const PREVIEW_PATH = "/home?preview=1";

export function storePreview(c: HomeContent) {
  try { localStorage.setItem(PREVIEW_KEY, JSON.stringify({ at: Date.now(), content: c })); } catch { /* storage off: the tab shows the saved page */ }
}

/** The stored draft when the page was opened as the preview (and the draft is fresh), else null. */
export function previewDraft(search: string): HomeContent | null {
  if (!new URLSearchParams(search).has("preview")) return null;
  try {
    const x = JSON.parse(localStorage.getItem(PREVIEW_KEY) ?? "null") as { at?: number; content?: unknown } | null;
    if (!x || typeof x.at !== "number" || Date.now() - x.at > PREVIEW_MAX_AGE_MS) return null;
    return valid(x.content) ? x.content : null;
  } catch { return null; }
}

/** null while loading; then the saved content, or the defaults if that fails. */
export function useHomeContent(): HomeContent | null {
  const [c, setC] = useState<HomeContent | null>(null);
  useEffect(() => {
    let cancelled = false;
    const ctl = new AbortController();
    const timer = window.setTimeout(() => ctl.abort(), TIMEOUT_MS);
    fetch("/api/public/home", { credentials: "omit", headers: { Accept: "application/json" }, signal: ctl.signal })
      .then(r => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((x: unknown) => { if (!cancelled) setC(valid(x) ? x : DEFAULT_CONTENT); })
      .catch(() => { if (!cancelled) setC(DEFAULT_CONTENT); })
      .finally(() => window.clearTimeout(timer));
    return () => { cancelled = true; window.clearTimeout(timer); ctl.abort(); };
  }, []);
  return c;
}

/** The language's content (never undefined). */
export function contentFor(c: HomeContent, locale: Locale): HomeLang {
  return c[locale] ?? c.de;
}

// A light shape check: anything off falls back to the defaults.
function valid(x: unknown): x is HomeContent {
  const c = x as HomeContent;
  const lang = (l: HomeLang | undefined) =>
    !!l && !!l.hero && typeof l.hero.title === "string" && Array.isArray(l.steps) && l.steps.length === 4
    && Array.isArray(l.features) && Array.isArray(l.links);
  return !!c && typeof c === "object" && !!c.sections && lang(c.de) && lang(c.en);
}

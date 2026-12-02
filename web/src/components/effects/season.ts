import { useEffect, useState } from "react";

/**
 * The seasonal look of the app: a canvas scene, decorations on the shell and
 * an accent tint, all keyed off <html data-season="…">. The choice is saved
 * with the account (preference web.effects, PUT /api/settings/preferences
 * from Settings → Appearance) and cached per device in localStorage
 * (EFFECTS_KEY) so the first paint is right; when the mail page loads the
 * preferences, the server value wins over the cache (applyServerEffects in
 * features/settings/EffectsSection.tsx).
 */
export type Season = "christmas" | "newyear" | "winter" | "spring" | "summer" | "autumn" | "halloween" | "stars";
export type EffectsChoice = "auto" | Season | "off";
/** What is on screen: a season, or "off" for the plain design. */
export type Look = Season | "off";

export const EFFECTS_KEY = "uplance-effects";
const CHANGED = "uplance-effects-changed";

export const effectsOptions: { value: EffectsChoice; label: string }[] = [
  { value: "auto", label: "Automatic (season)" },
  { value: "christmas", label: "Christmas" },
  { value: "newyear", label: "New Year" },
  { value: "winter", label: "Winter" },
  { value: "spring", label: "Spring" },
  { value: "summer", label: "Summer" },
  { value: "autumn", label: "Autumn" },
  { value: "halloween", label: "Halloween" },
  { value: "stars", label: "Stars" },
  { value: "off", label: "Off" },
];

export const seasonLabels: Record<Season, string> = {
  christmas: "Christmas", newyear: "New Year", winter: "winter", spring: "spring",
  summer: "summer", autumn: "autumn", halloween: "Halloween", stars: "stars",
};

/**
 * The season for a local date:
 *   Christmas  Dec 1 – Dec 26
 *   New Year   Dec 31 – Jan 1
 *   Winter     Dec 27 – end of February (except New Year)
 *   Spring     Mar – May
 *   Summer     Jun – Aug
 *   Halloween  Oct 15 – Oct 31
 *   Autumn     Sep – Nov (except Halloween)
 */
export function seasonFor(date: Date): Season {
  const m = date.getMonth(), d = date.getDate();
  if (m === 11) return d <= 26 ? "christmas" : d === 31 ? "newyear" : "winter";
  if (m === 0) return d === 1 ? "newyear" : "winter";
  if (m === 1) return "winter";
  if (m <= 4) return "spring";
  if (m <= 7) return "summer";
  if (m === 9 && d >= 15) return "halloween";
  return "autumn";
}

const ALIASES: Record<string, Look | "auto"> = {
  snow: "winter", xmas: "christmas", fall: "autumn", "new-year": "newyear", nye: "newyear", none: "off",
};

function parse(v: string | null | undefined): EffectsChoice | null {
  if (!v) return null;
  const k = v.toLowerCase();
  const c = ALIASES[k] ?? k;
  return effectsOptions.some(o => o.value === c) ? (c as EffectsChoice) : null;
}

export function readEffectsChoice(): EffectsChoice {
  try {
    return parse(localStorage.getItem(EFFECTS_KEY)) ?? "auto";
  } catch {
    return "auto";
  }
}

export function saveEffectsChoice(v: EffectsChoice) {
  try {
    if (v === "auto") localStorage.removeItem(EFFECTS_KEY);
    else localStorage.setItem(EFFECTS_KEY, v);
  } catch { /* private mode: the choice lasts until reload */ }
  preview = null; // picking in Settings ends a ?season= preview
  window.dispatchEvent(new CustomEvent<EffectsChoice>(CHANGED, { detail: v }));
}

/** The stored choice, kept in step with the settings page and other tabs. */
export function useEffectsChoice(): EffectsChoice {
  const [choice, setChoice] = useState(readEffectsChoice);
  useEffect(() => {
    const local = (e: Event) => setChoice((e as CustomEvent<EffectsChoice>).detail);
    const other = (e: StorageEvent) => { if (e.key === EFFECTS_KEY || e.key === null) setChoice(readEffectsChoice()); };
    window.addEventListener(CHANGED, local);
    window.addEventListener("storage", other);
    return () => { window.removeEventListener(CHANGED, local); window.removeEventListener("storage", other); };
  }, []);
  return choice;
}

/**
 * ?season=christmas|newyear|winter|spring|summer|autumn|halloween|stars|off
 * (or ?look=…) previews a look without saving it. It sticks while the page stays loaded
 * (links inside the app drop the query), until a reload, ?season=auto or a
 * pick in Settings.
 */
let preview: Look | null = null;

export function seasonOverride(search: string): Look | null {
  const q = new URLSearchParams(search);
  const v = parse(q.get("look") ?? q.get("season"));
  if (v === "auto") preview = null;
  else if (v) preview = v;
  return preview;
}

/** What to show: the URL preview, else the choice, with "auto" resolved from today's date. */
export function resolveLook(choice: EffectsChoice, search: string, now = new Date()): Look {
  return seasonOverride(search) ?? (choice === "auto" ? seasonFor(now) : choice);
}

/** Puts the look on <html data-season>; "off" removes the attribute and with it every seasonal rule. */
export function applyLook(look: Look) {
  const root = document.documentElement;
  if (look === "off") delete root.dataset.season;
  else root.dataset.season = look;
}

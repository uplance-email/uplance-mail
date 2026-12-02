import { useEffect, useState } from "react";

/**
 * Light or dark: the user's pick per browser (Settings → Appearance), kept in
 * localStorage under THEME_KEY: "light", "dark" or nothing (= "system", the
 * operating system's prefers-color-scheme). <html data-theme> always holds
 * the resolved "light" | "dark"; the inline script at the top of index.html
 * sets it before the first paint (no flash), this module keeps it current
 * (a pick in Settings, another tab, the OS switching between day and night).
 * The colours themselves are tokens in styles/mail.css.
 */
export type ThemeChoice = "system" | "light" | "dark";
export type Theme = "light" | "dark";

/** Keep in step with the inline script in index.html. */
export const THEME_KEY = "uplance-theme";
const CHANGED = "uplance-theme-changed";
const query = () => window.matchMedia?.("(prefers-color-scheme: light)");

export function readThemeChoice(): ThemeChoice {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

export function resolveTheme(choice: ThemeChoice): Theme {
  if (choice !== "system") return choice;
  return query()?.matches ? "light" : "dark";
}

/** Puts the theme on <html> and tints the browser's toolbar to match. */
export function applyTheme(theme: Theme) {
  const root = document.documentElement;
  if (root.dataset.theme !== theme) root.dataset.theme = theme;
  const tc = document.querySelector('meta[name="theme-color"]');
  if (tc) tc.setAttribute("content", theme === "light" ? "#f3f3f4" : "#000000");
}

export function saveThemeChoice(v: ThemeChoice) {
  try {
    if (v === "system") localStorage.removeItem(THEME_KEY);
    else localStorage.setItem(THEME_KEY, v);
  } catch { /* private mode: the choice lasts until reload */ }
  applyTheme(resolveTheme(v));
  window.dispatchEvent(new CustomEvent<ThemeChoice>(CHANGED, { detail: v }));
}

/**
 * Follows the OS and other tabs for as long as the app runs (started once
 * from main.tsx): with "system" a change of prefers-color-scheme switches the
 * page at once; a pick in another tab arrives as a storage event.
 */
export function watchTheme() {
  applyTheme(resolveTheme(readThemeChoice()));
  query()?.addEventListener?.("change", () => { if (readThemeChoice() === "system") applyTheme(resolveTheme("system")); });
  window.addEventListener("storage", e => {
    if (e.key !== THEME_KEY && e.key !== null) return;
    const c = readThemeChoice();
    applyTheme(resolveTheme(c));
    window.dispatchEvent(new CustomEvent<ThemeChoice>(CHANGED, { detail: c }));
  });
}

/** The stored choice, kept in step with the settings page and other tabs. */
export function useThemeChoice(): ThemeChoice {
  const [choice, setChoice] = useState(readThemeChoice);
  useEffect(() => {
    const on = (e: Event) => setChoice((e as CustomEvent<ThemeChoice>).detail);
    window.addEventListener(CHANGED, on);
    return () => window.removeEventListener(CHANGED, on);
  }, []);
  return choice;
}

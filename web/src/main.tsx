import "@/lib/ttDefault"; // Trusted Types default policy: before any worker or service worker
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import { App } from "./App";
import { applyLook, readEffectsChoice, resolveLook } from "@/components/effects/season";
import { watchTheme } from "@/lib/theme";
// Desktop only: used inside the VITE_DESKTOP branch below, so the web build drops it.
import { appSettled, playIntro, wantIntro } from "@/desktop/intro";
import "@/styles/drop.css";
import "@/styles/mail.css";
import "@/styles/seasons.css";

// Light or dark: index.html set it before the first paint; this follows the
// system and other tabs from here on (lib/theme.ts).
watchTheme();

// Put the season on <html> before the first paint; SeasonProvider keeps it current.
applyLook(resolveLook(readEffectsChoice(), window.location.search));

// A route group's chunk failed to load, usually because a new version was
// deployed while this tab was open (the old hashed files are gone): reload
// once to get the new index.html. A second failure within a minute shows the
// error screen instead (app/lazy.tsx) rather than looping.
window.addEventListener("vite:preloadError", e => {
  try {
    const last = Number(sessionStorage.getItem("uplance-chunk-reload") || 0);
    if (Date.now() - last < 60_000) return;
    sessionStorage.setItem("uplance-chunk-reload", String(Date.now()));
  } catch { return; }
  e.preventDefault();
  window.location.reload();
});

// Web Push (internal/notify): the service worker only shows notifications,
// so it is registered only when push is turned on, never for every visitor
// (api/swPolicy.ts; the session provider tidies a left-over registration).

// The desktop app (VITE_DESKTOP build): the start animation (before the
// first render, so the page never flashes), native notifications, mailto: links.
if (import.meta.env.VITE_DESKTOP === "1") {
  if (wantIntro()) void playIntro(appSettled(document.getElementById("root")!));
  void import("@/desktop").then(m => m.startDesktop());
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </StrictMode>,
);

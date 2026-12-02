// The Trusted Types default policy (lib/tt.ts), imported first by main.tsx.
// It covers what goes to a script-URL sink as a plain string from code that
// cannot use a named policy: Vite's `new Worker(new URL(…, import.meta.url))`
// (crypto/kdf.ts, crypto/mailworker.ts) and serviceWorker.register("/sw.js").
// Only our own bundle's scripts pass: same origin, /assets/<name>.js or
// /sw.js, no query or fragment. HTML has no default: a plain string to an
// HTML sink is refused.

import { defaultPolicy } from "./tt";

const OWN = /^\/(?:assets\/[A-Za-z0-9_.-]+\.js|sw\.js)$/;

/** The absolute URL of one of our own scripts, or null for anything else. */
export function ownScriptURL(raw: string): string | null {
  try {
    const u = new URL(raw, document.baseURI);
    const own = u.origin === window.location.origin && OWN.test(u.pathname) && !u.search && !u.hash && !u.username && !u.password;
    return own ? u.href : null;
  } catch {
    return null;
  }
}

defaultPolicy(ownScriptURL);

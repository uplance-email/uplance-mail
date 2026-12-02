// Trusted Types. The server's CSP (internal/httpapi/spa.go) has
// require-trusted-types-for 'script': in browsers that enforce it, the DOM's
// injection sinks (innerHTML, srcdoc, DOMParser, execCommand("insertHTML"),
// script src, new Worker, serviceWorker.register) take only values a named
// policy made, and plain strings throw. Each policy belongs to the one module
// allowed to use it; the CSP's trusted-types list names exactly these:
//
//   uplance-quote   crypto/sanitize.ts         output of sanitizeQuoteHtml (the app's own document)
//   uplance-parse   crypto/sanitize.ts         DOMParser input: inert documents, nothing runs or loads
//   uplance-frame   features/mail/SandboxedFrame.tsx  srcdoc of its own sandboxed iframe (no scripts, own origin)
//   uplance-static  components/ui/Icon.tsx     the icon sprite, a build-time constant
//   uplance-script  features/auth/Turnstile.tsx  the Turnstile script, one fixed URL (development inline mode only)
//   default         lib/ttDefault.ts           script URLs of our own bundle (workers, /sw.js), nothing else
//   dompurify       DOMPurify's own, for its parsing inside the sanitizer
//
// Without Trusted Types (or in Node, web/scripts/mail-check.mjs) the values
// are the plain strings. No imports: sanitize.ts must run in Node.

/** HTML made by a policy (a TrustedHTML in browsers that have them). */
export interface SafeHTML { readonly __safeHTML: true }
/** A script URL made by a policy (a TrustedScriptURL). */
export interface SafeScriptURL { readonly __safeScriptURL: true }

type Rules = { createHTML?: (s: string) => string | null; createScriptURL?: (s: string) => string | null };
type Policy = { createHTML(s: string): unknown; createScriptURL(s: string): unknown };
type Factory = { createPolicy(name: string, rules: Rules): Policy };

function factory(): Factory | undefined {
  return (globalThis as { trustedTypes?: Factory }).trustedTypes;
}

/**
 * Creates the policy on first use (a policy name can be created only once
 * per page; a module calls this once, at module scope). If the browser
 * refuses the name (the CSP lacks it), the error is logged and the plain
 * string is used: the sink then refuses it, so only that feature fails.
 */
function lazy(name: string, rules: Rules): () => Policy | undefined {
  let p: Policy | undefined | null = null;
  return () => {
    if (p === null) {
      try {
        p = factory()?.createPolicy(name, rules);
      } catch (e) {
        console.error(`Trusted Types policy ${name}:`, e);
        p = undefined;
      }
    }
    return p;
  };
}

/** A policy that passes HTML through: the caller is the sanitizer or holds a constant. */
export function htmlPolicy(name: string): (html: string) => SafeHTML {
  const get = lazy(name, { createHTML: s => s });
  return html => (get()?.createHTML(html) ?? html) as SafeHTML;
}

/** A policy for script URLs: allow decides, anything else throws. */
export function scriptURLPolicy(name: string, allow: (url: string) => boolean): (url: string) => SafeScriptURL {
  const get = lazy(name, { createScriptURL: s => (allow(s) ? s : null) });
  return url => {
    if (!allow(url)) throw new TypeError("script URL not allowed");
    return (get()?.createScriptURL(url) ?? url) as SafeScriptURL;
  };
}

/** For the DOM's typings, which know no Trusted Types: the value as they want it. */
export function dom(v: SafeHTML | SafeScriptURL): string {
  return v as unknown as string;
}

/**
 * The default policy (lib/ttDefault.ts): script URLs only, nothing for HTML.
 * scriptURL returns the URL to load (resolved), or null to refuse.
 */
export function defaultPolicy(scriptURL: (url: string) => string | null): void {
  try {
    factory()?.createPolicy("default", { createScriptURL: scriptURL });
  } catch (e) {
    console.error("Trusted Types default policy:", e);
  }
}

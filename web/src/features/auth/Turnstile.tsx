// Cloudflare Turnstile on the sign-up page. Its script cannot be pinned
// (no subresource integrity), so in production it never runs in this
// document, which holds the password and the keys: the page frames the
// captcha origin (internal/accounts/captcha.go, frameUrl), which posts the
// token back. Messages count only from that frame and that origin.
// Development without a captcha origin loads the script inline (the server's
// CSP allows it only then).

import { useEffect, useRef } from "react";
import { dom, scriptURLPolicy } from "@/lib/tt";

type TurnstileApi = {
  render: (el: HTMLElement, opts: Record<string, unknown>) => string;
  reset: (id?: string) => void;
  remove: (id: string) => void;
};

declare global {
  interface Window { turnstile?: TurnstileApi }
}

const SCRIPT = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
/** Trusted Types (lib/tt.ts): this one URL and nothing else. */
const scriptURL = scriptURLPolicy("uplance-script", url => url === SCRIPT);
let loading: Promise<TurnstileApi> | null = null;

function loadTurnstile(): Promise<TurnstileApi> {
  if (window.turnstile) return Promise.resolve(window.turnstile);
  if (!loading) {
    loading = new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = dom(scriptURL(SCRIPT));
      s.async = true;
      s.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new Error("turnstile missing")));
      s.onerror = () => { loading = null; reject(new Error("turnstile failed to load")); };
      document.head.appendChild(s);
    });
  }
  return loading;
}

type Props = {
  siteKey: string;
  /** The captcha origin's page; without it Turnstile runs inline (development). */
  frameUrl?: string;
  lang?: "de" | "en";
  /** The form's Turnstile action; the server accepts a token only for its own form. */
  action: "signup" | "booking";
  onToken: (token: string) => void;
  resetKey?: number;
  onError?: () => void;
};

/**
 * Calls onToken with a fresh token, or "" when it expires or fails. Bump
 * resetKey to get a new token after a failed submit (tokens are single-use).
 */
export function Turnstile(p: Props) {
  return p.frameUrl ? <TurnstileFrame {...p} frameUrl={p.frameUrl} /> : <TurnstileInline {...p} />;
}

/** The origin of a captcha page URL, or null when it is not a separate http(s) origin. */
function captchaOrigin(frameUrl: string): string | null {
  try {
    const u = new URL(frameUrl);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (u.origin === window.location.origin) return null; // the whole point is another origin
    return u.origin;
  } catch {
    return null;
  }
}

function TurnstileFrame({ frameUrl, lang = "de", action, onToken, resetKey = 0, onError }: Props & { frameUrl: string }) {
  const frame = useRef<HTMLIFrameElement>(null);
  const cb = useRef(onToken);
  cb.current = onToken;
  const err = useRef(onError);
  err.current = onError;
  const origin = captchaOrigin(frameUrl);

  useEffect(() => {
    if (!origin) {
      err.current?.();
      return;
    }
    const onMessage = (e: MessageEvent) => {
      // Only our frame, only from the captcha origin.
      if (e.origin !== origin || !frame.current || e.source !== frame.current.contentWindow) return;
      const d: unknown = e.data;
      if (!d || typeof d !== "object" || (d as { type?: unknown }).type !== "uplance-captcha") return;
      const m = d as { token?: unknown; error?: unknown };
      if (m.error === true) err.current?.();
      if (typeof m.token === "string" && m.token.length <= 4096) cb.current(m.token);
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [origin]);

  useEffect(() => {
    if (resetKey && origin && frame.current?.contentWindow) {
      frame.current.contentWindow.postMessage({ type: "uplance-captcha-reset" }, origin);
      cb.current("");
    }
  }, [resetKey, origin]);

  if (!origin) return null;
  const src = new URL(frameUrl);
  src.searchParams.set("lang", lang);
  src.searchParams.set("theme", "dark");
  // Where the token goes (the public URL or the onion service): the captcha
  // page takes it only when it is one of the mail app's origins.
  src.searchParams.set("parent", window.location.origin);
  src.searchParams.set("action", action);
  return (
    <iframe
      ref={frame}
      src={src.toString()}
      title="Captcha"
      // Its own origin (allow-same-origin keeps the captcha origin, never ours);
      // popups for Cloudflare's privacy links.
      sandbox="allow-scripts allow-same-origin allow-popups"
      referrerPolicy="no-referrer"
      style={{ border: 0, width: 300, maxWidth: "100%", height: 70, display: "block" }}
    />
  );
}

function TurnstileInline({ siteKey, action, onToken, resetKey = 0, onError }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const id = useRef<string | null>(null);
  const cb = useRef(onToken);
  cb.current = onToken;

  useEffect(() => {
    let gone = false;
    loadTurnstile()
      .then(t => {
        if (gone || !box.current) return;
        id.current = t.render(box.current, {
          sitekey: siteKey,
          action,
          theme: "dark",
          callback: (tok: string) => cb.current(tok),
          "expired-callback": () => cb.current(""),
          "error-callback": () => cb.current(""),
        });
      })
      .catch(() => onError?.());
    return () => {
      gone = true;
      if (id.current && window.turnstile) window.turnstile.remove(id.current);
      id.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [siteKey]);

  useEffect(() => {
    if (resetKey && id.current && window.turnstile) {
      window.turnstile.reset(id.current);
      cb.current("");
    }
  }, [resetKey]);

  return <div ref={box} style={{ minHeight: 65 }} />;
}

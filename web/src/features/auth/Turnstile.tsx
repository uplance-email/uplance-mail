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

/**
 * Cloudflare Turnstile. Calls onToken with a fresh token, or "" when it
 * expires or fails. Bump resetKey to get a new token after a failed submit
 * (tokens are single-use).
 */
export function Turnstile({ siteKey, onToken, resetKey = 0, onError }: {
  siteKey: string; onToken: (token: string) => void; resetKey?: number; onError?: () => void;
}) {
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

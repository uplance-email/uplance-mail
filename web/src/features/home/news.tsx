import { useEffect, useState } from "react";
import { Link } from "react-router";
import { Icon } from "@/components/ui";
import { useT } from "./i18n";

/**
 * "Neuigkeiten": the latest homepage posts (internal/news, GET
 * /api/public/news; written on /admin/news). Plain text, rendered as text;
 * hidden while loading, on error and when there are none.
 */
export type NewsPost = { id: number; title: string; body: string; link: string; publishedAt: string; updatedAt: string };

const TIMEOUT_MS = 4000;

/** GET a public JSON document without credentials; null until it arrives or on failure. */
export function usePublicJSON<T>(path: string, valid: (x: unknown) => x is T, refreshMs = 0): T | null | "error" {
  const [v, setV] = useState<T | null | "error">(null);
  useEffect(() => {
    let cancelled = false;
    let ctl: AbortController | null = null;
    const load = () => {
      ctl?.abort();
      const c = new AbortController();
      ctl = c;
      const timer = window.setTimeout(() => c.abort(), TIMEOUT_MS);
      fetch(path, { credentials: "omit", headers: { Accept: "application/json" }, signal: c.signal })
        .then(r => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
        .then((x: unknown) => { if (!cancelled) setV(valid(x) ? x : "error"); })
        .catch(() => { if (!cancelled) setV(old => (old && old !== "error" ? old : "error")); })
        .finally(() => window.clearTimeout(timer));
    };
    load();
    const iv = refreshMs ? window.setInterval(load, refreshMs) : 0;
    return () => { cancelled = true; ctl?.abort(); if (iv) window.clearInterval(iv); };
  }, [path]); // eslint-disable-line react-hooks/exhaustive-deps
  return v;
}

const validNews = (x: unknown): x is { posts: NewsPost[] } =>
  !!x && Array.isArray((x as { posts?: unknown }).posts)
  && (x as { posts: NewsPost[] }).posts.every(p => typeof p?.body === "string" && typeof p.title === "string" && typeof p.publishedAt === "string");

/** The server allows https only; this keeps anything else off the page regardless. */
function safeHref(url: string): string | undefined {
  try { return new URL(url).protocol === "https:" ? url : undefined; } catch { return undefined; }
}

function hostOf(url: string) {
  try { return new URL(url).host; } catch { return url; }
}

export function NewsSection() {
  const t = useT();
  const data = usePublicJSON("/api/public/news", validNews);
  if (!data || data === "error" || data.posts.length === 0) return null;
  return (
    <section className="home-section home-news" aria-labelledby="home-news-title">
      <h2 className="home-h2" id="home-news-title">{t("news.title")}</h2>
      <ol className="home-news-list">
        {data.posts.slice(0, 5).map(p => {
          const href = p.link ? safeHref(p.link) : undefined;
          return (
            <li key={p.id} className="home-card home-news-item">
              <time dateTime={p.publishedAt}>{t.date(p.publishedAt, "date")}</time>
              {p.title && <h3 lang="en">{p.title}</h3>}
              <p lang="en">{p.body}</p>
              {href && (
                <a className="home-news-link" href={href} target="_blank" rel="noopener noreferrer">
                  {hostOf(href)}<Icon name="external" />
                </a>
              )}
            </li>
          );
        })}
      </ol>
      <p className="home-news-foot">
        <a href="/news.atom" type="application/atom+xml">{t("news.feed")}</a>
        <Link to="/status">{t("news.status")}</Link>
      </p>
    </section>
  );
}

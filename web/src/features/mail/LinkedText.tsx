// Plain text with its web addresses as links (text/plain mail, the simplified
// view, the password-protected message page). Built as React elements, never
// as HTML: the text stays text, only http(s) URLs that parse become <a>.

import { Fragment, type ReactNode } from "react";
import { linkLabel, stripBidiOverrides } from "./linklabel";

const URL_RE = /\bhttps?:\/\/[^\s<>"'`]+/gi;
/** Links per text; past this the rest stays plain (a huge mail stays cheap to render). */
const MAX_LINKS = 500;
const MAX_URL = 4096;

/** The URL as it may be linked: http or https, and it parses; else undefined. */
export function safeHref(url: string): string | undefined {
  if (url.length > MAX_URL) return undefined;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : undefined;
  } catch {
    return undefined;
  }
}

const CLOSE: Record<string, string> = { ")": "(", "]": "[", "}": "{" };

/**
 * Cuts what ends a sentence off a matched URL: trailing . , ; : ! ? and quotes,
 * and a closing bracket that has no opening one inside the URL
 * ("(see https://x.example/a)" links https://x.example/a, while
 * https://en.wikipedia.org/wiki/A_(b) keeps its ")").
 */
export function trimUrl(raw: string): string {
  let url = raw;
  for (;;) {
    const last = url.at(-1) ?? "";
    if (/[.,;:!?'"*]/.test(last)) { url = url.slice(0, -1); continue; }
    const open = CLOSE[last];
    if (open) {
      const opens = url.split(open).length - 1;
      const closes = url.split(last).length - 1;
      if (closes > opens) { url = url.slice(0, -1); continue; }
    }
    return url;
  }
}

/**
 * text with each http(s) URL as a link that opens in a new tab without a
 * referrer, and without bidi overrides (linklabel.ts).
 */
export function LinkedText({ text: raw }: { text: string }) {
  const text = stripBidiOverrides(raw);
  const out: ReactNode[] = [];
  let at = 0;
  let links = 0;
  for (const m of text.matchAll(URL_RE)) {
    if (links >= MAX_LINKS) break;
    const start = m.index;
    if (m[0].length > MAX_URL) continue; // never linked (safeHref), and trimUrl would take long
    const url = trimUrl(m[0]);
    const href = safeHref(url);
    if (!href) continue;
    if (start > at) out.push(text.slice(at, start));
    out.push(<a key={start} href={href} target="_blank" rel="noopener noreferrer">{linkLabel(url, href)}</a>);
    at = start + url.length;
    links++;
  }
  if (at === 0) return <>{text}</>;
  if (at < text.length) out.push(text.slice(at));
  return <>{out.map((x, i) => (typeof x === "string" ? <Fragment key={`t${i}`}>{x}</Fragment> : x))}</>;
}

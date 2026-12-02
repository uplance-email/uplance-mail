// Compose prefill from the URL: /mail/inbox?compose=1&to=<addr>&cc=<addr>&subject=<text>
// (the contacts page's "Mail senden", links from elsewhere in the app).
// Every value is checked: only plain addresses (no names, no header
// characters), at most 20 per field, and a one-line subject of at most 500
// characters. Anything else is dropped. Pure (scripts/mail-check.mjs).

import type { Address } from "./types";

export type Prefill = { to: Address[]; cc: Address[]; subject: string };

const MAX_ADDRESSES = 20;
const MAX_SUBJECT = 500;
/** Control characters and line or paragraph separators: a subject stays one line. */
const CONTROL = new RegExp("[\u0000-\u001f\u007f\u2028\u2029]+", "g");
const EMAIL = /^[^\s@<>()",;:\\[\]]+@[^\s@<>()",;:\\[\]]+\.[^\s@<>()",;:\\[\]]+$/;

/** A plain address as typed (a mailto: prefix is dropped); null when it is not one. */
export function cleanAddress(raw: string): string | null {
  let s = raw.trim();
  if (/^mailto:/i.test(s)) s = s.slice(7);
  if (s.length > 254 || !EMAIL.test(s)) return null;
  return s;
}

function addresses(values: string[], skip: Set<string>): Address[] {
  const out: Address[] = [];
  for (const v of values) {
    for (const part of v.split(/[,;]/)) {
      const a = cleanAddress(part);
      if (!a || skip.has(a.toLowerCase()) || out.length >= MAX_ADDRESSES) continue;
      skip.add(a.toLowerCase());
      out.push({ email: a });
    }
  }
  return out;
}

/** The prefill of a compose URL. */
export function parsePrefill(sp: URLSearchParams): Prefill {
  const seen = new Set<string>();
  const to = addresses(sp.getAll("to"), seen);
  const cc = addresses(sp.getAll("cc"), seen);
  const subject = (sp.get("subject") ?? "").replace(CONTROL, " ").trim().slice(0, MAX_SUBJECT);
  return { to, cc, subject };
}

/** The URL that opens compose with these values. */
export function composeHref(p: { to?: string; cc?: string; subject?: string } = {}): string {
  const q = new URLSearchParams({ compose: "1" });
  if (p.to) q.set("to", p.to);
  if (p.cc) q.set("cc", p.cc);
  if (p.subject) q.set("subject", p.subject);
  return `/mail/inbox?${q.toString()}`;
}

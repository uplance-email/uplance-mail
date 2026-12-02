import type { IconName } from "@/components/ui";
import { parseInert } from "@/crypto/sanitize";
import { t } from "@/i18n";
import { fitCss } from "./fitwidth";
import { t as tm } from "./i18n";
import { stripBidiOverrides } from "./linklabel";
import type { Address, ListItem, Mailbox, Message, MessageDetail } from "./types";

export type Role = Exclude<Mailbox["specialUse"], "">;

export const ROLES: readonly Role[] = ["inbox", "drafts", "sent", "archive", "junk", "trash"];

export function isRole(s: string): s is Role {
  return (ROLES as readonly string[]).includes(s);
}

/** A special folder's name in the user's language (common.ts folder.*). */
export function roleLabel(r: Role): string {
  return t(`folder.${r}`);
}

const ROLE_ICON: Record<Role, IconName> = {
  inbox: "inbox", drafts: "file", sent: "send", archive: "archive", junk: "alert-octagon", trash: "trash",
};

export function mailboxLabel(m: Mailbox): string {
  if (m.role === "snoozed") return tm("snooze.folder");
  return m.specialUse ? roleLabel(m.specialUse) : m.name;
}

export function mailboxIcon(m: Mailbox): IconName {
  if (m.role === "snoozed") return "moon";
  return m.specialUse ? ROLE_ICON[m.specialUse] : "folder";
}

/** The URL segment of a mailbox: its role ("snoozed" too), or its id. */
export function mailboxKey(m: Mailbox): string {
  return m.specialUse || m.role || String(m.id);
}

export function findMailbox(list: Mailbox[], key: string): Mailbox | undefined {
  return list.find(m => m.specialUse === key || m.role === key || String(m.id) === key);
}

/** A's display name, or its address; without bidi overrides (linklabel.ts), as everything below. */
export function addressName(a?: Address): string {
  if (!a) return "";
  return stripBidiOverrides(a.name ?? "").trim() || stripBidiOverrides(a.email || "");
}

export function formatAddress(a: Address): string {
  const name = stripBidiOverrides(a.name ?? "").trim();
  const email = stripBidiOverrides(a.email);
  return name ? `${name} <${email}>` : email;
}

export function addressList(list: Address[]): string {
  return list.map(formatAddress).join(", ");
}

/** Who to show in a list row: the sender, or the recipients in Sent and Drafts. */
export function listParty(m: Message, role?: string): string {
  if (role === "sent" || role === "drafts") {
    const to = m.to.map(addressName).filter(Boolean).join(", ");
    return to ? t("mail.toNames", { names: to }) : t("mail.noRecipients");
  }
  return addressName(m.from[0]) || t("mail.unknownSender");
}

/**
 * Who is in a conversation, for the list: the participants' first names
 * (Gmail style, "Bob, Dave, Carol"); a lone sender keeps the full name.
 * Sent and Drafts show the recipients, as for single messages.
 */
export function threadParty(t: ListItem, role?: string): string {
  const ps = t.participants ?? [];
  if (role === "sent" || role === "drafts" || ps.length <= 1) return listParty(t, role);
  const names = ps.map(a => stripBidiOverrides(a.name ? a.name.split(/\s+/)[0] : a.email.split("@")[0]));
  return names.length > 3 ? `${names.slice(0, 2).join(", ")} … ${names[names.length - 1]}` : names.join(", ");
}

/** Short time for list rows, in the user's language: 14:05 today, 5. März this year, 5. März 2024 before. */
export function shortDate(iso: string): string {
  const d = new Date(iso);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) return t.date(d, "time");
  if (d.getFullYear() === now.getFullYear()) return t.date(d, "day");
  return t.date(d, "date");
}

/** Weekday, date and time, in the user's language. */
export function longDate(iso: string): string {
  return t.date(iso, "long");
}

/** 1,5 MB in the user's language. */
export function formatSize(n: number): string {
  return t.bytes(n);
}

export function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/** Plain text to simple HTML (paragraph breaks kept). */
export function textToHtml(text: string): string {
  return escapeHtml(text).replace(/\r?\n/g, "<br>");
}

/** HTML to plain text, through an inert document (nothing loads, nothing runs). */
export function htmlToText(html: string): string {
  const doc = parseInert(html);
  doc.querySelectorAll("br").forEach(br => br.replaceWith("\n"));
  doc.querySelectorAll("p, div, li, blockquote, h1, h2, h3, tr").forEach(el => el.append("\n"));
  return (doc.body.textContent ?? "").replace(/\n{3,}/g, "\n\n").trim();
}

/** The body of a message as HTML for quoting (sanitized by the server, or escaped text). */
export function bodyHtml(d: MessageDetail): string {
  if (d.html) return d.html;
  return textToHtml(d.text);
}

export function prefixSubject(prefix: "Re" | "Fwd", subject: string): string {
  const s = subject.trim();
  const re = prefix === "Re" ? /^re:/i : /^(fwd?|fw):/i;
  return re.test(s) ? s : `${prefix}: ${s}`;
}

export const isEmail = (s: string) => /^[^\s@<>()",;]+@[^\s@<>()",;]+\.[^\s@<>()",;]+$/.test(s);

/** Parses "Name <a@b>", "a@b" into an address (email may be invalid: the chip shows it red). */
export function parseAddress(raw: string): Address | null {
  const s = raw.trim().replace(/[,;]+$/, "");
  if (!s) return null;
  const m = /^(.*)<([^>]+)>$/.exec(s);
  if (m) return { name: m[1].trim().replace(/^"|"$/g, ""), email: m[2].trim() };
  return { email: s };
}

/**
 * Wraps the sanitized message HTML into a document for the sandboxed iframe.
 * Its own CSP (on top of the page's) allows images from data: only: the
 * frame never requests anything, not even from our own origin (the image
 * proxy, docs/E2EE.md stage D). Held-back remote images show as placeholders.
 * A mail wider than the frame is zoomed out to fit (fitwidth.ts).
 */
export function frameDocument(html: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'"><base target="_blank">
<style>
  html { color-scheme: light; }
  body { margin: 0; padding: 16px; font: 14px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #1b1b20; background: #fff; overflow-wrap: anywhere; }
  img { max-width: 100%; height: auto; }
  img[data-remote] { display: inline-block; min-width: 24px; min-height: 24px; background: #f1f1f4; border: 1px dashed #c8c8d0; }
  table { max-width: 100%; }
  blockquote { margin: 0.5em 0; padding-left: 0.8em; border-left: 2px solid #d4d4da; color: #3c3c44; }
  pre { white-space: pre-wrap; }
  a { color: #2457c5; }
${fitCss(html)}
</style></head><body>${html}</body></html>`;
}

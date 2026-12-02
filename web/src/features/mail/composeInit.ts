// How each compose window starts: new mail, reply / reply all / forward of
// a message, or an existing draft.

import { roughText, SANITIZE_BUDGET_MS, sanitizeQuoteHtml, SanitizeTimeout, SIG_SLOT } from "@/crypto/sanitize";
import type { AttItem, ComposeInit } from "./Compose";
import type { Address, MessageDetail } from "./types";
import type { FromHints } from "./fromIdentity";
import { t } from "./i18n";
import type { ReplyMode } from "./Reader";
import { addressList, bodyHtml, escapeHtml, longDate, prefixSubject, textToHtml } from "./util";

let nextKey = 1;

/** The signature slot: Compose fills it with the chosen identity's signature. */
const SIG = `<div class="${SIG_SLOT}"></div>`;

/**
 * A message's body for quoting in the editor, which is part of the app's own
 * document: the strict profile (no <style>, no classes, plain inline
 * styles), so a message cannot restyle the app or make it send requests.
 * HTML whose sanitizing runs past SANITIZE_BUDGET_MS (crafted to be slow)
 * is quoted as its plain text instead.
 */
function quoted(d: MessageDetail): string {
  const html = bodyHtml(d);
  try {
    return sanitizeQuoteHtml(html, { budgetMs: SANITIZE_BUDGET_MS });
  } catch (e) {
    if (e instanceof SanitizeTimeout) return textToHtml(d.text || roughText(html));
    throw e;
  }
}

export function newCompose(to: Address[] = [], more: { cc?: Address[]; subject?: string; link?: string } = {}): ComposeInit {
  const body = { to, html: `<p><br></p>${SIG}`, ...(more.cc?.length ? { cc: more.cc } : {}), ...(more.subject ? { subject: more.subject } : {}) };
  return { key: nextKey++, title: t("compose.new"), body, attachments: [], focus: to.length ? "body" : "to", ...(more.link ? { link: more.link } : {}) };
}

/**
 * The files of a message for a new one: parts the server can copy by
 * reference, or, for a message decrypted here, its bytes, which Compose
 * uploads when the tab holds no keyring (the server cannot read the sealed
 * original); with one they stay in the browser until a send needs them.
 */
function carriedFiles(d: MessageDetail): AttItem[] {
  return d.attachments.filter(a => !(d.client && a.inline)).map(a => {
    const base = { key: `${d.id}:${a.id}`, name: a.filename || a.contentType, size: a.size };
    // No progress here: with a keyring the file stays in the browser (an
    // upload state would block sending for good); Compose starts the upload
    // otherwise.
    return a.blob ? { ...base, file: a.blob } : { ...base, ref: { messageId: d.id, partId: a.id } };
  });
}

function uniq(list: Address[], skip: Set<string>): Address[] {
  const out: Address[] = [];
  for (const a of list) {
    const k = a.email.toLowerCase();
    if (!a.email || skip.has(k)) continue;
    skip.add(k);
    out.push(a);
  }
  return out;
}

/**
 * Where a message reached the user, for the From of a reply or forward
 * (fromIdentity.ts): the envelope recipient the server delivered it to,
 * which decides when known; for the user's own mail the server flags (its
 * fromAliasState: from an alias, or "gone" when the From is no current
 * identity, e.g. an alias since deleted), that From, which a lost or gone
 * one leaves without a preselected sender; otherwise its own From when the
 * user wrote it, then To, then Cc.
 */
function fromHints(d: MessageDetail): FromHints {
  // "" when the flagged message has no From at all: still no sender preselected.
  const sent = !d.deliveredTo && d.fromAliasState ? d.from[0]?.email ?? "" : undefined;
  return {
    ...(d.deliveredTo ? { deliveredTo: d.deliveredTo } : {}),
    ...(d.deliveredTo && d.deliveredToAlias ? { deliveredToAlias: true, aliasState: d.deliveredToAliasState } : {}),
    ...(sent !== undefined ? { sentAlias: sent, aliasState: d.fromAliasState } : {}),
    headers: [...d.from, ...d.to, ...d.cc].map(a => a.email).filter(Boolean),
  };
}

/**
 * Reply, reply all or forward. me: the user's own addresses, left out of
 * reply all. The From is the identity the message reached (fromHints), so a
 * message received on a hide-my-email alias is answered from the alias.
 */
export function replyCompose(mode: ReplyMode, d: MessageDetail, me: string[]): ComposeInit {
  const when = longDate(d.sentAt ?? d.date);
  const who = d.from[0] ? (d.from[0].name ? `${d.from[0].name} <${d.from[0].email}>` : d.from[0].email) : t("quote.someone");
  if (mode === "forward") {
    const head = [
      t("quote.forwarded"),
      t("header.from", { value: addressList(d.from) }),
      t("header.date", { value: when }),
      t("header.subject", { value: d.subject }),
      t("header.to", { value: addressList(d.to) }),
      ...(d.cc.length ? [t("header.cc", { value: addressList(d.cc) })] : []),
    ].map(escapeHtml).join("<br>");
    return {
      key: nextKey++,
      title: t("msg.forward"),
      body: {
        subject: prefixSubject("Fwd", d.subject),
        html: `<p><br></p>${SIG}<p>${head}</p>${quoted(d)}`,
        forwardOfId: d.id,
        references: [...d.references, d.messageId].filter(Boolean),
      },
      attachments: carriedFiles(d),
      focus: "to",
      fromHints: fromHints(d),
    };
  }
  const mine = new Set(me.map(e => e.toLowerCase()));
  const sender = d.replyTo.length ? d.replyTo : d.from;
  const fromMe = d.from.some(a => mine.has(a.email.toLowerCase()));
  let to: Address[];
  let cc: Address[] = [];
  if (fromMe) {
    // Replying to our own message: write to its recipients again.
    to = uniq(d.to, new Set());
    if (mode === "replyAll") cc = uniq(d.cc, new Set(to.map(a => a.email.toLowerCase())));
  } else {
    const skip = new Set(mine);
    to = uniq(mode === "replyAll" ? [...sender, ...d.to] : sender, skip);
    if (mode === "replyAll") cc = uniq(d.cc, skip);
  }
  return {
    key: nextKey++,
    title: mode === "replyAll" ? t("msg.replyAll") : t("msg.reply"),
    body: {
      to, cc,
      subject: prefixSubject("Re", d.subject),
      html: `<p><br></p>${SIG}<p>${escapeHtml(t("quote.wrote", { date: when, who }))}</p><blockquote>${quoted(d)}</blockquote>`,
      inReplyTo: d.messageId,
      references: [...d.references, d.messageId].filter(Boolean),
      replyToId: d.id,
    },
    attachments: [],
    focus: "body",
    fromHints: fromHints(d),
  };
}

/** Continues a saved draft. */
export function draftCompose(d: MessageDetail): ComposeInit {
  return {
    key: nextKey++,
    title: d.subject || t("compose.draft"),
    body: {
      from: d.from[0]?.email ?? "",
      to: d.to, cc: d.cc, bcc: d.bcc,
      subject: d.subject,
      // The user's own draft: its signature slot stays.
      html: sanitizeQuoteHtml(bodyHtml(d), { sigSlot: true }),
      inReplyTo: d.inReplyTo,
      references: d.references.filter(r => r !== d.inReplyTo),
      draftId: d.id,
      // Sealed here: inside the draft; a plain one: kept by the server.
      replyToId: d.client?.ref.replyToId ?? d.replyToId,
      forwardOfId: d.client?.ref.forwardOfId ?? d.forwardOfId,
    },
    attachments: carriedFiles(d),
    focus: d.to.length ? "body" : "to",
  };
}


// Signatures in compose: the identity's rich (sanitized) HTML goes into the
// .mc-sig slot of the editor; the plain-text side of the message uses the
// identity's own text version there, so a rich signature reads well in
// plain-text mail and replies too. "-- " (with the space) is the usual
// signature separator mail clients recognise.

import { parseInert, trustedQuoteHtml } from "@/crypto/sanitize";
import type { SafeHTML } from "@/lib/tt";
import type { Identity } from "./types";
import { htmlToText, textToHtml } from "./util";

export const SIG_SEPARATOR = "-- ";
const MARK = "⁣SIG⁣"; // invisible separator: never typed by hand

/** The text version of an identity's signature ("" = none). */
export function signatureText(id?: Identity): string {
  if (!id) return "";
  return (id.signatureText || (id.signatureHtml ? htmlToText(id.signatureHtml) : "")).trim();
}

/**
 * What the editor's signature slot holds for an identity: the HTML through
 * the strict profile, since the editor is part of the app's own document
 * (trusted for innerHTML: lib/tt.ts).
 */
export function signatureSlotHtml(id?: Identity): SafeHTML {
  const sig = !id ? "" : id.signatureHtml ? id.signatureHtml : id.signatureText ? textToHtml(id.signatureText) : "";
  return trustedQuoteHtml(sig ? `<br>${SIG_SEPARATOR}<br>${sig}` : "");
}

/** The signature block of a plain-text message. */
export function signatureTextBlock(id?: Identity): string {
  const t = signatureText(id);
  return t ? `\n${SIG_SEPARATOR}\n${t}` : "";
}

/**
 * Plain text of the compose HTML: like htmlToText, but the signature slot
 * becomes the identity's text version instead of a flattening of its HTML.
 */
export function composeText(html: string, id?: Identity): string {
  const doc = parseInert(html);
  const slot = doc.querySelector(".mc-sig");
  if (!slot) return htmlToText(html);
  const block = slot.innerHTML.trim() ? signatureTextBlock(id) : "";
  slot.replaceWith(doc.createTextNode(MARK));
  const text = htmlToText(doc.body.innerHTML);
  return text.replace(MARK, block ? `${block}\n` : "").replace(/\n{3,}/g, "\n\n").trim();
}

/** Swaps the signature block of a plain-text body when the identity changes. */
export function swapTextSignature(text: string, from?: Identity, to?: Identity): string {
  const old = signatureTextBlock(from);
  const next = signatureTextBlock(to);
  if (old && text.includes(old)) return text.replace(old, next);
  return text;
}

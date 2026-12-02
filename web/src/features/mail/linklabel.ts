// What the reader shows of sender-chosen names: link texts (LinkedText.tsx),
// attachment names (Reader.tsx), and plain text, subjects, previews and
// display names (stripBidiOverrides). No imports, so
// web/scripts/mail-check.mjs can run it in Node.

/** Bidi controls (U+061C, U+200E/F, U+202A–202E, U+2066–2069): they can reorder what a name or a link shows. */
const BIDI = /\p{Bidi_Control}/gu;

/** s without bidi controls (for a sender's link text or file name). */
export function stripBidi(s: string): string {
  return s.replace(BIDI, "");
}

/**
 * Embeddings, overrides and isolates (U+202A–202E, U+2066–2069): they make a
 * run show reversed or moved ("pay" U+202E "gnp.evil" shows as "paylive.png"). The
 * marks LRM, RLM and ALM stay: they reorder nothing on their own, and
 * right-to-left text (Arabic, Hebrew) needs no control to show correctly.
 */
const OVERRIDES = /[‪-‮⁦-⁩]/g;

/** s without bidi embeddings, overrides and isolates (for plain text, subjects, previews, names). */
export function stripBidiOverrides(s: string): string {
  return s.replace(OVERRIDES, "");
}

/**
 * The text a link shows: url without bidi controls and, when the host it
 * shows is not the one the browser goes to (a look-alike Unicode host whose
 * href is punycode, a user name before "@", percent escapes …), that host
 * after it in brackets.
 */
export function linkLabel(url: string, href: string): string {
  const label = stripBidi(url);
  const host = new URL(href).hostname;
  const authority = label.replace(/^[a-z]+:\/\//i, "").split(/[/?#\\]/)[0].replace(/:\d*$/, "").toLowerCase();
  return authority === host ? label : `${label} (${host})`;
}

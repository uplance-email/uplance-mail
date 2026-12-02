// Messages the browser decrypts and builds itself (docs/E2EE.md, stage B):
// read a stored blob, decrypt and parse it, render it with the strict
// sanitizer; train the spam filter on request; save drafts sealed to the
// user's own key.

import { armor, enums } from "openpgp";
import PostalMime, { type Address as PmAddress, type Email } from "postal-mime";
import { buildMimeBytes, newMessageId, type MimeAttachment } from "@/crypto/mime";
import { isApiError } from "@/api";
import { decryptBytes, encryptMeta, encryptToSelf, isLocked, toBase64, unlockedKeys } from "@/crypto/pgp";
import { openInlinePgp, OpenRefusedError, openSecureMime, type OpenOptions, type OpenRefusal, type Security } from "@/crypto/pgpmime";
import { keyTrust, signerKeys } from "./keylookup";
import { roughText, SANITIZE_BUDGET_MS, sanitizeMailHtml, SanitizeTimeout } from "@/crypto/sanitize";
import { fetchStored, mailApi } from "./api";
import { rememberMeta } from "./sealed";
import type { Address, Attachment, ClientMessage, ComposeBody, Mailbox, Message, MessageDetail } from "./types";
import { blobType } from "./attachtype";
import { htmlToText } from "./util";

/** The plaintext of a message: the stored bytes, decrypted when sealed. ask: may ask to unlock. */
export async function readPlain(id: number, signal?: AbortSignal, ask = true): Promise<Uint8Array> {
  const { data, sealed } = await fetchStored(id, signal);
  return sealed ? decryptBytes(data, ask) : data;
}

const SAFE_IMAGE = /^image\/(png|gif|jpe?g|webp)$/i;

function addresses(list?: PmAddress[]): Address[] {
  const out: Address[] = [];
  for (const a of list ?? []) {
    if (a.group) for (const g of a.group) out.push({ name: g.name || undefined, email: g.address });
    else if (a.address) out.push({ name: a.name || undefined, email: a.address });
  }
  return out;
}

const msgIds = (s?: string) => (s ?? "").match(/<[^<>\s]+>/g)?.map(x => x.slice(1, -1)) ?? (s?.trim() ? [s.trim()] : []);

function bytesOf(content: ArrayBuffer | Uint8Array | string): Uint8Array {
  if (typeof content === "string") return new TextEncoder().encode(content);
  return content instanceof Uint8Array ? content : new Uint8Array(content);
}

/** X-Uplance-Ref of a sealed draft: the message it answers or forwards (reply=…; forward=…). */
function draftRef(email: Email): ClientMessage["ref"] {
  const v = email.headers.find(h => h.key === "x-uplance-ref")?.value ?? "";
  const num = (k: string) => Number(new RegExp(`${k}=(\\d+)`).exec(v)?.[1] ?? 0) || undefined;
  return { replyToId: num("reply"), forwardOfId: num("forward") };
}

/** The keys for opening end-to-end mail; asks to unlock only for encrypted content. */
async function openOptions(): Promise<OpenOptions> {
  let keys: OpenOptions["decryptionKeys"] = [];
  try {
    keys = await unlockedKeys(false);
  } catch {
    // no keyring: signed mail still verifies; encrypted mail asks below
  }
  return { decryptionKeys: keys, keysFor: signerKeys };
}

const isEncryptedMime = (raw: Uint8Array) =>
  /^content-type:\s*multipart\/encrypted/im.test(new TextDecoder("latin1").decode(raw.subarray(0, 16384)).split(/\r?\n\r?\n/)[0].replace(/\r?\n[ \t]+/g, " "));

/**
 * Opens end-to-end content (docs/E2EE.md, stage C): PGP/MIME encrypted or
 * signed, the inner protected headers applied. Throws when it does not
 * decrypt. Plain mail comes back unchanged without a state.
 */
async function openE2E(raw: Uint8Array): Promise<{ shown: Uint8Array; security?: Security; headersSigned?: boolean }> {
  const o = await openOptions();
  if (!o.decryptionKeys.length && isEncryptedMime(raw)) o.decryptionKeys = await unlockedKeys(true);
  const opened = await openSecureMime(raw, o);
  return opened ? { shown: opened.raw, security: opened.security, headersSigned: opened.headersSigned } : { shown: raw };
}

/**
 * Why the reader could not open a message: locked (no keyring), keys (not
 * with these keys, or tampered with), insecure (no integrity protection),
 * tooLarge (decrypts to more than the message limit). null: not a crypto
 * failure (network, server), shown as an ordinary error.
 */
export type ReadFailure = "locked" | OpenRefusal;

export function readFailure(e: unknown): ReadFailure | null {
  if (isLocked(e)) return "locked";
  if (e instanceof OpenRefusedError) return e.reason;
  if (isApiError(e) || (e instanceof DOMException && e.name === "AbortError")) return null;
  return "keys";
}

/**
 * postal-mime refused the structure (nested deeper than it allows, or
 * malformed): the message's own header block is parsed alone, and the body
 * becomes the decoded source, so it can still be read.
 */
async function parseHeadersOnly(shown: Uint8Array): Promise<Email> {
  const text = new TextDecoder("latin1").decode(shown.subarray(0, 262144));
  const end = /\r?\n\r?\n/.exec(text);
  const head = (end ? text.slice(0, end.index) : text).split(/\r?\n(?![ \t])/)
    .filter(l => !/^(content-type|content-transfer-encoding|mime-version)\s*:/i.test(l)).join("\r\n");
  let email: Email;
  try {
    email = await PostalMime.parse(head + "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n", { attachmentEncoding: "arraybuffer" });
  } catch {
    email = { headers: [], attachments: [] } as unknown as Email;
  }
  return { ...email, html: undefined, attachments: [], text: sourceText(shown).text };
}

/** Text for a preview, from the start of a (maybe huge) body only. */
const previewOf = (text: string, html: string) =>
  (text.slice(0, 20000) || htmlToText(html.slice(0, 100000))).replace(/\s+/g, " ").trim().slice(0, 200);

/** Parses decrypted bytes into a detail the reader and compose understand. */
export async function parsePlain(base: Message, raw: Uint8Array): Promise<MessageDetail> {
  const { shown, security: mimeSecurity, headersSigned: mimeHeadersSigned } = await openE2E(raw);
  let security = mimeSecurity;
  let parseFailed = false;
  const email = await PostalMime.parse(shown, { attachmentEncoding: "arraybuffer" }).catch(() => {
    parseFailed = true;
    return parseHeadersOnly(shown);
  });
  if (!security && email.text && /-----BEGIN PGP (MESSAGE|SIGNED MESSAGE)-----/.test(email.text)) {
    // Inline PGP in the text (older clients). Only the protected block is
    // shown: the HTML version is dropped (it is not covered), and anything
    // else beside the block makes the state partial, never verified as a whole.
    const other = !!email.html || email.attachments.length > 0;
    const inline = await openInlinePgp(email.text, email.from?.address ?? "", await openOptions(), other).catch(() => null);
    if (inline) {
      email.text = inline.text;
      email.html = undefined;
      security = inline.security;
    }
  }
  if (security?.signature === "verified" && security.signer) {
    // Green only for a key this browser vouches for (pre-audit M1): the
    // user's own, or a pin the user signed; else first contact.
    const who = security.signerAddress ?? email.from?.address ?? "";
    security = { ...security, signerTrust: await keyTrust(who, security.signer).catch(() => "unconfirmed" as const) };
  }
  const cid = new Map<string, string>();
  const html = email.html ?? "";
  const lowerHtml = html.toLowerCase();
  const attachments: Attachment[] = [];
  email.attachments.forEach((a, i) => {
    const data = bytesOf(a.content);
    const type = (a.mimeType || "application/octet-stream").toLowerCase();
    const id = a.contentId?.replace(/^<|>$/g, "").trim().toLowerCase() || undefined;
    // data: URLs, not blob: URLs: the sandboxed frame has an opaque origin
    // and cannot load the page's blob: URLs.
    if (id && SAFE_IMAGE.test(type)) cid.set(id, `data:${type};base64,${toBase64(data)}`);
    const shown = !!id && cid.has(id) && lowerHtml.includes(`cid:${id}`);
    attachments.push({
      id: String(i + 1), contentType: type, filename: a.filename ?? undefined, contentId: id,
      disposition: a.disposition ?? undefined, inline: shown, size: data.length,
      // Never the sender's type for anything a browser would render.
      blob: new Blob([data as BlobPart], { type: blobType(type) }),
    });
  });
  const text = email.text ?? "";
  const subject = email.subject ?? "";
  const d: MessageDetail = {
    ...base,
    subject,
    preview: base.preview || previewOf(text, html),
    locked: false,
    from: addresses(email.from ? [email.from] : []),
    to: addresses(email.to),
    cc: addresses(email.cc),
    bcc: addresses(email.bcc),
    replyTo: addresses(email.replyTo),
    messageId: msgIds(email.messageId)[0] ?? "",
    inReplyTo: msgIds(email.inReplyTo)[0] ?? "",
    references: msgIds(email.references),
    text,
    html: "",
    htmlSanitized: true,
    remoteImages: 0,
    truncated: false,
    attachments,
    hasAttachments: attachments.some(a => !a.inline),
    client: {
      raw, sourceHtml: html, cid, ref: draftRef(email), security,
      // Inline PGP never covers the headers; PGP/MIME only with protected headers.
      headersSigned: security ? (mimeSecurity ? mimeHeadersSigned : false) : undefined,
      secureId: email.headers.find(h => h.key === "x-uplance-secure")?.value.trim().replace(/[^0-9a-f]/g, "") || undefined,
      parseFailed: parseFailed || undefined,
    },
  };
  if (base.sealed) rememberMeta(base, { subject, preview: d.preview });
  return renderPlain(base.keywords?.includes(SECURE_REPLY_KEYWORD) ? secureReplyView(d, base) : d);
}

/** internal/securemsg ReplyKeyword: set by the server on replies through a password link. */
export const SECURE_REPLY_KEYWORD = "$UplanceSecureReply";

/**
 * A reply through a password link (/s/): the replier wrote the whole
 * message, headers included, so its From and Reply-To prove nothing (no
 * DMARC ever checked them). The sender shown is the link's recipient the
 * server recorded; a different From inside is named as not verified, and its
 * Reply-To is dropped so an answer goes to that recipient.
 */
function secureReplyView(d: MessageDetail, base: Message): MessageDetail {
  const via = base.from[0]?.email ?? "";
  const inner = d.from[0];
  const differs = !!inner && inner.email.trim().toLowerCase() !== via.trim().toLowerCase();
  const claimed = differs ? (inner.name ? `${inner.name} <${inner.email}>` : inner.email) : undefined;
  return { ...d, from: base.from, replyTo: [], client: d.client && { ...d.client, secureReply: { via, claimed } } };
}

/**
 * HTML larger than this is not rendered at first (sanitizing and laying out
 * 5 MB takes seconds on the main thread): the reader shows a simplified text
 * view and offers the full one.
 */
export const MAX_RICH_HTML = 2 << 20;
/** The simplified view shows at most this much text. */
const MAX_SIMPLE_TEXT = 1 << 20;

/** d as the simplified (text) view. */
function simplifiedView(d: MessageDetail, c: ClientMessage, why: "large" | "slow"): MessageDetail {
  const text = d.text || roughText(c.sourceHtml);
  return {
    ...d, html: "", text: text.length > MAX_SIMPLE_TEXT ? text.slice(0, MAX_SIMPLE_TEXT) + "\n…" : text,
    remoteImages: 0, remoteUrls: [], client: { ...c, simplified: why },
  };
}

/**
 * Sanitizes the HTML, remote images held back as placeholders (see
 * loadRemoteImages). HTML over MAX_RICH_HTML, or HTML whose sanitizing runs
 * past SANITIZE_BUDGET_MS, is shown simplified (as text) unless full is set.
 */
export function renderPlain(d: MessageDetail, full = false): MessageDetail {
  const c = d.client;
  if (!c?.sourceHtml) return { ...d, html: "", remoteImages: 0, remoteUrls: [] };
  if (!full && c.sourceHtml.length > MAX_RICH_HTML) return simplifiedView(d, c, "large");
  let s;
  try {
    // Asked for in full, it may take as long as it takes.
    s = sanitizeMailHtml(c.sourceHtml, { cid: id => c.cid.get(id), budgetMs: full ? undefined : SANITIZE_BUDGET_MS });
  } catch (e) {
    if (e instanceof SanitizeTimeout) return simplifiedView(d, c, "slow");
    throw e;
  }
  return { ...d, html: s.html, remoteImages: s.blockedImages, remoteUrls: s.remoteUrls, client: { ...c, simplified: undefined } };
}

/** At most this many remote images per message are loaded (the server signs 100 per call). */
export const MAX_REMOTE_IMAGES = 100;
/** Fetches at a time: the image proxy's limit per user. */
const IMAGE_FETCHES = 4;
/** All loaded images of a message together (the proxy caps each at 10 MB). */
const MAX_REMOTE_BYTES = 40 << 20;
/** Answers 429/503 (the proxy's rate limit) are retried this often, a second apart. */
const IMAGE_RETRIES = 20;

/**
 * The proxy's default bucket per user (internal/imgproxy: 60 at once, then
 * 10 a second), kept here for the whole tab, so that a message with many
 * images waits its turn instead of running into 429s. A 429 empties it.
 */
const pacer = { tokens: 60, burst: 60, rate: 10, at: Date.now() };

function wait(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const t = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => { clearTimeout(t); reject(signal.reason); }, { once: true });
  });
}

/** Takes one token of the pacer, waiting for it. */
async function paced(signal?: AbortSignal): Promise<void> {
  for (;;) {
    const now = Date.now();
    pacer.tokens = Math.min(pacer.burst, pacer.tokens + ((now - pacer.at) / 1000) * pacer.rate);
    pacer.at = now;
    if (pacer.tokens >= 1) {
      pacer.tokens -= 1;
      return;
    }
    await wait(Math.ceil(((1 - pacer.tokens) / pacer.rate) * 1000), signal);
  }
}

/**
 * Loads the remote images of a message the reader allowed (docs/E2EE.md,
 * stage D), on the app page, never in the message frame: the server signs
 * links for this user (POST /api/proxy/sign, one call), each is fetched
 * with the session cookie (the proxy refuses a link without the session of
 * the user it was signed for) and becomes a data: URL. The frame has an
 * opaque origin and cannot load the page's blob: URLs, and its CSP allows
 * data: images only. At most MAX_REMOTE_IMAGES images and MAX_REMOTE_BYTES,
 * IMAGE_FETCHES at a time; failures are left out (they stay placeholders).
 * Returns URL → data: URL, for withRemoteImages.
 */
export async function loadRemoteImages(urls: string[], signal?: AbortSignal): Promise<Map<string, string>> {
  const want = urls.slice(0, MAX_REMOTE_IMAGES);
  const out = new Map<string, string>();
  if (!want.length) return out;
  const signed = await mailApi.signImages(want, signal);
  const jobs = want.map((u, i) => [u, signed[i]] as const).filter(([, link]) => typeof link === "string" && link.startsWith("/api/proxy/image?"));
  let budget = MAX_REMOTE_BYTES;
  let next = 0;
  const worker = async () => {
    while (next < jobs.length && !signal?.aborted) {
      const [url, link] = jobs[next++];
      const blob = await fetchImage(link, signal).catch(() => null);
      if (!blob || blob.size > budget) continue;
      budget -= blob.size;
      const data = await dataUrl(blob).catch(() => "");
      if (/^data:image\//i.test(data)) out.set(url, data);
    }
  };
  await Promise.all(Array.from({ length: Math.min(IMAGE_FETCHES, jobs.length) }, worker));
  signal?.throwIfAborted();
  return out;
}

/** One proxy link, fetched with the session cookie; retried while the proxy is busy. */
async function fetchImage(link: string, signal?: AbortSignal): Promise<Blob | null> {
  for (let attempt = 0; ; attempt++) {
    await paced(signal);
    const res = await fetch(link, { credentials: "same-origin", referrerPolicy: "no-referrer", signal });
    if ((res.status === 429 || res.status === 503) && attempt < IMAGE_RETRIES) {
      await res.body?.cancel();
      pacer.tokens = 0;
      await wait(1000, signal);
      continue;
    }
    if (!res.ok || !/^image\//i.test(res.headers.get("content-type") ?? "")) {
      await res.body?.cancel();
      return null;
    }
    return res.blob();
  }
}

function dataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(typeof r.result === "string" ? r.result : "");
    r.onerror = () => reject(r.error);
    r.readAsDataURL(blob);
  });
}

/** Fetches, decrypts and parses a sealed message (asks to unlock when needed). */
export async function loadPlain(base: Message, signal?: AbortSignal): Promise<MessageDetail> {
  return parsePlain(base, await readPlain(base.id, signal));
}

/** The text of a message for body search (never asks to unlock); end-to-end mail is opened, its signature not checked. */
export async function plainText(m: Message, signal: AbortSignal): Promise<{ text: string; bytes: number }> {
  const raw = await readPlain(m.id, signal, false);
  const opened = await openSecureMime(raw, { decryptionKeys: await unlockedKeys(false), keysFor: async () => [] });
  const email = await PostalMime.parse(opened ? opened.raw : raw, { attachmentEncoding: "arraybuffer" });
  return { text: [email.subject ?? "", email.text || htmlToText(email.html ?? "")].join("\n"), bytes: raw.length };
}

/**
 * One attachment of a stored message, opened here: for a file the server
 * can no longer hand out (423, the message was sealed since it was shown).
 * Found by name, and by size when several share it; null when it is not there.
 */
export async function partFromStored(id: number, name: string, size: number, signal?: AbortSignal): Promise<Blob | null> {
  const raw = await readPlain(id, signal, false);
  const email = await PostalMime.parse(raw, { attachmentEncoding: "arraybuffer" });
  const named = email.attachments.filter(a => (a.filename ?? "") === name);
  const hit = named.length > 1 ? named.find(a => bytesOf(a.content).length === size) ?? named[0] : named[0];
  if (!hit) return null;
  // The sender's type, as the server's download would give it: these bytes
  // are attached to a message, never shown from a blob: URL.
  return new Blob([bytesOf(hit.content) as BlobPart], { type: (hit.mimeType || "application/octet-stream").toLowerCase() });
}

/** The decoded source for "show original" (at most 2 MB of it). */
export function sourceText(raw: Uint8Array): { text: string; cut: boolean } {
  const max = 2 << 20;
  return { text: new TextDecoder("utf-8", { fatal: false }).decode(raw.subarray(0, max)), cut: raw.length > max };
}

/**
 * "Show original" for a message the reader could not open: the plaintext
 * when the stage A seal opens (an end-to-end message shows its armored
 * part), else the sealed bytes, armored. Never asks to unlock.
 */
export async function storedSource(id: number, signal?: AbortSignal): Promise<{ text: string; cut: boolean }> {
  const { data, sealed } = await fetchStored(id, signal);
  if (!sealed) return sourceText(data);
  try {
    return sourceText(await decryptBytes(data, false));
  } catch {
    return sourceText(new TextEncoder().encode(armor(enums.armor.message, data)));
  }
}

// ── spam training ──────────────────────────────────────────────────────────

const TRAIN_MAX_BYTES = 4 << 20;
const TRAIN_MAX_MESSAGES = 10;

/**
 * The explicit "spam" / "not spam" action on sealed mail: sends decrypted
 * copies to the filter (POST /api/mail/messages/{id}/train) before the move.
 * known: plaintext already in hand (the open message). Never asks to unlock;
 * errors are ignored (the move still happens).
 */
export async function trainSealed(ids: number[], spam: boolean, known: Map<number, Uint8Array>): Promise<void> {
  for (const id of ids.slice(0, TRAIN_MAX_MESSAGES)) {
    try {
      const raw = known.get(id) ?? (await readPlain(id, undefined, false));
      await mailApi.train(id, toBase64(raw.subarray(0, TRAIN_MAX_BYTES)), spam);
    } catch {
      // skipped: the server-side signal still moves the message
    }
  }
}

// ── sealed drafts ──────────────────────────────────────────────────────────

let draftsBox: Promise<Mailbox | undefined> | null = null;

function draftsMailbox(): Promise<Mailbox | undefined> {
  draftsBox ??= mailApi.mailboxes().then(list => list.find(m => m.specialUse === "drafts"), e => {
    draftsBox = null;
    throw e;
  });
  return draftsBox;
}

export type DraftFile = { name: string; type: string; data: Blob };

/**
 * Builds the draft's MIME, encrypts it and its meta to the user's own key and
 * stores it in Drafts (replacing prevId). The server sees only the envelope.
 */
export async function saveSealedDraft(body: ComposeBody, fromName: string, files: DraftFile[], prevId: number): Promise<Message> {
  const box = await draftsMailbox();
  if (!box) throw new Error("No Drafts folder");
  const attachments: MimeAttachment[] = [];
  for (const f of files) attachments.push({ filename: f.name, contentType: f.type || "application/octet-stream", data: new Uint8Array(await f.data.arrayBuffer()) });
  const from = { name: fromName, email: body.from };
  const messageId = newMessageId(body.from);
  const date = new Date();
  const headers: Record<string, string> = {};
  if (body.replyToId || body.forwardOfId) headers["X-Uplance-Ref"] = `reply=${body.replyToId || 0}; forward=${body.forwardOfId || 0}`;
  const mime = buildMimeBytes({
    from, to: body.to, cc: body.cc, bcc: body.bcc, subject: body.subject, date, messageId,
    inReplyTo: body.inReplyTo || undefined, references: body.references.length ? body.references : undefined,
    text: body.text || htmlToText(body.html), html: body.html || undefined, attachments, headers,
  });
  const preview = (body.text || htmlToText(body.html)).replace(/\s+/g, " ").trim().slice(0, 200);
  const [blob, encMeta] = await Promise.all([encryptToSelf(mime), encryptMeta({ subject: body.subject, preview })]);
  return mailApi.appendSealed(box.id, {
    blob: toBase64(blob),
    encMeta: toBase64(encMeta),
    size: mime.length,
    meta: {
      messageId, inReplyTo: body.inReplyTo, references: body.references,
      from: [from], to: body.to, cc: body.cc, date: date.toISOString(),
      hasAttachments: attachments.length > 0, flags: ["draft", "seen"],
    },
    replaceId: prevId || undefined,
  });
}

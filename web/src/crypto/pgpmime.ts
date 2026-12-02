// End-to-end encrypted mail in the browser (docs/E2EE.md, stage C):
// PGP/MIME (RFC 3156) with protected headers (RFC 9788 style), signature
// checks of incoming mail (PGP/MIME and inline PGP), and password-protected
// messages (OpenPGP SKESK with Argon2 S2K). No "@/" imports and no DOM, so
// web/scripts/crypto-check.mjs can run it in Node.

import * as openpgp from "openpgp";
import type { PrivateKey, PublicKey } from "openpgp";
import { argon2, hkdf, type KDF } from "./kdf.ts"; // .ts: Node runs this file directly
import { buildMimeBytes, formatAddresses, headerField, type MimeMessage } from "./mime.ts";

const CRLF = "\r\n";
const enc = new TextEncoder();

/** The outer Subject of an encrypted message: the real one is inside. */
export const HIDDEN_SUBJECT = "...";

// ── raw MIME (bytes kept as a latin1 string, so nothing is re-encoded) ─────

const latin1 = (b: Uint8Array) => {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return s;
};
const bytesOf = (s: string) => Uint8Array.from(s, c => c.charCodeAt(0) & 0xff);

type Entity = { head: string; body: string; headers: Map<string, string[]> };

/** Splits an entity into its header block (without the blank line) and body. */
function splitEntity(raw: string): Entity {
  const m = /\r?\n\r?\n/.exec(raw);
  const head = m ? raw.slice(0, m.index) : raw;
  const body = m ? raw.slice(m.index + m[0].length) : "";
  const headers = new Map<string, string[]>();
  for (const line of head.replace(/\r?\n[ \t]+/g, " ").split(/\r?\n/)) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const k = line.slice(0, i).trim().toLowerCase();
    headers.set(k, [...(headers.get(k) ?? []), line.slice(i + 1).trim()]);
  }
  return { head, body, headers };
}

const first = (e: Entity, k: string) => e.headers.get(k)?.[0] ?? "";

/** "type/sub; a=b" → {type, params} (lowercase type and keys). */
function contentType(v: string): { type: string; params: Record<string, string> } {
  const [t, ...rest] = v.split(";");
  const params: Record<string, string> = {};
  for (const p of rest) {
    const i = p.indexOf("=");
    if (i < 0) continue;
    params[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim().replace(/^"(.*)"$/, "$1");
  }
  return { type: t.trim().toLowerCase(), params };
}

/**
 * The parts of a multipart body, each exactly as it stands between its
 * boundary lines (the CRLF before a boundary belongs to the boundary).
 */
function multipartParts(body: string, boundary: string): string[] {
  const delim = "--" + boundary;
  const parts: string[] = [];
  let pos = body.startsWith(delim) ? 0 : body.indexOf(CRLF + delim);
  if (pos < 0) pos = body.indexOf("\n" + delim);
  if (pos < 0) return parts;
  if (pos > 0) pos += body[pos] === "\r" ? 2 : 1;
  for (;;) {
    let start = pos + delim.length;
    if (body.startsWith("--", start)) break; // close delimiter
    const eol = body.indexOf("\n", start);
    if (eol < 0) break;
    start = eol + 1;
    let next = body.indexOf(CRLF + delim, start);
    let sep = 2;
    if (next < 0) {
      next = body.indexOf("\n" + delim, start);
      sep = 1;
    }
    if (next < 0) break;
    parts.push(body.slice(start, next));
    pos = next + sep;
  }
  return parts;
}

/** Text with every line end as CRLF (what PGP/MIME signs). */
const canonical = (s: string) => s.replace(/\r?\n/g, CRLF);

/** A part's body decoded from base64 or quoted-printable when it says so. */
function decodedBody(e: Entity): string {
  const cte = first(e, "content-transfer-encoding").toLowerCase();
  if (cte === "base64") {
    try {
      return atob(e.body.replace(/[^A-Za-z0-9+/=]/g, ""));
    } catch {
      return e.body;
    }
  }
  if (cte === "quoted-printable") return e.body.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return e.body;
}

/**
 * The outer headers (without the MIME ones and without any the inner part
 * repeats) in front of the inner entity: the message to show. Protected
 * inner headers win over the outer ones (the outer Subject is "...").
 */
function merge(outer: Entity, inner: string): string {
  const own = splitEntity(inner);
  const skip = new Set(["content-type", "content-transfer-encoding", "content-disposition", "content-description", "mime-version", ...own.headers.keys()]);
  const kept = outer.head.split(/\r?\n(?![ \t])/).filter(l => {
    const k = l.slice(0, l.indexOf(":")).trim().toLowerCase();
    return k && !skip.has(k);
  });
  return (kept.length ? kept.join(CRLF) + CRLF : "") + inner;
}

/** The address in a From header value. */
function fromAddress(v: string): string {
  const m = /<([^<>\s]+@[^<>\s]+)>/.exec(v) ?? /([^\s<>,;"]+@[^\s<>,;"]+)/.exec(v);
  return (m?.[1] ?? "").toLowerCase();
}

/** How many addresses a header value names (quoted display names and comments aside). */
function addressCount(v: string): number {
  const bare = v.replace(/"(?:[^"\\]|\\.)*"/g, "").replace(/\([^()]*\)/g, "");
  return bare.match(/[^\s<>,;":]+@[^\s<>,;"]+/g)?.length ?? 0;
}

/**
 * The sender as every layer of the message names it (the outer header, the
 * protected headers, a signed part): ok when each layer has at most one
 * From, naming one address, and all layers that have one agree. The
 * signature is only ever checked for that address, and only that address
 * is shown (docs/E2EE.md, stage C). claimed: what a layer names besides it.
 */
type SenderCheck = { address: string; ok: boolean; claimed?: string };

function senderOf(layers: Entity[]): SenderCheck {
  let address = "", ok = true, claimed: string | undefined;
  for (const e of layers) {
    const values = e.headers.get("from") ?? [];
    if (values.length > 1) ok = false;
    for (const v of values) {
      const a = fromAddress(v);
      if (addressCount(v) !== 1) {
        ok = false;
        claimed ??= v.slice(0, 200);
      }
      if (!address) address = a;
      else if (a !== address) {
        ok = false;
        claimed ??= a || v.slice(0, 200);
      }
    }
  }
  if (!ok && !claimed) claimed = address;
  return { address, ok, claimed };
}

/** The entity without its From header lines (the outer From is shown instead). */
function withoutFrom(raw: string): string {
  const m = /\r?\n\r?\n/.exec(raw);
  const head = m ? raw.slice(0, m.index) : raw;
  const kept = head.split(/\r?\n(?![ \t])/).filter(l => l.slice(0, l.indexOf(":")).trim().toLowerCase() !== "from");
  return kept.join(CRLF) + (m ? raw.slice(m.index) : "");
}

/**
 * Whether a key carries a user ID with exactly this address that the key
 * certified itself (a valid, unrevoked self-certification). A user ID packet
 * anyone can append without the private key never counts.
 */
export async function keyHasAddress(key: PublicKey, email: string): Promise<boolean> {
  const want = email.trim().toLowerCase();
  if (!want) return false;
  for (const u of key.users) {
    if ((u.userID?.email ?? "").trim().toLowerCase() !== want) continue;
    try {
      if (await u.verify()) return true;
    } catch {
      // no valid self-certification: not the key's own claim
    }
  }
  return false;
}

/** The keys of list with a self-certified user ID for email (keyHasAddress). */
export async function keysWithAddress(list: PublicKey[], email: string): Promise<PublicKey[]> {
  const out: PublicKey[] = [];
  for (const k of list) if (await keyHasAddress(k, email)) out.push(k);
  return out;
}

/** The keys that may sign for email: those looked up whose user IDs name it. */
async function signerKeysFor(o: OpenOptions, email: string): Promise<PublicKey[]> {
  if (!email) return [];
  return keysWithAddress(await o.keysFor(email), email);
}

// ── reading ────────────────────────────────────────────────────────────────

/**
 * verified: a good signature by a key of the sender's address; unverified:
 * signed, but no key of the sender to check it with (or by another key);
 * bad: a key of the sender says the signature does not match; none: not signed.
 */
export type SignatureState = "verified" | "unverified" | "bad" | "none";

export type Security = {
  /** The content was end-to-end encrypted (PGP/MIME or inline PGP). */
  encrypted: boolean;
  signature: SignatureState;
  /** Fingerprint of the key that made a verified (or bad) signature. */
  signer?: string;
  /** The address the signature was checked for: the From that is shown. */
  signerAddress?: string;
  /** Inline PGP inside a text part (not PGP/MIME). */
  inline?: boolean;
  /**
   * The layers of the message name different senders (or more than one):
   * what the inner part claims. The outer From is shown, and the signature
   * never counts as verified.
   */
  fromMismatch?: string;
  /**
   * Inline PGP with other content beside the protected block (text around
   * it, an HTML version, attachments): only the block is shown, and the
   * message as a whole is not verified.
   */
  partial?: boolean;
  /**
   * A "bad" signature whose key is revoked: the reader says the key is
   * revoked rather than that the content was changed. Still never green.
   */
  signerRevoked?: boolean;
  /**
   * Whether the browser itself vouches for the key that made a verified
   * signature (features/mail/keylookup.ts keyTrust): "own", "confirmed" (a
   * pin the user signed) or "unconfirmed" (only the server offered it).
   * The mail client sets it for every verified signature; without it (or
   * unconfirmed) a signature is never green.
   */
  signerTrust?: "own" | "confirmed" | "unconfirmed";
};

/**
 * A green "verified" for the message as shown: all of it, signed for the
 * shown sender, by a key the browser vouches for (own or a confirmed pin,
 * never one only the server offered: signerTrust).
 */
export function verifiedWhole(s: Security | undefined): boolean {
  return !!s && s.signature === "verified" && !s.partial && !s.fromMismatch && (s.signerTrust === "own" || s.signerTrust === "confirmed");
}

/** A good signature for the shown sender by a key only the server vouches for (first contact). */
export function verifiedUnconfirmed(s: Security | undefined): boolean {
  return !!s && s.signature === "verified" && !s.partial && !s.fromMismatch && s.signerTrust === "unconfirmed";
}

export type OpenOptions = {
  decryptionKeys: PrivateKey[];
  /** The public keys that may sign for this address (lookup, contacts, our own). */
  keysFor: (email: string) => Promise<PublicKey[]>;
};

/**
 * headersSigned: the signed content carries the Subject shown (protected
 * headers, or a signed part with a Subject of its own). Only a Subject
 * header actually inside the signed part counts: a protected-headers marker
 * on a part without one still shows the outer Subject, which no signature
 * covers.
 */
export type Opened = { raw: Uint8Array; security: Security; headersSigned: boolean };

/** Whether the signed entity has a Subject header of its own (the marker alone is not enough). */
export function headersSigned(signed: string): boolean {
  return splitEntity(signed).headers.has("subject");
}

type Sig = { keyID: { equals(k: unknown): boolean; toHex(): string }; verified: Promise<unknown> };

/** Checks signatures against the keys; "unverified" when none of them made it. */
async function judge(sigs: Sig[], keys: PublicKey[]): Promise<{ signature: SignatureState; signer?: string; signerRevoked?: boolean }> {
  if (!sigs.length) return { signature: "none" };
  let bad: string | undefined;
  let revoked = false;
  for (const s of sigs) {
    const key = keys.find(k => k.getKeys(s.keyID as never).length > 0);
    try {
      await s.verified;
      if (key) return { signature: "verified", signer: key.getFingerprint().toUpperCase() };
    } catch (e) {
      if (key) {
        bad = key.getFingerprint().toUpperCase();
        // Still "bad" (never green); the reader only names the reason.
        revoked = /revoked/i.test(e instanceof Error ? e.message : String(e));
      }
    }
  }
  return bad ? { signature: "bad", signer: bad, signerRevoked: revoked || undefined } : { signature: "unverified" };
}

/** Verifies a detached signature over the canonical bytes of signed. */
async function verifyDetached(signed: string, armoredSignature: string, keys: PublicKey[]) {
  let signature: openpgp.Signature;
  try {
    signature = await openpgp.readSignature({ armoredSignature });
  } catch {
    return { signature: "bad" as const };
  }
  if (!keys.length) return { signature: "unverified" as const };
  const message = await openpgp.createMessage({ binary: bytesOf(canonical(signed)) });
  const res = await openpgp.verify({ message, signature, verificationKeys: keys, format: "binary" });
  return judge(res.signatures as unknown as Sig[], keys);
}

/** A multipart/signed entity: the signed part and its armored signature. */
function signedParts(e: Entity): { inner: string; signature: string } | null {
  const ct = contentType(first(e, "content-type"));
  const parts = multipartParts(e.body, ct.params.boundary ?? "");
  if (parts.length !== 2) return null;
  const sigPart = splitEntity(parts[1]);
  if (contentType(first(sigPart, "content-type")).type !== "application/pgp-signature") return null;
  return { inner: parts[0], signature: decodedBody(sigPart) };
}

type Judged = { signature: SignatureState; signer?: string; signerAddress?: string; fromMismatch?: string; signerRevoked?: boolean };

/** The layers disagree on the sender: a signature is never checked, let alone verified. */
const mismatch = (signed: boolean, from: SenderCheck): Judged => ({ signature: signed ? "unverified" : "none", fromMismatch: from.claimed });

/** Checks a multipart/signed part for the one sender all layers agree on. */
async function checkSigned(s: { inner: string; signature: string }, o: OpenOptions, from: SenderCheck): Promise<Judged> {
  if (!from.ok) return mismatch(true, from);
  const res = await verifyDetached(s.inner, s.signature, await signerKeysFor(o, from.address));
  return { ...res, signerAddress: from.address || undefined };
}

/**
 * The most plaintext one encrypted message may decrypt to: the server's
 * message size limit. A compressed message that inflates beyond it (a
 * decompression bomb) is refused while it inflates, never held whole.
 */
export const MAX_PLAINTEXT = 50 << 20;

/**
 * Why encrypted content was not opened, for the reader to say:
 * keys: not with the tab's keys (or tampered with); insecure: no integrity
 * protection (no MDC, refused like every current client does); tooLarge:
 * it decrypts to more than MAX_PLAINTEXT.
 */
export type OpenRefusal = "keys" | "insecure" | "tooLarge";

export class OpenRefusedError extends Error {
  readonly reason: OpenRefusal;
  constructor(reason: OpenRefusal, cause?: unknown) {
    super(`Encrypted message refused: ${reason}`, { cause });
    this.name = "OpenRefusedError";
    this.reason = reason;
  }
}

/** The refusal reason of an error from decryption (keys for anything unknown). */
function refusalOf(e: unknown): OpenRefusal {
  const msg = e instanceof Error ? e.message : String(e);
  if (/maximum decompressed message size exceeded/i.test(msg)) return "tooLarge";
  if (/not authenticated|symmetrically encrypted data packet/i.test(msg)) return "insecure";
  return "keys";
}

/**
 * Decrypts an armored message once. verify checks its signature (if any)
 * for the sender, once the caller knows which sender the message shows,
 * from the same decrypted packets (nothing is decrypted twice). The output
 * is capped at MAX_PLAINTEXT while it inflates; refusals throw
 * OpenRefusedError.
 */
async function decryptArmored(armoredMessage: string, o: OpenOptions) {
  const config = { ...openpgp.config, maxDecompressedMessageSize: MAX_PLAINTEXT };
  let decrypted: openpgp.Message<Uint8Array>;
  let data: Uint8Array;
  try {
    const message = await openpgp.readMessage({ armoredMessage });
    decrypted = await message.decrypt(o.decryptionKeys, undefined, undefined, undefined, config);
    data = decrypted.getLiteralData() as Uint8Array;
  } catch (e) {
    throw new OpenRefusedError(refusalOf(e), e);
  }
  if (!data) throw new OpenRefusedError("keys");
  if (data.length > MAX_PLAINTEXT) throw new OpenRefusedError("tooLarge");
  const signed = decrypted.getSigningKeyIDs().length > 0;
  const verify = async (from: SenderCheck): Promise<Judged> => {
    if (!from.ok) return mismatch(signed, from);
    if (!signed) return { signature: "none" };
    const keys = await signerKeysFor(o, from.address);
    if (!keys.length) return { signature: "unverified", signerAddress: from.address || undefined };
    const sigs = await decrypted.verify(keys, new Date(), config);
    return { ...(await judge(sigs as unknown as Sig[], keys)), signerAddress: from.address };
  };
  return { data, verify };
}

/**
 * Opens an end-to-end message: PGP/MIME encrypted (signed inside, or a
 * multipart/signed inside) or PGP/MIME signed. Answers the message to show
 * (protected headers applied) and its state, or null when raw is neither.
 * Throws when it is encrypted but does not decrypt (wrong key, tampered).
 *
 * The signature is checked for the sender that is shown, and only when
 * every layer (outer header, protected headers, signed part) names the same
 * one. When they differ, the outer From is shown, the signature is not
 * verified, and fromMismatch carries what the inner part claims.
 */
export async function openSecureMime(raw: Uint8Array, o: OpenOptions): Promise<Opened | null> {
  const text = latin1(raw);
  const outer = splitEntity(text);
  const ct = contentType(first(outer, "content-type"));

  if (ct.type === "multipart/signed" && /pgp-signature/i.test(ct.params.protocol ?? "")) {
    const s = signedParts(outer);
    if (!s) return null;
    const from = senderOf([outer, splitEntity(s.inner)]);
    const j = await checkSigned(s, o, from);
    const shown = merge(outer, from.ok ? s.inner : withoutFrom(s.inner));
    return { raw: bytesOf(shown), security: { encrypted: false, ...j }, headersSigned: headersSigned(s.inner) };
  }
  if (ct.type !== "multipart/encrypted" || !/pgp-encrypted/i.test(ct.params.protocol ?? "")) return null;
  const parts = multipartParts(outer.body, ct.params.boundary ?? "").map(splitEntity);
  const data = parts.find(p => contentType(first(p, "content-type")).type === "application/octet-stream") ?? parts[1];
  if (!data) throw new Error("PGP/MIME without an encrypted part");
  const dec = await decryptArmored(decodedBody(data), o);
  let inner = latin1(dec.data);
  const innerEntity = splitEntity(inner);
  const decryptedText = inner;
  const ict = contentType(first(innerEntity, "content-type"));
  // RFC 3156 6.1: signed, then encrypted.
  const nested = ict.type === "multipart/signed" && /pgp-signature/i.test(ict.params.protocol ?? "") ? signedParts(innerEntity) : null;
  const from = senderOf(nested ? [outer, innerEntity, splitEntity(nested.inner)] : [outer, innerEntity]);
  let j: Judged;
  if (nested) {
    j = await checkSigned(nested, o, from);
    inner = merge(innerEntity, from.ok ? nested.inner : withoutFrom(nested.inner));
  } else {
    j = await dec.verify(from);
  }
  if (!from.ok) inner = withoutFrom(inner);
  return { raw: bytesOf(merge(outer, inner)), security: { encrypted: true, ...j },
    headersSigned: headersSigned(nested ? nested.inner : decryptedText) };
}

/**
 * Inline PGP in a text body: an armored encrypted message, or a cleartext
 * signed one. Answers only the protected block's text and its state, or
 * null. Anything else (text around the block, or other content the caller
 * reports: an HTML version, attachments) is not covered: it is left out of
 * the text, and the state says partial.
 */
export async function openInlinePgp(text: string, sender: string, o: OpenOptions, otherContent = false): Promise<{ text: string; security: Security } | null> {
  const from: SenderCheck = { address: sender.trim().toLowerCase(), ok: true };
  const outside = (m: RegExpExecArray) => /\S/.test(text.slice(0, m.index) + text.slice(m.index + m[0].length));
  const enc = /-----BEGIN PGP MESSAGE-----[\s\S]*?-----END PGP MESSAGE-----/.exec(text);
  if (enc) {
    const d = await decryptArmored(enc[0], o);
    const plain = new TextDecoder().decode(d.data);
    const j = await d.verify(from);
    return { text: plain, security: { encrypted: true, ...j, inline: true, partial: otherContent || outside(enc) || undefined } };
  }
  const signed = /-----BEGIN PGP SIGNED MESSAGE-----[\s\S]*?-----END PGP SIGNATURE-----/.exec(text);
  if (signed) {
    let message: openpgp.CleartextMessage;
    try {
      message = await openpgp.readCleartextMessage({ cleartextMessage: signed[0] });
    } catch {
      return null;
    }
    const keys = await signerKeysFor(o, from.address);
    let j: Judged = { signature: "unverified", signerAddress: from.address || undefined };
    if (keys.length) {
      const res = await openpgp.verify({ message, verificationKeys: keys });
      j = { ...(await judge(res.signatures as unknown as Sig[], keys)), signerAddress: from.address };
    }
    return { text: message.getText(), security: { encrypted: false, ...j, inline: true, partial: otherContent || outside(signed) || undefined } };
  }
  return null;
}

// ── writing ────────────────────────────────────────────────────────────────

export type EncryptedMail = {
  /** The whole RFC 5322 message (outer headers + PGP/MIME body). */
  bytes: Uint8Array;
  messageId: string;
};

/**
 * Builds the full message in the browser, signs it with signingKey (none
 * from a hide-my-email alias) and encrypts it to every key given (the
 * recipients, and the sender's own unless from an alias), as PGP/MIME
 * with protected headers: the inner part carries the real Subject, From,
 * To, Cc, Date and Message-ID; the outer Subject is "...". inner.bcc is
 * ignored (Bcc copies are separate messages). The server adds Date (and
 * Message-ID when missing) to the outer header.
 */
export async function buildEncryptedMail(inner: MimeMessage & { messageId: string }, encryptionKeys: PublicKey[], signingKey?: PrivateKey): Promise<EncryptedMail> {
  const plain = buildMimeBytes({ ...inner, bcc: undefined, protectedHeaders: true });
  const armored = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: plain }),
    encryptionKeys,
    signingKeys: signingKey ? [signingKey] : undefined,
    format: "armored",
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.uncompressed },
  });
  const b = "=_uplance_enc_" + Array.from(crypto.getRandomValues(new Uint8Array(12)), x => x.toString(16).padStart(2, "0")).join("");
  const h: string[] = [headerField("From", formatAddresses([inner.from]))];
  if (inner.to?.length) h.push(headerField("To", formatAddresses(inner.to)));
  if (inner.cc?.length) h.push(headerField("Cc", formatAddresses(inner.cc)));
  h.push("Subject: " + HIDDEN_SUBJECT);
  h.push(`Message-ID: <${inner.messageId}>`);
  if (inner.inReplyTo) h.push(headerField("In-Reply-To", `<${inner.inReplyTo}>`));
  if (inner.references?.length) h.push(headerField("References", inner.references.map(r => `<${r}>`).join(" ")));
  h.push("MIME-Version: 1.0");
  h.push(`Content-Type: multipart/encrypted;${CRLF} protocol="application/pgp-encrypted";${CRLF} boundary="${b}"`);
  const body = [
    "This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)",
    `--${b}`,
    "Content-Type: application/pgp-encrypted",
    "Content-Description: PGP/MIME version identification",
    "",
    "Version: 1",
    "",
    `--${b}`,
    'Content-Type: application/octet-stream; name="encrypted.asc"',
    "Content-Description: OpenPGP encrypted message",
    'Content-Disposition: inline; filename="encrypted.asc"',
    "",
    canonical(String(armored)).replace(/\r\n$/, ""),
    "",
    `--${b}--`,
    "",
  ].join(CRLF);
  return { bytes: enc.encode(h.join(CRLF) + CRLF + CRLF + body), messageId: inner.messageId };
}

/**
 * The messages of one end-to-end send (docs/E2EE.md, stage C). Normally
 * one: signed with own and encrypted to the recipients and own, so it is
 * also the Sent copy. From a hide-my-email alias the account key must not
 * appear in what goes out (a signature's issuer or a session key's key id
 * would tie the alias to the account and to the user's other aliases): the
 * message is not signed and is encrypted to the recipients only, and with
 * withCopy sentCopy is the same message encrypted to own alone.
 */
export async function buildEncryptedSend(inner: MimeMessage & { messageId: string }, recipients: PublicKey[], own: PrivateKey,
  alias: boolean, withCopy = true): Promise<{ message: EncryptedMail; sentCopy?: EncryptedMail }> {
  if (!alias) return { message: await buildEncryptedMail(inner, [...recipients, own.toPublic()], own) };
  if (!recipients.length) throw new Error("No recipient keys");
  return {
    message: await buildEncryptedMail(inner, recipients),
    sentCopy: withCopy ? await buildEncryptedMail(inner, [own.toPublic()]) : undefined,
  };
}

/** Reads armored public keys (skipping ones that do not parse). */
export async function readPublicKeys(armored: string[]): Promise<PublicKey[]> {
  const out: PublicKey[] = [];
  for (const a of armored) {
    try {
      out.push(await openpgp.readKey({ armoredKey: a }));
    } catch {
      // not a key
    }
  }
  return out;
}

/** Encrypts data to keys only (the reply of the password page: no signature). */
export async function encryptTo(data: Uint8Array, keys: PublicKey[]): Promise<Uint8Array> {
  const out = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: data }), encryptionKeys: keys, format: "binary",
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.uncompressed, aeadProtect: false },
  });
  return out as Uint8Array;
}

// ── password-protected messages ────────────────────────────────────────────

/** The access key derivation (internal/securemsg checks these bounds). */
export const SECURE_KDF: KDF = { alg: "argon2id", t: 3, m: 65536, p: 1 };

/**
 * The access key the server compares (as SHA-256) to count wrong attempts:
 * HKDF(Argon2id(password, salt), salt, "uplance/secure/access/v1"). The
 * server never sees the password; this key cannot decrypt anything.
 */
export async function deriveAccess(password: string, salt: Uint8Array, kdf: KDF = SECURE_KDF): Promise<Uint8Array> {
  return hkdf(await argon2(password, salt, kdf), salt, "uplance/secure/access/v1");
}

/** Encrypts with the password: SKESK v6 with Argon2 S2K, AEAD (SEIPD v2). */
export async function encryptWithPassword(data: Uint8Array, password: string): Promise<Uint8Array> {
  const out = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: data }), passwords: [password], format: "binary",
    config: { s2kType: openpgp.enums.s2k.argon2, aeadProtect: true, preferredCompressionAlgorithm: openpgp.enums.compression.uncompressed },
  });
  return out as Uint8Array;
}

/**
 * Decrypts a password message; throws on a wrong password or damage. The
 * output is capped at MAX_PLAINTEXT while it inflates (a compressed bomb
 * throws OpenRefusedError("tooLarge") instead of filling the tab's memory).
 */
export async function decryptWithPassword(blob: Uint8Array, password: string): Promise<Uint8Array> {
  const message = await openpgp.readMessage({ binaryMessage: blob });
  const config = { ...openpgp.config, maxDecompressedMessageSize: MAX_PLAINTEXT };
  let data: Uint8Array;
  try {
    ({ data } = (await openpgp.decrypt({ message, passwords: [password], format: "binary", config })) as { data: Uint8Array });
  } catch (e) {
    if (refusalOf(e) === "tooLarge") throw new OpenRefusedError("tooLarge", e);
    throw e;
  }
  if (data.length > MAX_PLAINTEXT) throw new OpenRefusedError("tooLarge");
  return data;
}

/** Minimum for a message password: about 50 bits by a rough estimate, and 10 characters. */
export const MIN_PASSWORD_BITS = 50;
export const MIN_PASSWORD_LENGTH = 10;

/**
 * A rough strength estimate in bits: length × log2(alphabet), less for
 * repeats and runs. ok when it meets both minimums.
 */
export function passwordStrength(pw: string): { bits: number; ok: boolean } {
  const chars = [...pw];
  let alphabet = 0;
  if (/[a-z]/.test(pw)) alphabet += 26;
  if (/[A-Z]/.test(pw)) alphabet += 26;
  if (/[0-9]/.test(pw)) alphabet += 10;
  if (/[^A-Za-z0-9]/.test(pw)) alphabet += 33;
  if (/[^\x00-\x7f]/.test(pw)) alphabet += 64;
  let effective = 0;
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i].charCodeAt(0), p = i ? chars[i - 1].charCodeAt(0) : -9;
    // a repeat or a step of one (aaa, abc, 123) adds little
    effective += c === p || Math.abs(c - p) === 1 ? 0.25 : 1;
  }
  const unique = new Set(chars).size;
  const bits = Math.round(Math.min(effective, unique * 2) * Math.log2(Math.max(alphabet, 1)));
  return { bits, ok: chars.length >= MIN_PASSWORD_LENGTH && bits >= MIN_PASSWORD_BITS };
}


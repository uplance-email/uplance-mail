// OpenPGP for the mail client (docs/E2EE.md, stage B): decrypt sealed
// messages and metas with the tab's keyring (keys.ts), and encrypt drafts to
// the user's own key. Without a keyring, the user is asked to unlock.

import * as openpgp from "openpgp";
import type { PrivateKey } from "openpgp";
import { getKeyring, requestUnlock } from "./keys.ts"; // .ts: Node runs this file directly (crypto-check)
import { MAX_PLAINTEXT, OpenRefusedError } from "./pgpmime.ts";

/** The tab holds no key and the user did not unlock. */
export class LockedError extends Error {
  constructor() {
    super("The mailbox is locked");
    this.name = "LockedError";
  }
}

export const isLocked = (e: unknown): e is LockedError => e instanceof LockedError;

/** The unlocked keys; asks to unlock first when ask is set and there are none. */
export async function unlockedKeys(ask = true): Promise<PrivateKey[]> {
  let k = getKeyring();
  if (!k?.keys.length && ask && (await requestUnlock())) k = getKeyring();
  if (!k?.keys.length) throw new LockedError();
  return k.keys;
}

/**
 * Decrypts a binary OpenPGP message with the given keys (stage A seals,
 * client-sealed /s/ replies, metas). Like pgpmime.ts, the output is capped
 * at MAX_PLAINTEXT while it inflates: a compressed message that would grow
 * past it (a decompression bomb) is refused with OpenRefusedError("tooLarge")
 * instead of being held whole. Other failures are thrown as they are.
 */
export async function decryptWith(keys: PrivateKey[], data: Uint8Array): Promise<Uint8Array> {
  const message = await openpgp.readMessage({ binaryMessage: data });
  let out: Uint8Array;
  try {
    const res = await openpgp.decrypt({ message, decryptionKeys: keys, format: "binary", config: { maxDecompressedMessageSize: MAX_PLAINTEXT } });
    out = res.data as Uint8Array;
  } catch (e) {
    if (/maximum decompressed message size exceeded/i.test(e instanceof Error ? e.message : String(e))) throw new OpenRefusedError("tooLarge", e);
    throw e;
  }
  if (out.length > MAX_PLAINTEXT) throw new OpenRefusedError("tooLarge");
  return out;
}

/** Decrypts a sealed blob (the whole message is integrity-checked first). */
export async function decryptBytes(data: Uint8Array, ask = true): Promise<Uint8Array> {
  return decryptWith(await unlockedKeys(ask), data);
}

/** The sealed {"subject","preview"} of a message (messages.enc_meta). */
export type SealedMeta = { subject: string; preview: string };

export function parseMeta(plain: Uint8Array): SealedMeta {
  const j = JSON.parse(new TextDecoder().decode(plain)) as Partial<SealedMeta>;
  return { subject: String(j.subject ?? ""), preview: String(j.preview ?? "") };
}

export async function decryptMeta(encMeta: string, ask = false): Promise<SealedMeta> {
  return parseMeta(await decryptBytes(fromBase64(encMeta), ask));
}

/**
 * Encrypts to the user's newest key (drafts, the sealed meta): a binary
 * v4 PKESK + SEIPDv1 message without compression, like the server's seal.
 */
export async function encryptToSelf(data: Uint8Array): Promise<Uint8Array> {
  const [newest] = await unlockedKeys(true);
  const message = await openpgp.createMessage({ binary: data });
  const out = await openpgp.encrypt({
    message, encryptionKeys: newest.toPublic(), format: "binary",
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.uncompressed, aeadProtect: false },
  });
  return out as Uint8Array;
}

export async function encryptMeta(meta: SealedMeta): Promise<Uint8Array> {
  return encryptToSelf(new TextEncoder().encode(JSON.stringify(meta)));
}

// ── base64 ─────────────────────────────────────────────────────────────────

export function toBase64(data: Uint8Array): string {
  let s = "";
  for (let i = 0; i < data.length; i += 0x8000) s += String.fromCharCode(...data.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromBase64(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

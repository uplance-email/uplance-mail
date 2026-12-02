// Contact key pins the server cannot forge (docs/E2EE.md, "Contact key
// pins"). The server stores the pins (contact_keys), so on its own a pin is
// server trust: it could make one up or swap the key behind it. When the
// user pins or confirms a key, the browser computes a MAC over a short
// statement (the address, the primary fingerprint and the fingerprints of
// every subkey) with the pin key, and the server stores that tag as given
// (pinSig). The pin key comes from the account password's master key
// (kdf.ts deriveAccount, HKDF label "uplance/pin/v2"): it never leaves the
// browser, and nothing the server holds (an AK, a private key, an app
// password, a password it set itself) gives it.
//
// A row is
// - confirmed: its tag verifies over the key as stored now;
// - broken: its tag was made with this pin key but no longer fits the key
//   stored (subkeys stripped or swapped, another key): sending to the
//   address is blocked until the user confirms a key again;
// - unconfirmed: no tag, a tag of the old scheme (an OpenPGP signature), or
//   one made with another pin key (an earlier password): first-contact trust.
//
// No "@/" imports and no DOM: web/scripts/crypto-check.mjs runs it in Node.

import * as openpgp from "openpgp";
import type { PublicKey } from "openpgp";
import { keyHasAddress } from "./pgpmime.ts"; // .ts: Node runs this file directly

const enc = new TextEncoder();
const TAG_PREFIX = "upin2:";

/** A fingerprint as compared here: lowercase hex, nothing else. */
export function normalizeFingerprint(fp: string): string {
  return fp.replace(/[^0-9a-f]/gi, "").toLowerCase();
}

/** The statement a pin tag covers: the address, the primary key and every subkey. */
export function pinStatement(email: string, key: PublicKey): string {
  const subs = key.getSubkeys().map(s => normalizeFingerprint(s.getFingerprint())).sort();
  return `uplance-pin/v2\n${email.trim().toLowerCase()}\n${normalizeFingerprint(key.getFingerprint())}\n${subs.join(",")}\n`;
}

async function hmacKey(pinKey: Uint8Array): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey("raw", pinKey.slice(), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, "0")).join("");
const b64 = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b)));

/** Which pin key made a tag (not secret: an HMAC of a fixed label). */
async function pinKeyID(k: CryptoKey): Promise<string> {
  return hex(await globalThis.crypto.subtle.sign("HMAC", k, enc.encode("uplance/pin-key-id"))).slice(0, 16);
}

/** The tag of the pin of key for email: "upin2:<pin key id>:<base64 HMAC-SHA256>". */
export async function pinTag(pinKey: Uint8Array, email: string, key: PublicKey): Promise<string> {
  const k = await hmacKey(pinKey);
  return TAG_PREFIX + (await pinKeyID(k)) + ":" + b64(await globalThis.crypto.subtle.sign("HMAC", k, enc.encode(pinStatement(email, key))));
}

/** A stored pin, as GET /api/keys/contacts answers it. */
export type PinRow = { email: string; fingerprint: string; publicKey: string; pinSig?: string };

/** A pin the browser verified itself. */
export type ConfirmedPin = { email: string; fingerprint: string; key: PublicKey; armored: string };

export type PinCheck =
  | { state: "confirmed"; pin: ConfirmedPin }
  | { state: "broken"; fingerprint: string }
  | { state: "unconfirmed" };

/** Checks a stored row against the pin key (see the top of this file). */
export async function checkPin(row: PinRow, pinKey: Uint8Array | null | undefined): Promise<PinCheck> {
  const tag = row.pinSig ?? "";
  if (!pinKey || !tag.startsWith(TAG_PREFIX)) return { state: "unconfirmed" };
  const [id, mac] = tag.slice(TAG_PREFIX.length).split(":");
  const k = await hmacKey(pinKey);
  if (!id || !mac || id !== (await pinKeyID(k))) return { state: "unconfirmed" }; // another password's pin key
  const email = row.email.trim().toLowerCase();
  const broken = { state: "broken" as const, fingerprint: normalizeFingerprint(row.fingerprint) };
  let key: PublicKey;
  let raw: Uint8Array<ArrayBuffer>;
  try {
    key = await openpgp.readKey({ armoredKey: row.publicKey });
    raw = Uint8Array.from(atob(mac), c => c.charCodeAt(0));
  } catch {
    return broken;
  }
  const fp = normalizeFingerprint(key.getFingerprint());
  const ok = await globalThis.crypto.subtle.verify("HMAC", k, raw, enc.encode(pinStatement(email, key)));
  if (!ok || fp !== normalizeFingerprint(row.fingerprint) || !(await keyHasAddress(key, email))) return broken;
  return { state: "confirmed", pin: { email, fingerprint: fp, key, armored: row.publicKey } };
}

/** Whether key can be encrypted to now (not expired or revoked, with an encryption key). */
export async function canEncryptTo(key: PublicKey): Promise<boolean> {
  try {
    await key.getEncryptionKey();
    return true;
  } catch {
    return false;
  }
}

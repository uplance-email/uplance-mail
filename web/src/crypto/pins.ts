// Contact key pins the server cannot forge (docs/E2EE.md, "Contact key
// pins"). The server stores the pins (contact_keys), so on its own a pin is
// server trust: it could make one up or swap the key behind it. When the
// user pins or confirms a key, the browser signs a short statement with the
// account key: "uplance-pin/v1", the address, the fingerprint. The server
// stores that signature as given (pinSig). The browser counts a pin only
// when that signature verifies against the user's own keys, which it
// opened itself (their AAD binds them to the account), and when the stored
// key really has that fingerprint and a user ID with that address.
//
// No "@/" imports and no DOM: web/scripts/crypto-check.mjs runs it in Node.

import * as openpgp from "openpgp";
import type { PrivateKey, PublicKey } from "openpgp";
import { keyHasAddress } from "./pgpmime.ts"; // .ts: Node runs this file directly

/** A fingerprint as compared here: lowercase hex, nothing else. */
export function normalizeFingerprint(fp: string): string {
  return fp.replace(/[^0-9a-f]/gi, "").toLowerCase();
}

/** The statement a pin signature covers. */
export function pinStatement(email: string, fingerprint: string): string {
  return `uplance-pin/v1\n${email.trim().toLowerCase()}\n${normalizeFingerprint(fingerprint)}\n`;
}

/** Signs the pin of fingerprint for email with the user's key; armored. */
export async function signPin(email: string, fingerprint: string, key: PrivateKey): Promise<string> {
  const message = await openpgp.createMessage({ text: pinStatement(email, fingerprint) });
  return (await openpgp.sign({ message, signingKeys: key, detached: true, format: "armored" })) as string;
}

/** Whether armoredSignature is a good signature by one of own over the pin of fingerprint for email. */
export async function pinSignedBy(email: string, fingerprint: string, armoredSignature: string, own: PublicKey[]): Promise<boolean> {
  if (!armoredSignature || own.length === 0) return false;
  try {
    const signature = await openpgp.readSignature({ armoredSignature });
    const message = await openpgp.createMessage({ text: pinStatement(email, fingerprint) });
    const res = await openpgp.verify({ message, signature, verificationKeys: own, expectSigned: true });
    return res.signatures.length > 0;
  } catch {
    return false;
  }
}

/** A stored pin, as GET /api/keys/contacts answers it. */
export type PinRow = { email: string; fingerprint: string; publicKey: string; pinSig?: string };

/** A pin the browser verified itself. */
export type ConfirmedPin = { email: string; fingerprint: string; key: PublicKey; armored: string };

/**
 * The row as a confirmed pin, or null: the user's signature must cover its
 * address and fingerprint, and the key must have that fingerprint and a
 * user ID with that address.
 */
export async function confirmPin(row: PinRow, own: PublicKey[]): Promise<ConfirmedPin | null> {
  const email = row.email.trim().toLowerCase();
  const fp = normalizeFingerprint(row.fingerprint);
  if (!row.pinSig || !(await pinSignedBy(email, fp, row.pinSig, own))) return null;
  let key: PublicKey;
  try {
    key = await openpgp.readKey({ armoredKey: row.publicKey });
  } catch {
    return null;
  }
  if (normalizeFingerprint(key.getFingerprint()) !== fp || !keyHasAddress(key, email)) return null;
  return { email, fingerprint: fp, key, armored: row.publicKey };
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

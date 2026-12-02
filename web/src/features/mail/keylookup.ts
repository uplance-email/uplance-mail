// Recipient and sender keys for end-to-end mail (docs/E2EE.md, stage C).
// The server looks keys up (GET /api/keys/lookup: our users, WKD, the
// user's contact keys), so the recipient's domain never sees this browser.
// Answers are kept for the tab a few minutes.
//
// What the server answers is checked here, not trusted (pre-audit M1): a
// key must carry a user ID with exactly the address it is for and have the
// fingerprint answered; and a key counts as confirmed only when it is the
// user's own or a pin whose signature by the user's key this browser
// verified (crypto/pins.ts). The server's "pinned" flag is a hint only.

import { api, query } from "@/api";
import type { PublicKey } from "openpgp";
import { getKeyring, onKeyringChange } from "@/crypto/keys";
import { unlockedKeys } from "@/crypto/pgp";
import { keyHasAddress, readPublicKeys } from "@/crypto/pgpmime";
import { canEncryptTo, confirmPin, normalizeFingerprint, signPin, type ConfirmedPin } from "@/crypto/pins";
import { mailApi } from "./api";

/**
 * How far the browser itself vouches for a key: own (a key of this
 * account's keyring), confirmed (a pin the user signed), unconfirmed (only
 * the server says so: first contact, trust on first use).
 */
export type KeyTrust = "own" | "confirmed" | "unconfirmed";

/** GET /api/keys/lookup, with what the browser checked. */
export type KeyLookup = {
  found: boolean;
  usable: boolean;
  source?: "user" | "wkd" | "contact";
  fingerprint?: string;
  publicKey?: string;
  expired: boolean;
  revoked: boolean;
  userIds?: string[];
  /** The server's word that the user pinned this key; trust says what the browser verified. */
  pinned: boolean;
  /**
   * The user pinned a key for this address and another source offers a
   * different one. With source "user" or "wkd" the pinned key is answered
   * (and used); with source "contact" the pinned key is no longer usable
   * and the other one is answered.
   */
  mismatch?: { source: "user" | "wkd" | "contact"; fingerprint: string };
  /** Set by the browser for a usable key. */
  trust?: KeyTrust;
  /** The browser refused the key the server answered: no user ID with this address, or not the fingerprint answered. */
  refused?: boolean;
};

/** A row of GET /api/keys/contacts. */
export type ContactKey = {
  id: number;
  email: string;
  fingerprint: string;
  source: "imported" | "pinned";
  createdAt: string;
  publicKey: string;
  userIds: string[] | null;
  expired: boolean;
  revoked: boolean;
  usable: boolean;
  /** The user's signature over the pin (crypto/pins.ts); empty when not confirmed. */
  pinSig?: string;
};

const TTL = 5 * 60_000;
const cache = new Map<string, { at: number; p: Promise<KeyLookup> }>();

function rawLookup(k: string): Promise<KeyLookup> {
  const hit = cache.get(k);
  if (hit && Date.now() - hit.at < TTL) return hit.p;
  const p = api.get<KeyLookup>("/api/keys/lookup" + query({ email: k }));
  cache.set(k, { at: Date.now(), p });
  p.catch(() => cache.delete(k));
  return p;
}

/** The key for an address (cached for the tab; failures are not cached), checked here (checkLookup). */
export async function lookupKey(email: string): Promise<KeyLookup> {
  const k = email.trim().toLowerCase();
  return checkLookup(k, await rawLookup(k));
}

/** Forgets cached answers and pins (after a key was imported, pinned or removed). */
export function forgetLookups(): void {
  cache.clear();
  pinCache = null;
}

export const keysApi = {
  contacts: () => api.get<{ items: ContactKey[] }>("/api/keys/contacts").then(r => r.items),
  add: (publicKey: string, email?: string, source: "imported" | "pinned" = "imported") =>
    api.post<{ items: ContactKey[] }>("/api/keys/contacts", { publicKey, email, source }).then(r => { forgetLookups(); return r.items; }),
  remove: (id: number) => api.delete(`/api/keys/contacts/${id}`).then(() => forgetLookups()),
  pin: (id: number, pinSig: string) => api.put(`/api/keys/contacts/${id}/pin`, { pinSig }).then(() => forgetLookups()),
};

/** "ABCD 1234 …": a fingerprint in groups of four. */
export function formatFingerprint(fp: string): string {
  return fp.toUpperCase().replace(/[^0-9A-F]/g, "").replace(/(.{4})(?=.)/g, "$1 ");
}

// ── confirmed pins ─────────────────────────────────────────────────────────

let pinCache: { userId: number; p: Promise<Map<string, ConfirmedPin>> } | null = null;
onKeyringChange(() => {
  pinCache = null;
});

const ownPublicKeys = (): PublicKey[] => (getKeyring()?.keys ?? []).map(k => k.toPublic());

/**
 * The pins this browser verified itself, by address (lowercase). Empty
 * while the tab holds no key: nothing can be checked then.
 */
export function confirmedPins(): Promise<Map<string, ConfirmedPin>> {
  const kr = getKeyring();
  if (!kr?.keys.length) return Promise.resolve(new Map());
  if (pinCache?.userId === kr.userId) return pinCache.p;
  const own = ownPublicKeys();
  const p = keysApi.contacts().then(async rows => {
    const out = new Map<string, ConfirmedPin>();
    for (const r of rows) {
      const e = r.email.toLowerCase();
      if (out.has(e)) continue; // newest first; one key per address
      const pin = await confirmPin(r, own);
      if (pin) out.set(e, pin);
    }
    return out;
  });
  const entry = { userId: kr.userId, p };
  pinCache = entry;
  p.catch(() => {
    if (pinCache === entry) pinCache = null;
  });
  return p;
}

/** Whether a row of the contact list is a pin this browser verified. */
export async function isConfirmedRow(row: ContactKey): Promise<boolean> {
  return (await confirmPin(row, ownPublicKeys())) !== null;
}

/** How far the browser vouches for the key with fingerprint fp for email. */
export async function keyTrust(email: string, fp: string): Promise<KeyTrust> {
  const want = normalizeFingerprint(fp);
  if (!want) return "unconfirmed";
  if (ownPublicKeys().some(k => normalizeFingerprint(k.getFingerprint()) === want)) return "own";
  const pin = (await confirmedPins().catch(() => new Map<string, ConfirmedPin>())).get(email.trim().toLowerCase());
  return pin?.fingerprint === want ? "confirmed" : "unconfirmed";
}

/**
 * Checks a lookup answer for email in the browser:
 * - the key must parse, have the fingerprint answered and a user ID with
 *   exactly this address, else it is refused (not usable, refused set);
 * - a confirmed pin (the user's signature, crypto/pins.ts) for the address
 *   wins over whatever the server answered, while it can be encrypted to,
 *   and a different answered key is named as a mismatch;
 * - trust says whether the key used is the user's own, confirmed, or only
 *   the server's word (first contact).
 */
async function checkLookup(email: string, r: KeyLookup): Promise<KeyLookup> {
  let out: KeyLookup = { ...r, trust: undefined, refused: undefined };
  if (r.found && r.publicKey) {
    const [k] = await readPublicKeys([r.publicKey]);
    if (!k || !keyHasAddress(k, email) || (r.fingerprint && normalizeFingerprint(k.getFingerprint()) !== normalizeFingerprint(r.fingerprint))) {
      out = { ...out, usable: false, publicKey: undefined, refused: true };
    }
  }
  const pin = (await confirmedPins().catch(() => new Map<string, ConfirmedPin>())).get(email);
  const answered = out.found && out.publicKey && out.fingerprint ? normalizeFingerprint(out.fingerprint) : "";
  if (pin && pin.fingerprint !== answered) {
    if (await canEncryptTo(pin.key)) {
      return {
        found: true, usable: true, source: "contact", fingerprint: pin.fingerprint, publicKey: pin.armored,
        expired: false, revoked: false, userIds: out.userIds, pinned: true, trust: "confirmed",
        ...(answered ? { mismatch: { source: out.source ?? "contact", fingerprint: answered } } : {}),
      };
    }
    // The confirmed key can no longer be used: say so beside whatever is answered.
    out = { ...out, mismatch: { source: "contact", fingerprint: pin.fingerprint } };
  }
  if (out.usable && out.publicKey && out.fingerprint) out.trust = await keyTrust(email, out.fingerprint);
  return out;
}

/**
 * Pins the key with fingerprint fp for email after the user confirmed it:
 * stores it (if it is not stored yet) and signs the pin with the account
 * key. armored must carry that fingerprint and a user ID with the address;
 * the caller has asked about replacing another key (409 key_exists comes
 * back as it is).
 */
export async function confirmKey(email: string, armored: string, fp: string, replace = false): Promise<void> {
  const e = email.trim().toLowerCase();
  const want = normalizeFingerprint(fp);
  const [k] = await readPublicKeys([armored]);
  if (!k || normalizeFingerprint(k.getFingerprint()) !== want || !keyHasAddress(k, e)) throw new Error("This key is not the one shown for " + e);
  const [mine] = await unlockedKeys(true);
  const rows = replace
    ? (await api.post<{ items: ContactKey[] }>("/api/keys/contacts", { publicKey: armored, email: e, source: "pinned", replace: true })).items
    : await keysApi.add(armored, e, "pinned");
  const row = rows.find(r => r.email.toLowerCase() === e && normalizeFingerprint(r.fingerprint) === want);
  if (!row) throw new Error("The key was not stored for " + e);
  await keysApi.pin(row.id, await signPin(e, want, mine));
}

/** Signs the pin of a stored row (a key imported or pinned before pins were signed). */
export async function confirmRow(row: ContactKey): Promise<void> {
  const [k] = await readPublicKeys([row.publicKey]);
  const fp = normalizeFingerprint(row.fingerprint);
  if (!k || normalizeFingerprint(k.getFingerprint()) !== fp || !keyHasAddress(k, row.email)) throw new Error("This key does not match its address");
  const [mine] = await unlockedKeys(true);
  await keysApi.pin(row.id, await signPin(row.email, fp, mine));
}

let ownAddresses: Promise<Set<string>> | null = null;

function myAddresses(): Promise<Set<string>> {
  ownAddresses ??= mailApi.identities().then(list => new Set(list.map(i => i.email.toLowerCase())), () => {
    ownAddresses = null;
    return new Set<string>();
  });
  return ownAddresses;
}

/**
 * The keys that may sign for an address: the lookup's key, the user's
 * contact keys of it, and for the user's own addresses the keys of this
 * tab's keyring (the Sent copies). A key only counts for its address: one
 * whose user IDs do not name it exactly is dropped here, whatever the
 * server answered (openSecureMime checks the same again). Whether a good
 * signature is shown as verified depends on keyTrust (clientmsg.ts).
 */
export async function signerKeys(email: string): Promise<PublicKey[]> {
  const e = email.trim().toLowerCase();
  if (!e) return [];
  const armored: string[] = [];
  const [found, contacts, mine] = await Promise.all([
    lookupKey(e).catch(() => null),
    keysApi.contacts().catch(() => [] as ContactKey[]),
    myAddresses(),
  ]);
  if (found?.found && found.publicKey) armored.push(found.publicKey);
  for (const c of contacts) if (c.email.toLowerCase() === e) armored.push(c.publicKey);
  const keys = await readPublicKeys(armored);
  if (mine.has(e)) for (const k of getKeyring()?.keys ?? []) keys.push(k.toPublic());
  return keys.filter(k => keyHasAddress(k, e));
}

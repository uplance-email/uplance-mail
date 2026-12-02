// Recipient and sender keys for end-to-end mail (docs/E2EE.md, stage C).
// The server looks keys up (GET /api/keys/lookup: our users, WKD, the
// user's contact keys), so the recipient's domain never sees this browser.
// Answers are kept for the tab a few minutes.
//
// What the server answers is checked here, not trusted (pre-audit M1 and
// its review): the fingerprint is always the parsed key's own, a key must
// carry a self-certified user ID with exactly the address it is for, and a
// key counts as confirmed only when it is the user's own (for the user's
// own addresses) or a pin whose tag this browser verified with the pin key
// (crypto/pins.ts). A pin that no longer fits its stored key blocks the
// address until the user confirms a key again. The server's "pinned" flag
// is a hint only.

import { api, query } from "@/api";
import type { PublicKey } from "openpgp";
import { getKeyring, onKeyringChange } from "@/crypto/keys";
import { keyHasAddress, keysWithAddress, readPublicKeys } from "@/crypto/pgpmime";
import { canEncryptTo, checkPin, normalizeFingerprint, pinTag, type PinCheck } from "@/crypto/pins";
import { mailApi } from "./api";
import { t } from "./i18nE2ee";

/**
 * How far the browser itself vouches for a key: own (a key of this
 * account's keyring, for one of the user's own addresses), confirmed (a pin
 * the user made), unconfirmed (only the server says so: first contact).
 */
export type KeyTrust = "own" | "confirmed" | "unconfirmed";

/** GET /api/keys/lookup, with what the browser checked. */
export type KeyLookup = {
  found: boolean;
  usable: boolean;
  source?: "user" | "wkd" | "contact";
  /** Always the parsed key's own fingerprint (lowercase hex), never only the server's word. */
  fingerprint?: string;
  publicKey?: string;
  expired: boolean;
  revoked: boolean;
  userIds?: string[];
  /** The server's word that the user pinned this key; trust says what the browser verified. */
  pinned: boolean;
  /**
   * The user's confirmed key for this address and the key another source
   * offers differ: the confirmed key is used (source "user" or "wkd": the
   * other one is named here).
   */
  mismatch?: { source: "user" | "wkd" | "contact"; fingerprint: string };
  /** Set by the browser for every usable key. */
  trust?: KeyTrust;
  /** The browser refused the key the server answered: no self-certified user ID with this address, or not the fingerprint answered. */
  refused?: boolean;
  /**
   * The address has a confirmed pin that cannot be used: its stored key no
   * longer fits the pin ("changed": subkeys stripped or swapped, another
   * key) or can no longer be encrypted to ("unusable"). Nothing is
   * encrypted to this address until the user confirms a key again; offered
   * is the key the server answers now, to compare and confirm.
   */
  pinProblem?: "changed" | "unusable";
  offered?: { publicKey: string; fingerprint: string };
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
  /** The pin's tag (crypto/pins.ts); empty when not confirmed. */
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

// ── pins ───────────────────────────────────────────────────────────────────

let pinCache: { userId: number; p: Promise<Map<string, PinCheck>> } | null = null;
onKeyringChange(() => {
  pinCache = null;
});

const ownPublicKeys = (): PublicKey[] => (getKeyring()?.keys ?? []).map(k => k.toPublic());

/**
 * The state of each address's pin (newest row per address), as this
 * browser checks it with the pin key. Empty while the tab holds no pin key:
 * nothing can be checked then (every key is first contact).
 */
export function pinStates(): Promise<Map<string, PinCheck>> {
  const kr = getKeyring();
  if (!kr?.pinKey) return Promise.resolve(new Map());
  if (pinCache?.userId === kr.userId) return pinCache.p;
  const pinKey = kr.pinKey;
  const p = keysApi.contacts().then(async rows => {
    const out = new Map<string, PinCheck>();
    for (const r of rows) {
      const e = r.email.toLowerCase();
      if (out.has(e)) continue; // newest first; one key per address
      out.set(e, await checkPin(r, pinKey));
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

/** How this browser sees a row of the contact list. */
export async function rowState(row: ContactKey): Promise<PinCheck["state"]> {
  return (await checkPin(row, getKeyring()?.pinKey)).state;
}

/** How far the browser vouches for the key with fingerprint fp for email. */
export async function keyTrust(email: string, fp: string): Promise<KeyTrust> {
  const want = normalizeFingerprint(fp);
  const e = email.trim().toLowerCase();
  if (!want) return "unconfirmed";
  // Own: a key of this keyring, and only for the user's own addresses.
  if (ownPublicKeys().some(k => normalizeFingerprint(k.getFingerprint()) === want) && (await myAddresses()).has(e)) return "own";
  const st = (await pinStates().catch(() => new Map<string, PinCheck>())).get(e);
  return st?.state === "confirmed" && st.pin.fingerprint === want ? "confirmed" : "unconfirmed";
}

/**
 * Checks a lookup answer for email in the browser:
 * - the key must parse, carry a self-certified user ID with exactly this
 *   address and, if the server named a fingerprint, have that one; the
 *   fingerprint used from here on is always the parsed key's own;
 * - a confirmed pin wins over whatever the server answered, while it can be
 *   encrypted to; a confirmed pin that cannot be used, or a pin whose stored
 *   key no longer fits it, blocks the address (pinProblem);
 * - trust is set for every usable key.
 */
async function checkLookup(email: string, r: KeyLookup): Promise<KeyLookup> {
  let out: KeyLookup = { ...r, trust: undefined, refused: undefined, pinProblem: undefined, offered: undefined };
  if (r.found && r.publicKey) {
    const [k] = await readPublicKeys([r.publicKey]);
    const fp = k ? normalizeFingerprint(k.getFingerprint()) : "";
    if (!k || !(await keyHasAddress(k, email)) || (r.fingerprint && normalizeFingerprint(r.fingerprint) !== fp)) {
      out = { ...out, usable: false, publicKey: undefined, fingerprint: undefined, refused: true };
    } else {
      out.fingerprint = fp;
    }
  } else {
    out.fingerprint = undefined;
  }
  const answered = out.found && out.publicKey && out.fingerprint ? out.fingerprint : "";
  const offered = answered ? { publicKey: out.publicKey!, fingerprint: answered } : undefined;
  const st = (await pinStates().catch(() => new Map<string, PinCheck>())).get(email);
  if (st?.state === "broken") {
    return { ...out, usable: false, publicKey: undefined, pinProblem: "changed", offered, mismatch: { source: "contact", fingerprint: st.fingerprint } };
  }
  if (st?.state === "confirmed") {
    if (!(await canEncryptTo(st.pin.key))) {
      return { ...out, usable: false, publicKey: undefined, pinProblem: "unusable", offered, mismatch: { source: "contact", fingerprint: st.pin.fingerprint } };
    }
    return {
      found: true, usable: true, source: "contact", fingerprint: st.pin.fingerprint, publicKey: st.pin.armored,
      expired: false, revoked: false, userIds: out.userIds, pinned: true, trust: "confirmed",
      ...(answered && answered !== st.pin.fingerprint ? { mismatch: { source: out.source ?? "contact", fingerprint: answered } } : {}),
    };
  }
  if (out.usable && out.publicKey && out.fingerprint) out.trust = await keyTrust(email, out.fingerprint);
  return out;
}

/** The pin key, or an error that says how to get it (an unlock with the password). */
function needPinKey(): Uint8Array {
  const k = getKeyring()?.pinKey;
  if (!k) throw new Error(t("key.needPassword"));
  return k;
}

/**
 * Pins the key with fingerprint fp for email after the user confirmed it:
 * stores it (if it is not stored yet) and tags the pin with the pin key.
 * armored must carry that fingerprint and a self-certified user ID with the
 * address; the caller has asked about replacing another key (409 key_exists
 * comes back as it is).
 */
export async function confirmKey(email: string, armored: string, fp: string, replace = false): Promise<void> {
  const e = email.trim().toLowerCase();
  const want = normalizeFingerprint(fp);
  const pinKey = needPinKey();
  const [k] = await readPublicKeys([armored]);
  if (!k || normalizeFingerprint(k.getFingerprint()) !== want || !(await keyHasAddress(k, e))) throw new Error("This key is not the one shown for " + e);
  const rows = replace
    ? (await api.post<{ items: ContactKey[] }>("/api/keys/contacts", { publicKey: armored, email: e, source: "pinned", replace: true })).items
    : await keysApi.add(armored, e, "pinned");
  const row = rows.find(r => r.email.toLowerCase() === e && normalizeFingerprint(r.fingerprint) === want);
  if (!row) throw new Error("The key was not stored for " + e);
  // The tag covers the key as the user saw it (k), not what the server stored.
  await keysApi.pin(row.id, await pinTag(pinKey, e, k));
}

/** Tags the pin of a stored row (one imported here, or pinned before). */
export async function confirmRow(row: ContactKey, seen?: PublicKey): Promise<void> {
  const pinKey = needPinKey();
  const [k] = seen ? [seen] : await readPublicKeys([row.publicKey]);
  const fp = normalizeFingerprint(row.fingerprint);
  if (!k || normalizeFingerprint(k.getFingerprint()) !== fp || !(await keyHasAddress(k, row.email))) throw new Error("This key does not match its address");
  await keysApi.pin(row.id, await pinTag(pinKey, row.email, k));
}

/**
 * After a password change: the pins the old pin key made, tagged again
 * with the new one (both derived here). Pins that do not verify with the
 * old key stay as they are (unconfirmed under the new key).
 */
export async function retagPins(oldKey: Uint8Array, newKey: Uint8Array): Promise<void> {
  for (const r of await keysApi.contacts()) {
    const st = await checkPin(r, oldKey);
    if (st.state === "confirmed") await keysApi.pin(r.id, await pinTag(newKey, st.pin.email, st.pin.key));
  }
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
 * without a self-certified user ID naming it exactly is dropped here,
 * whatever the server answered (openSecureMime checks the same again).
 * Whether a good signature is shown as verified depends on keyTrust
 * (clientmsg.ts).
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
  return keysWithAddress(keys, e);
}

// Recipient and sender keys for end-to-end mail (docs/E2EE.md, stage C).
// The server looks keys up (GET /api/keys/lookup: our users, WKD, the
// user's contact keys), so the recipient's domain never sees this browser.
// Answers are kept for the tab a few minutes.

import { api, query } from "@/api";
import type { PublicKey } from "openpgp";
import { getKeyring } from "@/crypto/keys";
import { keyHasAddress, readPublicKeys } from "@/crypto/pgpmime";
import { mailApi } from "./api";

/** GET /api/keys/lookup. */
export type KeyLookup = {
  found: boolean;
  usable: boolean;
  source?: "user" | "wkd" | "contact";
  fingerprint?: string;
  publicKey?: string;
  expired: boolean;
  revoked: boolean;
  userIds?: string[];
  pinned: boolean;
  /**
   * The user pinned a key for this address and another source offers a
   * different one. With source "user" or "wkd" the pinned key is answered
   * (and used); with source "contact" the pinned key is no longer usable
   * and the other one is answered.
   */
  mismatch?: { source: "user" | "wkd" | "contact"; fingerprint: string };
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
};

const TTL = 5 * 60_000;
const cache = new Map<string, { at: number; p: Promise<KeyLookup> }>();

/** The key for an address (cached for the tab; failures are not cached). */
export function lookupKey(email: string): Promise<KeyLookup> {
  const k = email.trim().toLowerCase();
  const hit = cache.get(k);
  if (hit && Date.now() - hit.at < TTL) return hit.p;
  const p = api.get<KeyLookup>("/api/keys/lookup" + query({ email: k }));
  cache.set(k, { at: Date.now(), p });
  p.catch(() => cache.delete(k));
  return p;
}

/** Forgets cached answers (after a key was imported, pinned or removed). */
export function forgetLookups(): void {
  cache.clear();
}

export const keysApi = {
  contacts: () => api.get<{ items: ContactKey[] }>("/api/keys/contacts").then(r => r.items),
  add: (publicKey: string, email?: string, source: "imported" | "pinned" = "imported") =>
    api.post<{ items: ContactKey[] }>("/api/keys/contacts", { publicKey, email, source }).then(r => { forgetLookups(); return r.items; }),
  remove: (id: number) => api.delete(`/api/keys/contacts/${id}`).then(() => forgetLookups()),
};

/** "ABCD 1234 …": a fingerprint in groups of four. */
export function formatFingerprint(fp: string): string {
  return fp.toUpperCase().replace(/[^0-9A-F]/g, "").replace(/(.{4})(?=.)/g, "$1 ");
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
 * server answered (openSecureMime checks the same again).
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

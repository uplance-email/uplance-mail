// User IDs for the paired address (docs/E2EE.md): whenever the mailbox gets
// unlocked in this tab, the account key gets a user ID for the paired
// partner of its sign-up address (name@uplance.email for name@uplance.cloud)
// if it does not carry one yet. The mail worker derives that address from
// the key itself and signs it (mailworker.ts certifyUserIDs, uids.ts); what
// the server lists is only a hint whether the partner is active. Other
// addresses, identities and hide-my-email aliases are never signed, and the
// server refuses them. The public key goes up with PUT /api/keys/public. A quiet background step: idempotent, no toast; a
// failure is logged and tried again at the next unlock.

import { api } from "@/api/client";
import { b64, unb64 } from "./kdf";
import { getKeyring, onKeyringChange } from "./keys";

/** GET /api/keys/user-ids (internal/accounts KeyUserIDsDTO). */
export type KeyUserIDs = {
  hasKey: boolean;
  fingerprint?: string;
  /** The stored public key, binary in base64. */
  publicKey?: string;
  /** Addresses the key's user IDs carry. */
  userIds: string[];
  /** The addresses a user ID may carry: the sign-up address and its paired partner. */
  addresses: string[];
  /** User IDs a key may have at most. */
  max: number;
};

/** Addresses of the account the key does not carry yet (within the limit). */
export function missingUserIDs(s: KeyUserIDs): string[] {
  const room = Math.max(0, s.max - s.userIds.length);
  return s.addresses.filter(a => !s.userIds.includes(a)).slice(0, room);
}

let state: { userId: number; data: KeyUserIDs } | null = null;
const listeners = new Set<() => void>();

function publish(userId: number, data: KeyUserIDs) {
  state = { userId, data };
  for (const fn of [...listeners]) fn();
}

/** The last answer for userId (null before the first). */
export function keyUserIDs(userId: number): KeyUserIDs | null {
  return state?.userId === userId ? state.data : null;
}

/** Calls fn when the answer changes; returns the unsubscribe function. */
export function onKeyUserIDs(fn: () => void): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

/** Loads the answer for the settings view (does not add anything). */
export async function loadKeyUserIDs(userId: number): Promise<KeyUserIDs> {
  const s = await api.get<KeyUserIDs>("/api/keys/user-ids");
  publish(userId, s);
  return s;
}

/** userId:fingerprint whose user IDs are complete as far as this tab knows. */
const done = new Set<string>();
let running: Promise<void> | null = null;

/** Adds the missing user IDs now, if the tab holds the keyring. Never throws. */
export function syncKeyUserIDs(): Promise<void> {
  running ??= run().catch(e => console.warn("key user IDs not updated; trying again at the next unlock", e))
    .finally(() => { running = null; });
  return running;
}

async function run(): Promise<void> {
  const kr = getKeyring();
  if (!kr?.keys.length) return;
  const s = await loadKeyUserIDs(kr.userId);
  if (!s.hasKey || !s.fingerprint || !s.publicKey) return;
  const id = `${kr.userId}:${s.fingerprint}`;
  if (done.has(id)) return;
  const missing = missingUserIDs(s);
  if (missing.length === 0) {
    done.add(id);
    return;
  }
  // Loaded only when there is something to sign (OpenPGP.js stays out of the main chunk).
  const { certifyUserIDs } = await import("./mailworker");
  // The worker derives the address itself (uids.ts); s.addresses is only a
  // hint whether the server has the partner active.
  const res = await certifyUserIDs(s.fingerprint, unb64(s.publicKey), s.addresses);
  if (getKeyring()?.userId !== kr.userId) return; // signed out or switched meanwhile
  if (res) publish(kr.userId, await api.put<KeyUserIDs>("/api/keys/public", { fingerprint: s.fingerprint, publicKey: b64(res.key) }));
  done.add(id);
}

let lastUser = 0;
onKeyringChange(() => {
  const kr = getKeyring();
  if (!kr) {
    // Locked or signed out: the next unlock checks again.
    done.clear();
    lastUser = 0;
    return;
  }
  if (kr.userId !== lastUser) state = null;
  lastUser = kr.userId;
  void syncKeyUserIDs();
});

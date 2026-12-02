// The signed-in user's unlocked OpenPGP keys in the browser (docs/E2EE.md,
// stage B). Written by the sign-in / unlock code (features/keys, api
// session); read by everything that decrypts or signs (mail reader, list,
// search, compose). The keys never leave the page: the server only ever sees
// them wrapped.

import type { PrivateKey } from "openpgp";

export type ClientKeyring = {
  userId: number;
  /** Decrypted private keys of every unlocked generation, newest first. */
  keys: PrivateKey[];
};

let current: ClientKeyring | null = null;
const listeners = new Set<() => void>();

/** The unlocked keyring, or null when this tab holds no key. */
export function getKeyring(): ClientKeyring | null {
  return current;
}

/** Sets (or with null clears, e.g. at sign-out) the keyring and tells every listener. */
export function setKeyring(k: ClientKeyring | null): void {
  current = k;
  for (const fn of [...listeners]) fn();
}

/** Calls fn whenever the keyring changes; returns the unsubscribe function. */
export function onKeyringChange(fn: () => void): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

let requester: () => Promise<boolean> = async () => false;

/**
 * Asks the user to unlock (password or recovery key). Resolves true once the
 * keyring is set, false if they cancel. The unlock dialog installs the real
 * implementation with setUnlockRequester.
 */
export function requestUnlock(): Promise<boolean> {
  return requester();
}

export function setUnlockRequester(fn: () => Promise<boolean>): void {
  requester = fn;
}

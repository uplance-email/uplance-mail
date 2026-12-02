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
  /**
   * The MAC key of contact key pins (pins.ts): derived from the account
   * password's master key, so present only after an unlock with the current
   * password (or a reload of such a tab). Never sent to the server.
   */
  pinKey?: Uint8Array;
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

/** A question the crypto code asks the user (the app's own confirm dialog). */
export type ConfirmRequest = { title: string; body: string; ok: string; danger?: boolean };

let confirmer: ((r: ConfirmRequest) => Promise<boolean>) | null = null;

/**
 * Asks the user through the app's in-page dialog (never window.confirm:
 * some webviews answer it with false without showing anything). False when
 * no dialog is registered or it fails: every caller then refuses.
 */
export async function requestConfirm(r: ConfirmRequest): Promise<boolean> {
  if (!confirmer) return false;
  try {
    return (await confirmer(r)) === true;
  } catch {
    return false;
  }
}

/** Installs (or with null removes) the dialog requestConfirm uses; the app does so once (UnlockDialog.tsx). */
export function setConfirmer(fn: ((r: ConfirmRequest) => Promise<boolean>) | null): void {
  confirmer = fn;
}

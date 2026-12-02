// The account's encryption state (GET /api/keys/status), shared by the
// reminder in the app shell and Settings, Encryption: loaded once per user
// and tab, and updated by whatever changes it.

import { useCallback, useEffect, useState } from "react";
import { api, useSession } from "@/api";

/** GET /api/keys/status (internal/accounts KeysStatusDTO). */
export type KeyStatus = {
  /** The account has an active key: new mail is sealed. */
  enabled: boolean;
  fingerprint?: string;
  createdAt?: string;
  generations: number;
  recoveryConfirmed: boolean;
  /** IMAP, SMTP, CardDAV and CalDAV logins are allowed. */
  mailApps: boolean;
  /** This session holds the key (sealed mail is readable). */
  unlocked: boolean;
  /** Messages the background job has still to seal, of total. */
  sealedPending: number;
  total: number;
};

let cache: { userId: number; status: KeyStatus } | null = null;
const subscribers = new Set<() => void>();

/** Stores a status answer (from any /api/keys call) and updates every view. */
export function setKeyStatus(userId: number, status: KeyStatus) {
  cache = { userId, status };
  for (const fn of [...subscribers]) fn();
}

/** Reads the status again. */
export async function loadKeyStatus(userId: number): Promise<KeyStatus> {
  const s = await api.get<KeyStatus>("/api/keys/status");
  setKeyStatus(userId, s);
  return s;
}

/** The signed-in user's encryption status (null while loading or when it failed). */
export function useKeyStatus() {
  const session = useSession();
  const userId = session.status === "authenticated" ? session.user.id : 0;
  const [, render] = useState(0);
  useEffect(() => {
    const fn = () => render(n => n + 1);
    subscribers.add(fn);
    if (!userId) cache = null; // signed out: the next sign-in (even the same user) loads afresh
    else if (cache?.userId !== userId) void loadKeyStatus(userId).catch(() => undefined);
    return () => { subscribers.delete(fn); };
  }, [userId]);
  const reload = useCallback(() => (userId ? loadKeyStatus(userId) : Promise.reject(new Error("signed out"))), [userId]);
  const set = useCallback((s: KeyStatus) => setKeyStatus(userId, s), [userId]);
  return { status: cache && cache.userId === userId ? cache.status : null, reload, set };
}

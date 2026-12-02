// Who is signed in. One provider at the root (App.tsx); pages read it with
// useSession / useUser (useCan for permissions) and guard themselves with
// RequireAuth / RequireStaff(perm) / RequireAdmin /
// RequireAnonymous in their feature's routes.tsx. Signing in itself lives in
// features/auth (LoginPage posts /api/auth/login and adopt()s the result,
// since it may first need a second factor).

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { Navigate, useLocation } from "react-router";
import { lazyGroup } from "@/app/lazy";
import { Spinner } from "@/components/ui";
import { accountSlot, freeSlot, switchAccount, takeAccountTag } from "./account";
import { api, isApiError, onPasswordChangeRequired, onUnauthorized, setCsrfToken, signedOut } from "./client";
import { closeEvents, reopenEvents } from "./events";
import { forgetKeys, restoreKeys, setTabUser, type KeyMaterial } from "@/crypto/unlock";
// Adds the paired address's user ID to the account key at every unlock.
import "@/crypto/uidsync";
import { keySetupProblem } from "@/features/keys/keyFailure";
import { HOME_PATH, nextPath } from "./nextPath";
import { tidyServiceWorker } from "./serviceWorker";

/** One account signed in in this browser (internal/httpapi.AccountSlotDTO). */
export type SignedInAccount = {
  slot: number;
  id: number;
  email: string;
  displayName: string;
  /** Unread messages in the inbox. */
  unread: number;
  /** The account has a team role. */
  staff: boolean;
  passwordChangeRequired?: boolean;
  /** The account's opaque tag in Web Push payloads (internal/notify accountTag). */
  pushTag?: string;
};

export type AccountList = { accounts: SignedInAccount[]; max: number };

/**
 * The accounts signed in in this browser, one per slot (GET
 * /api/auth/accounts: names and unread counts only; looking keeps no
 * session alive). Without several accounts (the desktop app for now) only
 * this page's.
 */
export async function listAccounts(): Promise<AccountList> {
  const l = await api.get<AccountList>("/api/auth/accounts");
  return { accounts: Array.isArray(l?.accounts) ? l.accounts : [], max: l?.max ?? 1 };
}

/** Whether accounts other than this page's are signed in in this browser (false when unsure). */
async function othersSignedIn(): Promise<boolean> {
  try {
    return (await listAccounts()).accounts.some(a => a.slot !== accountSlot());
  } catch {
    return false;
  }
}

/**
 * A page opened from a push notification (?for=<tag>, public/sw.js): goes
 * to the slot that holds the account the push was for, or to the sign-in
 * page in a free slot when this browser is not signed in to it, and then on
 * to the page. True when the page is being loaded again.
 */
async function followAccountTag(tag: string): Promise<boolean> {
  let list: AccountList;
  try {
    list = await listAccounts();
  } catch {
    return false;
  }
  const path = location.pathname + location.search + location.hash;
  const hit = list.accounts.find(a => a.pushTag === tag);
  if (hit) {
    if (hit.slot === accountSlot()) return false;
    switchAccount(hit.slot, path);
    return true;
  }
  const free = freeSlot(list.accounts.map(a => a.slot));
  if (free === null) return false;
  switchAccount(free, "/login?next=" + encodeURIComponent(path));
  return true;
}

// The account a push subscription belongs to, for the service worker
// (public/sw.js pushsubscriptionchange: it registers a rotated subscription
// again for that account's slot only). A Cache Storage entry, since a
// service worker has no localStorage; it holds the account's opaque push
// tag and nothing else.
const PUSH_OWNER_CACHE = "uplance-push";
const PUSH_OWNER_PATH = "/push-owner";

async function rememberPushOwner(on: boolean): Promise<void> {
  if (typeof caches === "undefined") return;
  try {
    if (!on) {
      await caches.delete(PUSH_OWNER_CACHE);
      return;
    }
    const me = (await listAccounts()).accounts.find(a => a.slot === accountSlot());
    if (!me?.pushTag) return;
    const c = await caches.open(PUSH_OWNER_CACHE);
    await c.put(PUSH_OWNER_PATH, new Response(me.pushTag, { headers: { "Content-Type": "text/plain" } }));
  } catch {
    // no Cache Storage: a rotated subscription is registered again from the settings page
  }
}

/** This browser's Web Push subscription (features/settings/notifications/push.ts), if any. */
async function browserPush(): Promise<PushSubscription | null> {
  if (import.meta.env.VITE_DESKTOP === "1") return null; // the desktop app notifies natively
  if (!window.isSecureContext || !("serviceWorker" in navigator) || !("PushManager" in window)) return null;
  const reg = await navigator.serviceWorker.getRegistration("/");
  return reg ? reg.pushManager.getSubscription() : null;
}

/** Settles after ms at the latest: a slow push service never holds up a sign-out. */
function atMost(p: Promise<unknown>, ms: number): Promise<void> {
  return Promise.race([p.then(() => undefined, () => undefined), new Promise<void>(r => setTimeout(r, ms))]);
}

/**
 * Push notifications name the sender and the subject, so they must not
 * outlive the session in a browser someone else uses next. At sign-out the
 * server forgets this browser (by endpoint, while the session still
 * exists) and the browser unsubscribes, which ends the endpoint at the push
 * service too: even a server row left behind can no longer reach it.
 */
async function signOutPush(all = false): Promise<void> {
  const sub = await browserPush();
  if (!sub) {
    setPushBound(false);
    return;
  }
  await api.post("/api/notifications/push/unsubscribe", { endpoint: sub.endpoint }).catch(() => undefined);
  // The browser has one subscription for all its accounts: while another
  // account stays signed in here, it may be that one's; the server no
  // longer sends this account's pushes to it.
  if (!all && await othersSignedIn()) return;
  setPushBound(false);
  await sub.unsubscribe().catch(() => undefined);
}

/**
 * Set while this browser's subscription is registered by this app version
 * (features/settings/notifications/push.ts). Absent with a subscription: it
 * was made before the server bound subscriptions to sessions (syncPush).
 */
const PUSH_BOUND_KEY = "uplance.push.bound";

export function setPushBound(on: boolean): void {
  void rememberPushOwner(on);
  try {
    if (on) localStorage.setItem(PUSH_BOUND_KEY, "1");
    else localStorage.removeItem(PUSH_BOUND_KEY);
  } catch {
    // no localStorage: a reload then only rebinds registered subscriptions
  }
}

function pushBound(): boolean {
  try {
    return localStorage.getItem(PUSH_BOUND_KEY) !== null;
  } catch {
    return true;
  }
}

/**
 * A push subscription belongs to the web session that registered it
 * (internal/notify, migrations/0002), so this browser's one is registered
 * again for the current session:
 *   - at a sign-in, one the account does not own belongs to whoever used
 *     the browser before (their session ended without a sign-out here): it
 *     is ended, so their notifications stop arriving; one it owns is bound
 *     to the new session;
 *   - at an app load, the subscription was owned at sign-in or made since:
 *     while permission is granted it is bound to this session again. One
 *     the server no longer has is registered again only if it predates
 *     session binding (the upgrade dropped those rows); otherwise it was
 *     removed on purpose (another device, a session end) and stays off.
 */
async function syncPush(signIn: boolean): Promise<void> {
  const sub = await browserPush();
  if (!sub) return;
  const info = await api.get<{ available: boolean; devices: { endpoint: string; label: string }[] }>("/api/notifications/push");
  const own = info.devices.find(d => d.endpoint === sub.endpoint);
  if (signIn && !own) {
    // Another account of this browser may own it (adding an account): it stays.
    if (await othersSignedIn()) return;
    setPushBound(false);
    await sub.unsubscribe();
    return;
  }
  if (!own && pushBound()) return;
  if (!info.available || !("Notification" in window) || Notification.permission !== "granted") return;
  const j = sub.toJSON();
  await api.post("/api/notifications/push/subscriptions", { endpoint: j.endpoint, keys: j.keys, label: own?.label ?? "" });
  setPushBound(true);
}

/** A team role (users.staff_role): "" for customers. */
export type StaffRole = "" | "support" | "moderator" | "admin" | "owner";

/**
 * What a staff route needs (store.Perm): "users" look accounts up, "support"
 * the desk and helping customers, "moderate" abuse and spam, "admin" running
 * the platform, "owner" the team's top (admins, the handover).
 */
export type Perm = "users" | "support" | "moderate" | "admin" | "owner";

/** The roles in rising rank (support and moderator are peers). */
export const STAFF_ROLES: readonly Exclude<StaffRole, "">[] = ["support", "moderator", "admin", "owner"];

/** What a role grants (store.User.Can): owner all; admin all but owner; moderator users + moderate; support users + support. */
export function rolePerms(role: StaffRole | undefined): Perm[] {
  switch (role) {
    case "owner": return ["users", "support", "moderate", "admin", "owner"];
    case "admin": return ["users", "support", "moderate", "admin"];
    case "moderator": return ["users", "moderate"];
    case "support": return ["users", "support"];
  }
  return [];
}

/** Rank for acting on each other's accounts (store.StaffRank): owner 3, admin 2, support and moderator 1, customers 0. */
export function staffRank(role: StaffRole | undefined): number {
  return role === "owner" ? 3 : role === "admin" ? 2 : role === "support" || role === "moderator" ? 1 : 0;
}

/** Whether the user may use perm now (the effective permissions of /api/me). */
export function can(user: Pick<User, "permissions"> | null | undefined, perm: Perm): boolean {
  return !!user?.permissions?.includes(perm);
}

/**
 * Whether the user may change target's account through staff tools
 * (store.User.MayActOn): only a higher rank, never one's own account.
 */
export function mayActOn(user: Pick<User, "id" | "staffRole" | "permissions">, target: { id: number; staffRole?: StaffRole }): boolean {
  return user.id !== target.id && can(user, "users") && staffRank(user.staffRole) > staffRank(target.staffRole);
}

/** A team member whose role is on hold until they turn on two-factor sign-in (the server requires it for staff). */
export function staffNeeds2FA(user: Pick<User, "staffRole" | "permissions"> | null | undefined): boolean {
  return !!user?.staffRole && !(user.permissions?.length);
}

export type User = {
  id: number;
  email: string;
  /** Optional; "" when the user has not set one. */
  displayName: string;
  /** Canonical account number (34 chars, uppercase, no spaces); the web sign-in name. */
  accountNumber: string;
  /** The user has said they saved their account number. */
  accountNumberConfirmed: boolean;
  /** Admin or owner (also while the two-factor rule keeps them out: the app then asks for it). */
  isAdmin: boolean;
  /** The team role as stored ("" for customers; internal/store/staff.go). */
  staffRole: StaffRole;
  /**
   * What the role grants right now: [] while two-factor sign-in, required
   * for staff, is missing (staffNeeds2FA), else e.g. ["users", "support"].
   */
  permissions: Perm[];
  /** 0 = unlimited. */
  quotaBytes: number;
  usedBytes: number;
  /** 1 = the password still goes to the server (switches at the next sign-in), 2 = sign-in v2 (docs/E2EE.md). */
  authVersion: 1 | 2;
  /**
   * An administrator reset the password (docs/E2EE.md, "Reset by someone
   * else"): until the user sets their own, the server refuses everything
   * else, and the app shows only the password change
   * (features/auth/PasswordChangeRequired.tsx).
   */
  passwordChangeRequired?: boolean;
  /** When that reset was (RFC 3339), while passwordChangeRequired. */
  passwordResetAt?: string;
  /** The password was the account's first, set at its creation by an administrator or a domain owner, not a reset. */
  passwordInitial?: boolean;
};

/**
 * Body of POST /api/auth/login and GET /api/me (also what signup returns when
 * it signs the user in). recoveryKey comes once, from the sign-in that made
 * the account's key (docs/E2EE.md): the app shows it before anything else.
 */
export type SessionInfo = {
  user: User; csrfToken: string; recoveryKey?: string; keys?: KeyMaterial;
  /**
   * Not from the server: why the browser did not make or open the account
   * key at this sign-in (crypto/unlock.ts finishSignIn; the sign-in itself
   * went on). The next screen says it (features/keys/keyFailure.ts).
   */
  keyError?: unknown;
};

/** Why a recovery key is shown: a new account key, or a password reset that made a new key generation. */
export type RecoveryReason = "new" | "reset";

/** A recovery key waiting to be shown once (kept in memory only). */
export type PendingRecoveryKey = { key: string; reason: RecoveryReason };

export type SessionState =
  | { status: "loading"; user: null }
  | { status: "anonymous"; user: null }
  | { status: "authenticated"; user: User };

export type Session = SessionState & {
  /** Signs this page's account out, here and on the server (the browser's other accounts stay). */
  logout: () => Promise<void>;
  /** Signs every account of this browser out, then loads the sign-in page. */
  logoutAll: () => Promise<void>;
  /** Re-reads the user (after changing the profile, quota, ...). */
  refresh: () => Promise<void>;
  /** Adopts a session another endpoint just created (sign-in, signup, password reset). */
  adopt: (info: SessionInfo, reason?: RecoveryReason) => void;
  /** A recovery key the server just handed out, until the user confirmed saving it. */
  recoveryKey: PendingRecoveryKey | null;
  /** Shows a recovery key once (e.g. from the unlock that made the account's key). */
  showRecoveryKey: (key: string, reason?: RecoveryReason) => void;
  /** Done with the recovery key (saved and confirmed). */
  clearRecoveryKey: () => void;
  /**
   * Why the account key was not made or opened at this sign-in, when the
   * user can act on it (e.g. the address confirmation was cancelled); null
   * otherwise. Shown by the screen after the sign-in (ResetNotice.tsx).
   */
  keyProblem: string | null;
  /**
   * The session ended while a compose window held the switch to the sign-in
   * page (api/client.ts onSignOut): the keys and everything decrypted are
   * gone already, and the mailbox views are not shown, only that window's
   * text (re-audit L2).
   */
  signOutHeld: boolean;
  /** Called by the holder right when it holds: forgets the keys and the decrypted mail at once. */
  holdSignedOut: () => void;
  /** The same account is signed in again (the holder checked /api/me): the mailbox comes back. */
  endSignOutHold: () => void;
};

const SessionContext = createContext<Session | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<SessionState>({ status: "loading", user: null });
  const [recoveryKey, setRecoveryKey] = useState<PendingRecoveryKey | null>(null);
  const [stateRef] = useState(() => ({ status: "loading" as SessionState["status"], restricted: false }));
  const [signOutHeld, setSignOutHeld] = useState(false);
  const [keyProblem, setKeyProblem] = useState<string | null>(null);
  const showRecoveryKey = useCallback((key: string, reason: RecoveryReason = "new") => setRecoveryKey({ key, reason }), []);
  const clearRecoveryKey = useCallback(() => setRecoveryKey(null), []);

  const adopt = useCallback((info: SessionInfo, reason?: RecoveryReason) => {
    setCsrfToken(info.csrfToken);
    setTabUser(info.user);
    setSignOutHeld(false);
    if (info.recoveryKey) setRecoveryKey({ key: info.recoveryKey, reason: reason ?? "new" });
    setKeyProblem(keySetupProblem(info.keyError));
    stateRef.status = "authenticated";
    stateRef.restricted = !!info.user.passwordChangeRequired;
    setState({ status: "authenticated", user: info.user });
    // Restricted until the password is changed: no stream, no devices to look at.
    if (info.user.passwordChangeRequired) return;
    reopenEvents();
    void syncPush(true).catch(() => undefined).then(() => tidyServiceWorker("load")).catch(() => undefined);
  }, [stateRef]);

  const drop = useCallback(() => {
    void forgetKeys(false); // local only: the session is gone (or logout already told the server)
    setKeyProblem(null);
    setTabUser(null);
    setSignOutHeld(false);
    setCsrfToken(null);
    setRecoveryKey(null);
    closeEvents();
    stateRef.status = "anonymous";
    setState({ status: "anonymous", user: null });
  }, [stateRef]);

  const refresh = useCallback(async () => {
    try {
      // The probe answers {user: null} without a session (no 401 on every
      // signed-out page load); that ends the session here like a 401 does.
      const probe = await api.get<SessionInfo | { user: null }>("/api/session");
      if (!probe.user) {
        signedOut("unauthorized");
        drop();
        // Signed out: a registration without push left by an older version goes.
        void tidyServiceWorker("anonymous").catch(() => undefined);
        return;
      }
      const info = probe as SessionInfo;
      setCsrfToken(info.csrfToken);
      setTabUser(info.user);
      // A reload: this tab's keys come back from its box (else the unlock dialog asks).
      if (stateRef.status !== "authenticated" && !info.user.passwordChangeRequired) {
        await restoreKeys(info.user.id).catch(() => false);
        void syncPush(false).catch(() => undefined).then(() => tidyServiceWorker("load")).catch(() => undefined);
      }
      // The password change just ended the restriction: the stream starts now.
      if (stateRef.status === "authenticated" && stateRef.restricted && !info.user.passwordChangeRequired) reopenEvents();
      stateRef.status = "authenticated";
      stateRef.restricted = !!info.user.passwordChangeRequired;
      setState({ status: "authenticated", user: info.user });
    } catch (e) {
      if (isApiError(e) && e.status === 401) {
        drop();
        // Signed out: a registration without push left by an older version goes.
        void tidyServiceWorker("anonymous").catch(() => undefined);
      }
      else if (isApiError(e, "network")) setState(s => (s.status === "loading" ? { status: "anonymous", user: null } : s));
      else throw e;
    }
  }, [drop, stateRef]);

  useEffect(() => {
    onUnauthorized(drop);
    // A request refused because the password must be changed first: re-read
    // who is signed in, and the app shows the password change only.
    onPasswordChangeRequired(() => { void refresh().catch(() => undefined); });
    // Opened from a push for another account: that account's slot first.
    const tag = takeAccountTag();
    void (tag ? followAccountTag(tag) : Promise.resolve(false))
      .then(away => { if (!away) return refresh(); })
      .catch(() => drop());
    return () => { onUnauthorized(null); onPasswordChangeRequired(null); };
  }, [drop, refresh]);

  const logout = useCallback(async () => {
    try {
      await atMost(signOutPush(), 3000);
      // No push left in this browser: the service worker is not needed either.
      await atMost(tidyServiceWorker("signout"), 2000);
      await forgetKeys();
      await api.post("/api/auth/logout");
    } finally {
      drop();
    }
  }, [drop]);

  const logoutAll = useCallback(async () => {
    try {
      await atMost(signOutPush(true), 3000);
      await atMost(tidyServiceWorker("signout"), 2000);
      await forgetKeys(true, true);
      await api.post("/api/auth/logout-all");
    } finally {
      drop();
      // Every slot is empty: start again in the first, on a fresh page.
      switchAccount(0, "/login");
    }
  }, [drop]);

  // A held sign-out keeps nothing but the compose window's text: the keyring,
  // this tab's reload key (sessionStorage), the decrypted list and the search
  // index go now (setKeyring(null) clears them, features/mail/sealed.ts),
  // not when the window closes.
  const holdSignedOut = useCallback(() => {
    void forgetKeys(false);
    closeEvents();
    setRecoveryKey(null);
    setSignOutHeld(true);
  }, []);
  const endSignOutHold = useCallback(() => setSignOutHeld(false), []);

  const value = useMemo<Session>(() => ({ ...state, logout, logoutAll, refresh, adopt, recoveryKey, showRecoveryKey, clearRecoveryKey, keyProblem, signOutHeld, holdSignedOut, endSignOutHold }),
    [state, logout, logoutAll, refresh, adopt, recoveryKey, showRecoveryKey, clearRecoveryKey, keyProblem, signOutHeld, holdSignedOut, endSignOutHold]);
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error("useSession needs <SessionProvider> above it");
  return s;
}

/** The signed-in user. Only inside RequireAuth / RequireAdmin. */
export function useUser(): User {
  const s = useSession();
  if (s.status !== "authenticated") throw new Error("useUser needs <RequireAuth> above it");
  return s.user;
}

function Loading() {
  return <main className="auth"><Spinner large /></main>;
}

/** Renders children for signed-in users; sends everyone else to /login and back afterwards. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const s = useSession();
  const loc = useLocation();
  if (s.status === "loading") return <Loading />;
  if (s.status === "anonymous") {
    const next = loc.pathname + loc.search;
    return <Navigate to={next === "/" ? "/login" : `/login?next=${encodeURIComponent(next)}`} replace />;
  }
  return <>{children}</>;
}

/** The signed-in user's permission check: const can = useCan(); can("moderate"). Only inside RequireAuth. */
export function useCan(): (perm: Perm) => boolean {
  const user = useUser();
  return useCallback((perm: Perm) => can(user, perm), [user]);
}

/**
 * Like RequireAuth, for the staff whose role grants perm (internal/httpapi
 * Server.Staff). Staff without it land on the part of the admin area every
 * role has (the users), everyone else in the mail app. A team member whose
 * role grants perm but who still lacks two-factor sign-in gets only the hint
 * to turn it on (features/admin/StaffTwoFactor.tsx), not the page: the
 * server would answer admin_2fa_required to all of it.
 */
export function RequireStaff({ perm, children }: { perm: Perm; children: ReactNode }) {
  return (
    <RequireAuth>
      <StaffOnly perm={perm}>{children}</StaffOnly>
    </RequireAuth>
  );
}

/** RequireStaff("admin"): admin and owner. */
export function RequireAdmin({ children }: { children: ReactNode }) {
  return <RequireStaff perm="admin">{children}</RequireStaff>;
}

// The hint a team member gets on a staff route while their role waits for
// two-factor sign-in, instead of the page (which would only fail to load).
const staffLocked = lazyGroup(() => import("@/features/admin/StaffTwoFactor"));

function StaffOnly({ perm, children }: { perm: Perm; children: ReactNode }) {
  const user = useUser();
  if (can(user, perm)) return <>{children}</>;
  if (staffNeeds2FA(user) && rolePerms(user.staffRole).includes(perm)) return staffLocked("StaffLockedPage");
  return <Navigate to={can(user, "users") ? "/admin/users" : HOME_PATH} replace />;
}

export { HOME_PATH, nextPath } from "./nextPath";

/** For sign-in / sign-up pages: signed-in users are sent on (to ?next= or the mail app). */
export function RequireAnonymous({ children }: { children: ReactNode }) {
  const s = useSession();
  const loc = useLocation();
  if (s.status === "loading") return <Loading />;
  if (s.status === "authenticated") return <Navigate to={nextPath(loc.search)} replace />;
  return <>{children}</>;
}

// Sign-in v2 in the browser (docs/E2EE.md, stage B): the password stays in
// the page. It is stretched here (Argon2id), the server only sees authKey,
// and the account keys are unwrapped here and kept in keys.ts. A reload
// survives through a box only this tab can open (sessionStorage K plus
// sessions.client_box on the server).

import { ApiError, api, isApiError, setCsrfToken } from "@/api/client";
import type { SessionInfo } from "@/api/session";
import {
  b64, deriveAccount as deriveAccountRaw, legacyPasswordForm, normalizeAppPassword, normalizeRecoveryKey, newRecoveryKey as makeRecoveryKey, openClientBox, openClientBoxPin,
  openPrivateKey, randomBytes, sealClientBox, secretKEK, sha256, slotAAD, unb64, unwrapAK, wrapAK, WeakKDFError,
  type AccountKeys, type KDF, type Unlocked,
} from "./kdf";
import { t as tAuth } from "@/features/auth/i18n";
import { getKeyring, requestConfirm, setKeyring } from "./keys";
import { makeGeneration, runSetup } from "./setup";
import { openOlderSlots, openRecoverySlots, openSlots } from "./slots";

/** A wrapped account key (key_slots), as the server sends it. */
export type SlotDTO = { generation: number; kind: string; salt: string; kdf: KDF; wrapped: string };

/** A sealed private key (user_keys). */
export type PrivateKeyDTO = { generation: number; fingerprint: string; sealedPrivate: string; active: boolean };

/** The key material of an account (GET /api/keys/slots, and `keys` in the sign-in answer). */
export type KeyMaterial = {
  userId: number;
  /** 1 = still on the password hash (the next password sign-in switches), 2 = sign-in v2. */
  version: 1 | 2;
  /** users.auth_salt and the KDF of the master key. */
  salt: string;
  kdf: KDF;
  slots: SlotDTO[];
  /** The recovery slots of every generation (the unlock dialog's recovery key). */
  recovery: SlotDTO[];
  privateKeys: PrivateKeyDTO[];
  /** The active key has no slot this password opens: make the next generation (setup.ts). */
  needsSetup: boolean;
  nextGeneration: number;
  /** The active key was made after someone else set the password: the next password change makes a new one here. */
  activeByOther?: boolean;
};

export type Step = "derive" | "unlock" | "setup";
export type OnStep = (s: Step) => void;

/**
 * The prelogin answer. version is 2 for every account (docs/E2EE.md): one
 * still on v1 answers the auth key alone with 409 password_required.
 */
type Prelogin = { version: number; salt: string; kdf: KDF };

// What a password step derived, until the sign-in completes (2FA).
let held: AccountKeys | null = null;
// The AKs this tab unlocked (for the reload box).
let unlocked: Unlocked[] = [];

const storageKey = (userId: number) => `uplance.k.${userId}`;

function isSession(r: object): r is SessionInfo {
  return "csrfToken" in r && "user" in r;
}

function fieldError(field: string, message: string): ApiError {
  return new ApiError(422, "validation_failed", message, { [field]: message });
}

function wipe(k: AccountKeys | null) {
  k?.authKey.fill(0);
  k?.kek.fill(0);
  k?.pinKey.fill(0);
}

/** deriveAccount, with parameters the server sent that are out of bounds as a field error. */
async function deriveAccount(password: string, salt: Uint8Array, k: KDF, asTyped = false): Promise<AccountKeys> {
  try {
    return await deriveAccountRaw(password, salt, k, asTyped);
  } catch (e) {
    if (e instanceof WeakKDFError) throw fieldError("password", tAuth("keys.weakKdf"));
    throw e;
  }
}

// ── never the password again, once on v2 ──────────────────────────────────
//
// A server could answer 409 password_required, or material with version 1,
// to make this page send the password itself (the v1 path). Once this
// browser has seen an account on sign-in v2, it never does: it remembers
// that per login (and user id), as a hash in localStorage. Not a secret;
// it only says that this browser has seen that account on v2. Accounts
// really still on v1 are logins this browser never saw on v2.

const v2Prefix = "uplance.v2.";

// Browser-wide: this browser has seen some account on v2 (re-audit M3). A
// server that lies about which account a tab holds (another userId in
// /api/keys/slots) must not get around the per-account memory. See
// passwordPathAllowed for what it changes.
const anyV2Key = "uplance.v2.any";

function browserSawV2(): boolean {
  try {
    return localStorage.getItem(anyV2Key) !== null;
  } catch {
    return false;
  }
}

// The signed-in user of this tab, as the session says (session.tsx and the
// sign-in set it). Key material for any other user id is refused.
let tabUser: { id: number; authVersion?: number } | null = null;

/** Tells this module who is signed in in this tab (null: nobody). */
export function setTabUser(u: { id: number; authVersion?: number } | null): void {
  tabUser = u ? { id: u.id, authVersion: u.authVersion } : null;
}

/** The canonical form of a login: an email lowercased, an account number without spaces or dashes. */
function canonicalLogin(login: string): string {
  const l = login.trim().toLowerCase();
  return l.includes("@") ? l : l.replace(/[^0-9a-z]/g, "");
}

async function v2Key(id: string): Promise<string> {
  const h = await sha256(new TextEncoder().encode("uplance/seen-v2|" + id));
  return v2Prefix + Array.from(h.subarray(0, 16), x => x.toString(16).padStart(2, "0")).join("");
}

const loginIds = (login: string) => ["login:" + canonicalLogin(login)];
const userIds = (u: { id?: number; email?: string; accountNumber?: string }) => [
  ...(u.id ? ["user:" + u.id] : []),
  ...(u.email ? loginIds(u.email) : []),
  ...(u.accountNumber ? loginIds(u.accountNumber) : []),
];

/** Remembers that these logins are on v2 (failures are ignored: storage may be off). */
async function rememberV2(ids: string[]): Promise<void> {
  try {
    localStorage.setItem(anyV2Key, "1");
  } catch {
    // no localStorage: nothing remembered
  }
  for (const id of ids) {
    try {
      localStorage.setItem(await v2Key(id), "1");
    } catch {
      // no localStorage: nothing remembered
    }
  }
}

async function seenV2(ids: string[]): Promise<boolean> {
  for (const id of ids) {
    try {
      if (localStorage.getItem(await v2Key(id))) return true;
    } catch {
      // no localStorage
    }
  }
  return false;
}

/** Refuses to go on with a password path for an account this browser saw on v2. */
async function refuseIfSeenV2(ids: string[]): Promise<void> {
  if (await seenV2(ids)) throw fieldError("password", tAuth("keys.noPassword"));
}

// ── material and unlocking ────────────────────────────────────────────────

/**
 * GET /api/keys/slots, for the account this tab is signed in to. Refused
 * (nothing derived, nothing sent):
 * - material of another user id than the tab's session (or keyring): a
 *   server could otherwise pick an id this browser never saw on v2;
 * - material that claims v1 while anything says the account or this browser
 *   is on v2: the tab holds a keyring (only v2 makes one), the session says
 *   v2, the user id was seen on v2, or this browser has seen any account on
 *   v2. A tab signed in to an account really still on v1 is a session from
 *   before sign-in v2; signing out and in again switches it (signIn).
 */
async function fetchMaterial(sendsNoSecret = false): Promise<KeyMaterial> {
  const mat = await api.get<KeyMaterial>("/api/keys/slots");
  const kr = getKeyring();
  const own = tabUser?.id ?? kr?.userId;
  if (own === undefined || mat.userId !== own || (kr && kr.userId !== mat.userId)) {
    throw fieldError("password", tAuth("keys.otherAccount"));
  }
  if (mat.version === 2) {
    await rememberV2(["user:" + mat.userId]);
    return mat;
  }
  // Nothing is sent with this material (the recovery key opens slots here):
  // v1 material is harmless then.
  if (sendsNoSecret) return mat;
  if (kr || tabUser?.authVersion === 2 || browserSawV2()) throw fieldError("password", tAuth("keys.noPassword"));
  await refuseIfSeenV2(["user:" + mat.userId]);
  return mat;
}

// The desktop app (VITE_DESKTOP build) pins its own copy of this code, so a
// lying server must not get the password out of it with a status code.
// import.meta.env is missing outside Vite (scripts/crypto-check.mjs).
function desktopBuild(): boolean {
  try {
    return import.meta.env?.VITE_DESKTOP === "1";
  } catch {
    return false;
  }
}

/**
 * Every path that would send the password itself (sign-in v1: the switch at
 * sign-in, the unlock and the re-auth calls of a session from before v2).
 * The desktop app refuses outright. The web app goes on only after the user
 * confirmed a warning, every time and in every profile (an empty profile, a
 * private window or a new device too): a lying server would otherwise ask
 * every fresh browser for the password. Without a way to ask, it is
 * refused. Throws when refused; nothing has been sent then.
 */
async function allowPasswordPath(): Promise<void> {
  if (desktopBuild()) throw fieldError("password", tAuth("keys.v1Desktop"));
  const ok = await requestConfirm({ title: tAuth("keys.confirmV1Title"), body: tAuth("keys.confirmV1"), ok: tAuth("keys.confirmV1Ok"), danger: true });
  if (!ok) throw fieldError("password", tAuth("keys.v1Cancelled"));
}

// ── the address a new key certifies ───────────────────────────────────────
//
// A new key generation carries the account's address as its user ID, and
// the address comes from the server (the sign-in answer, /api/me), as does
// the decision that a new generation is due (needsSetup, activeByOther). A
// lying server could have the browser certify another address (an alias,
// say). So the address is checked against what the user typed (sign-up,
// sign-in with the address) or else shown to the user to confirm before
// any key is made (pre-audit L2).

// The address the user typed in this sign-in or sign-up (canonical), until
// finishSignIn has used it.
let typedAddress: string | null = null;

/**
 * The address a new key may certify, checked strictly: printable ASCII only
 * (no spaces, control characters or look-alikes that case folding would
 * merge), a plain addr-spec, lowercase. null when it is not one.
 */
export function strictAddress(raw: string): string | null {
  if (typeof raw !== "string" || raw.length > 254 || !/^[!-~]+$/.test(raw)) return null;
  const e = raw.toLowerCase(); // ASCII only here: no folding of other scripts
  return /^[a-z0-9](?:[a-z0-9._+-]{0,63})@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(e) && !e.includes("..") ? e : null;
}

/**
 * The address a new key certifies: the server's value, checked strictly
 * (strictAddress), and either the address the user typed or one the user
 * confirms now in the app's dialog. Returns exactly that checked value, which
 * the caller passes to key generation; throws (nothing made) otherwise.
 */
async function confirmCertifiedAddress(email: string, typed: string | null): Promise<string> {
  const e = strictAddress(email ?? "");
  if (!e) throw fieldError("password", tAuth("keys.addressRefused"));
  if (typed && typed === e) return e;
  const ok = await requestConfirm({ title: tAuth("keys.confirmAddressTitle"), body: tAuth("keys.confirmAddress", { address: e }), ok: tAuth("keys.confirmAddressOk"), danger: false });
  if (!ok) throw fieldError("password", tAuth("keys.addressRefused"));
  return e;
}

/**
 * Opens the private keys of the unlocked generations and publishes the
 * keyring. keep: add to what this tab already holds (an older password
 * opening an older generation must not lock the current one).
 */
async function adoptKeys(mat: KeyMaterial, aks: Unlocked[], persist: boolean, keep = false, pinKey?: Uint8Array | null): Promise<void> {
  // The pin key (pins.ts): the one given (an unlock with the current
  // password), else the one this tab holds for the same account.
  const cur = getKeyring();
  const pk = pinKey ? pinKey.slice() : cur?.userId === mat.userId ? cur.pinKey : undefined;
  if (keep && aks.length > 0 && cur?.userId === mat.userId) {
    const fresh = new Set(aks.map(u => u.generation));
    aks = [...aks, ...unlocked.filter(u => !fresh.has(u.generation))];
  }
  const byGen = new Map(aks.map(u => [u.generation, u.ak]));
  const keys = [];
  for (const k of [...mat.privateKeys].sort((a, b) => b.generation - a.generation)) {
    const ak = byGen.get(k.generation);
    if (!ak) continue;
    try {
      keys.push(await openPrivateKey(mat.userId, k.generation, k.fingerprint, ak, unb64(k.sealedPrivate)));
    } catch (e) {
      console.warn("account key did not open", k.fingerprint, e);
    }
  }
  if (keys.length === 0) throw fieldError("password", tAuth("keys.wrongPassword"));
  unlocked = aks;
  setKeyring({ userId: mat.userId, keys, ...(pk ? { pinKey: pk } : {}) });
  if (persist) await saveBox(mat.userId, aks).catch(e => console.warn("reload box not saved", e));
}

// ── staying unlocked across reloads (an option per device) ────────────────
//
// K sits in sessionStorage, which browsers write to disk for session
// restore; with the session cookie on the same device it opens the server's
// client_box (pre-audit L3). Users can turn that off for this device: then
// nothing survives a reload, and a reload asks for the password again.
// (A non-extractable WebCrypto key that wraps K would have to live in
// IndexedDB to survive a reload, which is on disk as well, so it is not
// used.)

const reloadPref = "uplance.reloadUnlock";

/** Whether this device keeps the mailbox unlocked across reloads (default: yes). */
export function reloadUnlockEnabled(): boolean {
  try {
    return localStorage.getItem(reloadPref) !== "0";
  } catch {
    return true;
  }
}

/**
 * Turns staying unlocked across reloads on or off for this device. Off
 * forgets this tab's K and deletes the server's box at once; on saves the
 * box for what this tab holds.
 */
export async function setReloadUnlock(on: boolean): Promise<void> {
  try {
    if (on) localStorage.removeItem(reloadPref);
    else localStorage.setItem(reloadPref, "0");
  } catch {
    // no localStorage: the default (on) stays
  }
  if (!on) {
    clearReloadKeys();
    await api.delete("/api/keys/client-unlock").catch(() => undefined);
    return;
  }
  const kr = getKeyring();
  if (kr && unlocked.length > 0) await saveBox(kr.userId, unlocked).catch(e => console.warn("reload box not saved", e));
}

/**
 * Removes this tab's reload keys: of userId only (the other accounts signed
 * in in this browser keep theirs, api/account.ts), or of every account.
 */
function clearReloadKeys(userId?: number): void {
  try {
    if (userId !== undefined) {
      sessionStorage.removeItem(storageKey(userId));
      return;
    }
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const key = sessionStorage.key(i);
      if (key?.startsWith("uplance.k.")) sessionStorage.removeItem(key);
    }
  } catch { /* ignore */ }
}

async function saveBox(userId: number, aks: Unlocked[]): Promise<void> {
  if (!reloadUnlockEnabled()) return; // a reload asks again
  let k: Uint8Array | null = null;
  try {
    const s = sessionStorage.getItem(storageKey(userId));
    if (s) k = unb64(s);
  } catch {
    return; // no sessionStorage: a reload asks again
  }
  if (!k || k.length !== 32) {
    k = randomBytes(32);
    sessionStorage.setItem(storageKey(userId), b64(k));
  }
  const kr = getKeyring();
  const box = await sealClientBox(k, userId, aks, kr?.userId === userId ? kr.pinKey : null);
  await api.put("/api/keys/client-unlock", { box: b64(box) });
}

/**
 * Unlocks with kek (making the key first when the account needs one).
 * Returns a new recovery key, if one was made. With password (the unlock
 * dialog), older generations under an earlier salt are tried too, and what
 * opens is added to the tab's keyring.
 */
async function unlockWith(mat: KeyMaterial, keys: AccountKeys, email: string, onStep?: OnStep, password?: string, typed: string | null = null): Promise<string | undefined> {
  let recoveryKey: string | undefined;
  if (mat.needsSetup) {
    const certified = await confirmCertifiedAddress(email, typed);
    onStep?.("setup");
    recoveryKey = (await runSetup(mat, keys.kek, keys.authKey, certified)) || undefined;
    mat = await fetchMaterial();
  }
  onStep?.("unlock");
  const aks = await openSlots(mat, keys.kek);
  // The pin key only from the account's current password on v2: an earlier
  // password (older slots only) derives another one.
  const pinKey = mat.version === 2 && aks.length > 0 ? keys.pinKey : null;
  if (password !== undefined) {
    const skip = new Set(aks.map(u => u.generation));
    aks.push(...await openOlderSlots(mat, password, skip));
    // Older slots wrapped before passwords were normalised (kdf.ts).
    const typed = legacyPasswordForm(password);
    if (typed !== null) aks.push(...await openOlderSlots(mat, typed, skip, true));
  }
  await adoptKeys(mat, aks, true, password !== undefined, pinKey);
  return recoveryKey;
}

// ── sign-in ───────────────────────────────────────────────────────────────

/**
 * Password sign-in: prelogin, Argon2id, then the v2 login. An account still
 * on v1 answers 409 password_required: after the user confirmed a warning
 * (allowPasswordPath; never in the desktop app) the sign-in goes once more
 * with the password too, which switches it to v2 on the server (the last
 * time the server sees it).
 */
export async function signIn<T extends object>(login: string, password: string, onStep?: OnStep): Promise<SessionInfo | T> {
  const pre = await api.post<Prelogin>("/api/auth/prelogin", { login });
  typedAddress = login.includes("@") ? strictAddress(login.trim()) : null;
  onStep?.("derive");
  let keys = await deriveAccount(password, unb64(pre.salt), pre.kdf);
  const attempt = async (keys: AccountKeys): Promise<SessionInfo | T> => {
    const body: Record<string, string> = { login, authKey: b64(keys.authKey) };
    try {
      const r = await api.post<SessionInfo | T>("/api/auth/login", body);
      // The auth key alone was taken (a session, or the second factor): v2.
      await rememberV2(loginIds(login));
      return r;
    } catch (e) {
      if (!isApiError(e, "password_required")) throw e;
      // Only for a login this browser never saw on v2 (the one-time switch).
      await refuseIfSeenV2(loginIds(login));
      await allowPasswordPath();
      return api.post<SessionInfo | T>("/api/auth/login", { ...body, password });
    }
  };
  let r: SessionInfo | T;
  try {
    try {
      r = await attempt(keys);
    } catch (e) {
      // A password set before passwords were normalised (kdf.ts): the
      // form as typed, once.
      const typed = legacyPasswordForm(password);
      if (typed === null || !isApiError(e, "invalid_credentials")) throw e;
      wipe(keys);
      keys = await deriveAccount(typed, unb64(pre.salt), pre.kdf, true);
      r = await attempt(keys);
    }
  } catch (e) {
    wipe(keys);
    typedAddress = null;
    throw e;
  }
  wipe(held);
  held = keys;
  return isSession(r) ? finishSignIn(r, onStep) : r;
}

/**
 * Completes a sign-in whose answer opened the session: unlocks with what
 * the password step derived (2FA keeps it here in between) and makes the
 * account key when needed. Never fails the sign-in for crypto reasons.
 */
export async function finishSignIn(info: SessionInfo, onStep?: OnStep): Promise<SessionInfo> {
  const keys = held;
  held = null;
  const typed = typedAddress;
  typedAddress = null;
  setCsrfToken(info.csrfToken); // the calls below need it before adopt()
  if (info.user) setTabUser(info.user);
  if (info.keys?.version === 2 || info.user?.authVersion === 2) await rememberV2(userIds(info.user ?? {}));
  // A password someone else set must be changed first (PasswordChangeRequired.tsx):
  // until then the server refuses the key setup and the unlock, and the
  // change makes or re-wraps the key itself (changePassword).
  if (!keys || !info.keys || info.keys.version !== 2 || info.user?.passwordChangeRequired) {
    wipe(keys);
    return info;
  }
  try {
    const recoveryKey = await unlockWith(info.keys, keys, info.user.email, onStep, undefined, typed);
    if (recoveryKey) return { ...info, recoveryKey };
  } catch (e) {
    console.warn("mailbox not unlocked at sign-in", e);
    return { ...info, keyError: e }; // the next screen says why (features/keys/keyFailure.ts)
  } finally {
    wipe(keys);
  }
  return info;
}

/** Sign-up v2: the account is made with authKey and salt, then the key is made here. */
export async function signUp(body: Record<string, unknown>, password: string, email: string, onStep?: OnStep): Promise<SessionInfo> {
  const cfg = await api.get<{ kdf: KDF }>("/api/auth/signup/config");
  onStep?.("derive");
  const salt = randomBytes(16);
  const keys = await deriveAccount(password, salt, cfg.kdf);
  let info: SessionInfo;
  try {
    info = await api.post<SessionInfo>("/api/auth/signup", { ...body, authKey: b64(keys.authKey), salt: b64(salt), kdf: cfg.kdf });
  } catch (e) {
    wipe(keys);
    throw e;
  }
  wipe(held);
  held = keys;
  // The new account's key carries the address the user picked: the server's
  // answer must name the same one, or the user is asked (finishSignIn).
  typedAddress = strictAddress(email.trim());
  return finishSignIn({ ...info, user: { ...info.user, email: info.user.email || email } }, onStep);
}

/** The answer of POST /api/auth/recover/token: who the link is for, and what a reset needs. */
export type ResetCheck = { email: string; accountNumber: string; userId: number; kdf: KDF; recovery: SlotDTO[] };

/**
 * Self-service reset by email link, with or without the recovery key. check
 * is the page's answer for this token, when it has one (else it is asked
 * here); the reset itself validates the token again.
 */
export async function resetPassword<T extends object>(token: string, password: string, recoveryKey: string, onStep?: OnStep, check?: ResetCheck): Promise<SessionInfo | T> {
  const chk = check ?? await api.post<ResetCheck>("/api/auth/recover/token", { token });
  let aks: Unlocked[] = [];
  if (recoveryKey.trim()) {
    const norm = normalizeRecoveryKey(recoveryKey);
    const wrong = fieldError("recoveryKey", tAuth("keys.wrongRecovery"));
    if (!norm) throw wrong;
    for (const s of chk.recovery) {
      try {
        const kek = await secretKEK("recovery", norm, unb64(s.salt));
        aks.push({ generation: s.generation, ak: await unwrapAK(kek, unb64(s.wrapped), slotAAD(chk.userId, s.generation, "recovery")) });
      } catch {
        // an older generation's recovery key
      }
    }
    if (aks.length === 0) throw wrong;
  }
  onStep?.("derive");
  const salt = randomBytes(16);
  const keys = await deriveAccount(password, salt, chk.kdf);
  const slots = [];
  for (const u of aks) slots.push({ generation: u.generation, wrapped: b64(await wrapAK(keys.kek, u.ak, slotAAD(chk.userId, u.generation, "password"))) });
  aks = [];
  let r: SessionInfo | T;
  try {
    r = await api.post<SessionInfo | T>("/api/auth/recover/reset", { token, authKey: b64(keys.authKey), salt: b64(salt), kdf: chk.kdf, slots });
  } catch (e) {
    wipe(keys);
    throw e;
  }
  wipe(held);
  held = keys;
  typedAddress = null; // the address comes from the server: the user confirms it (confirmCertifiedAddress)
  return isSession(r) ? finishSignIn(r, onStep) : r;
}

/** The answer of POST /api/auth/setup/check: whose setup link this is, and the KDF of the new password. */
export type SetupCheck = { email: string; displayName: string; accountNumber: string; userId: number; kdf: KDF };

/**
 * The setup link of an account someone else made (docs/E2EE.md, "Account
 * creation"): like sign-up v2, the password stays here; the server gets the
 * auth key and its salt, signs in, and the key is made here (finishSignIn),
 * with the new recovery key in the answer.
 */
export async function setupAccount<T extends object>(token: string, password: string, check: SetupCheck, onStep?: OnStep): Promise<SessionInfo | T> {
  onStep?.("derive");
  const salt = randomBytes(16);
  const keys = await deriveAccount(password, salt, check.kdf);
  let r: SessionInfo | T;
  try {
    r = await api.post<SessionInfo | T>("/api/auth/setup", { token, authKey: b64(keys.authKey), salt: b64(salt), kdf: check.kdf });
  } catch (e) {
    wipe(keys);
    throw e;
  }
  wipe(held);
  held = keys;
  typedAddress = null; // the address comes from the server: the user confirms it (confirmCertifiedAddress)
  return isSession(r) ? finishSignIn(r, onStep) : r;
}

// ── a signed-in tab ───────────────────────────────────────────────────────

/** The unlock dialog: derives locally. A v1 account switches to v2 here (the server checks the password once more). */
export async function unlockWithPassword(password: string, onStep?: OnStep): Promise<{ recoveryKey?: string }> {
  let mat = await fetchMaterial();
  onStep?.("derive");
  const keys = await deriveForSlots(mat, password);
  try {
    if (mat.version !== 2) {
      // fetchMaterial refused this for an account seen on v2.
      await allowPasswordPath();
      const r = await api.post<{ unlocked: boolean; keys?: KeyMaterial; recoveryKey?: string }>("/api/keys/unlock",
        { password, authKey: b64(keys.authKey) });
      if (!r.keys) return { recoveryKey: r.recoveryKey };
      mat = r.keys;
    }
    const email = await myEmail();
    return { recoveryKey: await unlockWith(mat, keys, email, onStep, password) };
  } finally {
    wipe(keys);
  }
}

/**
 * The unlock dialog with the recovery key (v2): opens, in the browser, the
 * generations whose recovery slot it fits and adds them to the tab's keyring.
 */
export async function unlockWithRecoveryKey(recoveryKey: string, onStep?: OnStep): Promise<void> {
  const wrong = () => fieldError("recoveryKey", tAuth("keys.wrongRecovery"));
  const norm = normalizeRecoveryKey(recoveryKey);
  if (!norm) throw wrong();
  const mat = await fetchMaterial(true);
  onStep?.("unlock");
  const aks = await openRecoverySlots(mat, norm);
  if (aks.length === 0) throw wrong();
  try {
    await adoptKeys(mat, aks, true, true);
  } catch (e) {
    if (isApiError(e) && e.fields.password) throw wrong();
    throw e;
  }
}

async function myEmail(): Promise<string> {
  return (await api.get<SessionInfo>("/api/me")).user.email;
}

/** After a reload: opens the box this tab left on the server. False when the tab has none. */
export async function restoreKeys(userId: number): Promise<boolean> {
  if (!reloadUnlockEnabled()) {
    clearReloadKeys();
    return false;
  }
  let k: Uint8Array;
  try {
    const s = sessionStorage.getItem(storageKey(userId));
    if (!s) return false;
    k = unb64(s);
  } catch {
    return false;
  }
  try {
    const { box } = await api.get<{ box: string }>("/api/keys/client-unlock");
    const aks = await openClientBox(k, userId, unb64(box));
    const pinKey = await openClientBoxPin(k, userId, unb64(box));
    const mat = await fetchMaterial();
    if (mat.userId !== userId) return false;
    await adoptKeys(mat, aks, false, false, mat.version === 2 ? pinKey : null);
    return true;
  } catch (e) {
    if (isApiError(e, "not_found")) {
      try { sessionStorage.removeItem(storageKey(userId)); } catch { /* ignore */ }
    }
    return false;
  }
}

/** Sign-out: the keyring, this tab's K and (with server) the server's box go. */
export async function forgetKeys(server = true, allAccounts = false): Promise<void> {
  // Whose K goes: this page's account (the browser's other accounts keep
  // theirs), every account's when asked. A page that never knew its account
  // (the sign-in page of a free slot while adding an account, a slot whose
  // session had already ended) holds no K of its own and leaves the others':
  // a K without its session's box on the server opens nothing.
  const own = getKeyring()?.userId ?? tabUser?.id;
  wipe(held);
  held = null;
  for (const u of unlocked) u.ak.fill(0);
  unlocked = [];
  getKeyring()?.pinKey?.fill(0);
  setKeyring(null);
  if (allAccounts) clearReloadKeys();
  else if (own !== undefined) clearReloadKeys(own);
  if (server) await api.delete("/api/keys/client-unlock").catch(() => undefined);
}

// ── re-authentication and changes ─────────────────────────────────────────

async function prove(password: string): Promise<{ mat: KeyMaterial; keys: AccountKeys | null }> {
  const mat = await fetchMaterial(); // refuses version 1 for an account seen on v2
  if (mat.version !== 2) {
    await allowPasswordPath(); // the caller sends the password itself
    return { mat, keys: null };
  }
  return { mat, keys: await deriveForSlots(mat, password) };
}

/**
 * The keys of the account password: from its NFC form, or from the form as
 * typed when only that opens the password slots (set before passwords were
 * normalised, kdf.ts). Checked here against the slots, so the server sees
 * one attempt.
 */
async function deriveForSlots(mat: KeyMaterial, password: string): Promise<AccountKeys> {
  const opens = async (kek: Uint8Array) => {
    const aks = await openSlots(mat, kek);
    for (const u of aks) u.ak.fill(0);
    return aks.length > 0;
  };
  const salt = unb64(mat.salt);
  const keys = await deriveAccount(password, salt, mat.kdf);
  const typed = legacyPasswordForm(password);
  if (typed === null || mat.version !== 2 || await opens(keys.kek)) return keys;
  const old = await deriveAccount(typed, salt, mat.kdf, true);
  if (await opens(old.kek)) {
    wipe(keys);
    return old;
  }
  wipe(old);
  return keys;
}

/** Proof of the password for re-auth endpoints: {authKey} (v2) or {password} (v1). */
export async function credential(password: string): Promise<{ authKey: string } | { password: string }> {
  const { keys } = await prove(password);
  if (!keys) return { password };
  const out = { authKey: b64(keys.authKey) };
  wipe(keys);
  return out;
}

/** The AKs to re-wrap: what the password opens, plus what this tab holds. */
async function currentAKs(mat: KeyMaterial, kek: Uint8Array): Promise<Unlocked[]> {
  const out = await openSlots(mat, kek);
  for (const u of unlocked) if (!out.some(x => x.generation === u.generation)) out.push(u);
  return out;
}

/**
 * Password change: new salt, the AKs re-wrapped under the new password.
 * When the active key was made after someone else set the password
 * (material.activeByOther: the server made it, or whoever knew that
 * password could have), the next generation is made here and goes along: it
 * becomes the active key, the old one stays readable with the new password
 * (docs/E2EE.md). Its recovery key comes back, to show once.
 */
export async function changePassword(current: string, next: string, onStep?: OnStep): Promise<{ recoveryKey?: string }> {
  onStep?.("derive");
  const { mat, keys } = await prove(current);
  if (!keys) {
    await api.post("/api/auth/password", { currentPassword: current, newPassword: next });
    return {};
  }
  const salt = randomBytes(16);
  const nk = await deriveAccount(next, salt, mat.kdf);
  let made: Awaited<ReturnType<typeof makeGeneration>> | null = null;
  let adopted = false;
  try {
    const aks = await currentAKs(mat, keys.kek);
    const slots = [];
    for (const u of aks) {
      slots.push({ generation: u.generation, wrapped: b64(await wrapAK(nk.kek, u.ak, slotAAD(mat.userId, u.generation, "password"))) });
    }
    if (mat.activeByOther) {
      const email = await confirmCertifiedAddress(await myEmail(), null); // nothing changed yet when refused
      onStep?.("setup");
      made = await makeGeneration(mat.userId, mat.nextGeneration, nk.kek, salt, email);
    }
    await api.post("/api/auth/password", {
      oldAuthKey: b64(keys.authKey), newAuthKey: b64(nk.authKey), newSalt: b64(salt), slots,
      ...(made ? { setup: made.body } : {}),
    });
    // Contact key pins follow the new password (pins.ts): those the old pin
    // key made are tagged again with the new one, unless the old password
    // was set by someone else (activeByOther), who could have made pins
    // with it. The tab holds the new pin key from now on.
    if (!mat.activeByOther) {
      const { retagPins } = await import("@/features/mail/keylookup");
      await retagPins(keys.pinKey, nk.pinKey).catch(e => console.warn("contact key pins not carried over", e));
    }
    const kr = getKeyring();
    if (kr?.userId === mat.userId) {
      kr.pinKey?.fill(0);
      setKeyring({ ...kr, pinKey: nk.pinKey.slice() });
      await saveBox(mat.userId, unlocked).catch(e => console.warn("reload box not saved", e));
    }
    if (!made && mat.privateKeys.length === 0) {
      // An account without a key yet (a first password someone else set:
      // its sign-in skipped the key, finishSignIn): made here now, with the
      // user's own password, as a sign-in would.
      try {
        const fresh = await fetchMaterial();
        if (fresh.needsSetup) return { recoveryKey: await unlockWith(fresh, nk, await myEmail(), onStep) };
      } catch (e) {
        console.warn("account key not made after the password change", e); // the next unlock makes it
      }
      return {};
    }
    if (!made) return {};
    // This tab holds the new active key from now on.
    try {
      onStep?.("unlock");
      await adoptKeys(await fetchMaterial(), [{ generation: made.body.generation, ak: made.ak }, ...aks], true, false, nk.pinKey);
      adopted = true;
    } catch (e) {
      console.warn("new account key not opened in this tab", e);
    }
    return { recoveryKey: made.recovery };
  } finally {
    wipe(keys);
    wipe(nk);
    if (made && !adopted) made.ak.fill(0);
  }
}

type AppPasswordAnswer = { appPassword: { id: number; name: string; createdAt: string; lastUsedAt: string | null }; password: string };

/** Creates an app password and uploads its key slot (made here). */
export async function createAppPassword(name: string, password: string, scopes: string[]): Promise<AppPasswordAnswer> {
  const { mat, keys } = await prove(password);
  if (!keys) return api.post<AppPasswordAnswer>("/api/account/app-passwords", { name, password, scopes });
  try {
    const r = await api.post<AppPasswordAnswer>("/api/account/app-passwords", { name, scopes, authKey: b64(keys.authKey) });
    const ref = String(r.appPassword.id);
    const norm = normalizeAppPassword(r.password);
    const slots = [];
    for (const u of await currentAKs(mat, keys.kek)) {
      const salt = randomBytes(16);
      const kek = await secretKEK("app", norm, salt);
      slots.push({ generation: u.generation, salt: b64(salt), wrapped: b64(await wrapAK(kek, u.ak, slotAAD(mat.userId, u.generation, "app", ref))) });
    }
    if (slots.length > 0) {
      await api.put(`/api/keys/app-slots/${r.appPassword.id}`, { slots }).catch(e => console.warn("app password key slot not saved", e));
    }
    return r;
  } finally {
    wipe(keys);
  }
}

/** A new recovery key, made here; returns it to show once. */
export async function newRecoveryKey(password: string, onStep?: OnStep): Promise<string> {
  onStep?.("derive");
  const { mat, keys } = await prove(password);
  if (!keys) return (await api.post<{ recoveryKey: string }>("/api/keys/recovery", { password })).recoveryKey;
  try {
    const key = makeRecoveryKey();
    const norm = normalizeRecoveryKey(key)!;
    const slots = [];
    for (const u of await currentAKs(mat, keys.kek)) {
      const salt = randomBytes(16);
      const kek = await secretKEK("recovery", norm, salt);
      slots.push({ generation: u.generation, salt: b64(salt), wrapped: b64(await wrapAK(kek, u.ak, slotAAD(mat.userId, u.generation, "recovery"))) });
    }
    await api.post("/api/keys/recovery", { authKey: b64(keys.authKey), slots });
    return key;
  } finally {
    wipe(keys);
  }
}

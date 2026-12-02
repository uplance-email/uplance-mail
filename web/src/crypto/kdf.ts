// The browser half of internal/crypt (docs/E2EE.md, stage B): Argon2id,
// HKDF and AES-256-GCM boxes, byte for byte as the server does them.
// Checked against Go test vectors by web/scripts/crypto-check.mjs, so this
// file imports packages only (no "@/" paths, no DOM-only APIs at load).

import type { PrivateKey } from "openpgp";

/** A slot's or an account's key derivation (crypt.KDF). */
export type KDF =
  | { alg: "argon2id"; t: number; m: number; p: number }
  | { alg: "hkdf" }
  | { alg: "v2" };

/** One generation's account key (crypt.Unlocked). */
export type Unlocked = { generation: number; ak: Uint8Array };

const enc = new TextEncoder();
const subtle = () => globalThis.crypto.subtle;

// ── bytes ──────────────────────────────────────────────────────────────────

/** Standard base64 with padding (what Go's encoding/json does with []byte). */
export function b64(u8: Uint8Array): string {
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s);
}

export function unb64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

/** A fresh ArrayBuffer copy, which WebCrypto accepts everywhere. */
function buf(u8: Uint8Array): ArrayBuffer {
  return u8.slice().buffer as ArrayBuffer;
}

// ── Argon2id ───────────────────────────────────────────────────────────────

async function argon2Direct(password: string, salt: Uint8Array, k: { t: number; m: number; p: number }): Promise<Uint8Array> {
  const { argon2id } = await import("hash-wasm");
  return argon2id({ password: enc.encode(password), salt, iterations: k.t, memorySize: k.m, parallelism: k.p, hashLength: 32, outputType: "binary" });
}

/**
 * The Argon2id parameters this browser accepts. They come from the server
 * (prelogin, slots, recovery tokens, the password page), which must not be
 * able to make the password cheap to guess (a floor: what every account and
 * password message uses, crypt.PasswordKDF and SECURE_KDF) or make the tab
 * hang (a ceiling).
 */
export const KDF_FLOOR = { t: 3, m: 64 * 1024, p: 1 } as const;
export const KDF_CEILING = { t: 10, m: 1024 * 1024, p: 8 } as const;

/** Thrown for Argon2id parameters outside KDF_FLOOR…KDF_CEILING. */
export class WeakKDFError extends Error {
  constructor() {
    super("The server asked for unsafe key derivation settings. Nothing was sent. Try again later or contact support.");
    this.name = "WeakKDFError";
  }
}

let floorOn = true;

/** Tests only (crypto-check's Go vectors use cheap parameters): turns the floor off or on. */
export function setKDFFloorForTests(on: boolean): void {
  floorOn = on;
}

/** Throws WeakKDFError unless k is Argon2id within the bounds. */
export function checkKDF(k: KDF): asserts k is { alg: "argon2id"; t: number; m: number; p: number } {
  if (k.alg !== "argon2id") throw new WeakKDFError();
  const ok = (n: unknown, lo: number, hi: number) => Number.isInteger(n) && (n as number) >= lo && (n as number) <= hi;
  const lo = floorOn ? KDF_FLOOR : { t: 1, m: 1024, p: 1 };
  if (!ok(k.t, lo.t, KDF_CEILING.t) || !ok(k.m, lo.m, KDF_CEILING.m) || !ok(k.p, lo.p, KDF_CEILING.p)) throw new WeakKDFError();
}

/**
 * Argon2id(password, salt) → 32 bytes (crypt.DeriveMaster). Runs in a Web
 * Worker where there is one, so the page stays responsive for the ~1 s it
 * takes. Refuses parameters outside KDF_FLOOR…KDF_CEILING (checkKDF).
 */
export async function argon2(password: string, salt: Uint8Array, k: KDF): Promise<Uint8Array> {
  checkKDF(k);
  if (typeof Worker === "undefined" || typeof window === "undefined") return argon2Direct(password, salt, k);
  let w: Worker;
  try {
    w = new Worker(new URL("./argon2.worker.ts", import.meta.url), { type: "module" });
  } catch {
    return argon2Direct(password, salt, k);
  }
  try {
    return await new Promise<Uint8Array>((resolve, reject) => {
      w.onmessage = (e: MessageEvent<{ hash?: Uint8Array; error?: string }>) => {
        if (e.data.hash) resolve(e.data.hash);
        else reject(new Error(e.data.error || "argon2 failed"));
      };
      w.onerror = e => reject(new Error(e.message || "argon2 worker failed"));
      w.postMessage({ password, salt, t: k.t, m: k.m, p: k.p });
    });
  } catch {
    // A worker that cannot start (old browser, CSP): do it here, slower UI.
    return argon2Direct(password, salt, k);
  } finally {
    w.terminate();
  }
}

// ── HKDF, AES-GCM ──────────────────────────────────────────────────────────

/** HKDF-SHA256(ikm, salt, info) → 32 bytes, like Go's hkdf.Key. */
export async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: string): Promise<Uint8Array> {
  const key = await subtle().importKey("raw", buf(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await subtle().deriveBits({ name: "HKDF", hash: "SHA-256", salt: buf(salt), info: buf(enc.encode(info)) }, key, 256);
  return new Uint8Array(bits);
}

export async function sha256(b: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().digest("SHA-256", buf(b)));
}

/** Thrown when a box does not open: wrong key, wrong AAD, or damaged. */
export class WrongSecretError extends Error {
  constructor() {
    super("wrong secret");
    this.name = "WrongSecretError";
  }
}

const BOX_VERSION = 1;

/** 0x01 ‖ nonce(12) ‖ AES-256-GCM(key, plain, aad) — crypt's box format. */
export async function sealBox(key: Uint8Array, plain: Uint8Array, aad: string): Promise<Uint8Array> {
  const k = await subtle().importKey("raw", buf(key), "AES-GCM", false, ["encrypt"]);
  const nonce = randomBytes(12);
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: buf(nonce), additionalData: buf(enc.encode(aad)) }, k, buf(plain)));
  const out = new Uint8Array(1 + 12 + ct.length);
  out[0] = BOX_VERSION;
  out.set(nonce, 1);
  out.set(ct, 13);
  return out;
}

export async function openBox(key: Uint8Array, box: Uint8Array, aad: string): Promise<Uint8Array> {
  if (box.length < 1 + 12 + 16 || box[0] !== BOX_VERSION) throw new WrongSecretError();
  const k = await subtle().importKey("raw", buf(key), "AES-GCM", false, ["decrypt"]);
  try {
    return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: buf(box.subarray(1, 13)), additionalData: buf(enc.encode(aad)) }, k, buf(box.subarray(13))));
  } catch {
    throw new WrongSecretError();
  }
}

// ── the AAD strings (internal/crypt, byte for byte) ────────────────────────

/** crypt.SlotAAD */
export function slotAAD(userId: number, generation: number, kind: string, ref = ""): string {
  return `uplance-slot/v1|${userId}|${generation}|${kind}|${ref}`;
}

/** crypt.PrivateAAD */
export function privateAAD(userId: number, generation: number, fingerprint: string): string {
  return `uplance-key/v1|${userId}|${generation}|${fingerprint}`;
}

/** crypt.ClientBoxAAD: the reload box in sessions.client_box. */
export function clientBoxAAD(userId: number): string {
  return `uplance-client/v1|${userId}`;
}

// ── sign-in v2 ─────────────────────────────────────────────────────────────

/**
 * What a password derives (deriveAccount). pinKey is the MAC key of contact
 * key pins (crypto/pins.ts): from the master key with a label of its own, so
 * it never leaves the browser and nothing the server holds (an AK, a private
 * key, an app password) gives it.
 */
export type AccountKeys = { authKey: Uint8Array; kek: Uint8Array; pinKey: Uint8Array };

/**
 * The form of an account password that is stretched: Unicode NFC, so the
 * same password typed where characters are composed differently (NFC "é",
 * NFD "é") gives the same keys. The server does the same
 * (auth.NormalizePassword). Every account-password derivation goes through
 * deriveAccount or passwordKEKv1, which apply it.
 */
export function normalizePassword(password: string): string {
  return password.normalize("NFC");
}

/**
 * The password as typed, when it differs from its NFC form: credentials set
 * before passwords were normalised were derived from it. A check that fails
 * with the NFC form tries this once (asTyped), and nothing else does.
 */
export function legacyPasswordForm(password: string): string | null {
  return normalizePassword(password) === password ? null : password;
}

/**
 * master = Argon2id(NFC(password), salt); authKey and the password KEK from
 * it. asTyped skips the normalisation (the legacy retry, legacyPasswordForm).
 */
export async function deriveAccount(password: string, salt: Uint8Array, k: KDF, asTyped = false): Promise<AccountKeys> {
  const master = await argon2(asTyped ? password : normalizePassword(password), salt, k);
  try {
    return {
      authKey: await hkdf(master, salt, "uplance/auth/v2"), kek: await hkdf(master, salt, "uplance/kek/password/v2"),
      pinKey: await hkdf(master, salt, "uplance/pin/v2"),
    };
  } finally {
    master.fill(0);
  }
}

/**
 * KEK of a stage A password slot (crypt.DeriveKEK with "argon2id"): Argon2id
 * over the password (NFC, as deriveAccount) with the slot's own parameters
 * and salt, then HKDF with info "uplance/kek/password/v1".
 */
export async function passwordKEKv1(password: string, salt: Uint8Array, k: KDF, asTyped = false): Promise<Uint8Array> {
  const ikm = await argon2(asTyped ? password : normalizePassword(password), salt, k);
  try {
    return await hkdf(ikm, salt, "uplance/kek/password/v1");
  } finally {
    ikm.fill(0);
  }
}

/** KEK of a slot whose secret needs no stretching (crypt.DeriveKEK with "hkdf"). */
export function secretKEK(kind: "app" | "recovery", normalized: string, salt: Uint8Array): Promise<Uint8Array> {
  return hkdf(enc.encode(normalized), salt, `uplance/kek/${kind}/v1`);
}

export async function wrapAK(kek: Uint8Array, ak: Uint8Array, aad: string): Promise<Uint8Array> {
  return sealBox(kek, ak, aad);
}

export async function unwrapAK(kek: Uint8Array, wrapped: Uint8Array, aad: string): Promise<Uint8Array> {
  const ak = await openBox(kek, wrapped, aad);
  if (ak.length !== 32) throw new WrongSecretError();
  return ak;
}

/** Opens a sealed private key (user_keys.sealed_private) and reads it with OpenPGP.js. */
export async function openPrivateKey(userId: number, generation: number, fingerprint: string, ak: Uint8Array, sealed: Uint8Array): Promise<PrivateKey> {
  const bin = await openBox(ak, sealed, privateAAD(userId, generation, fingerprint));
  const { readPrivateKey } = await import("openpgp"); // loaded on first unlock, not with the app
  return readPrivateKey({ binaryKey: bin });
}

/** The reload box: JSON [{g, k}] like crypt.Unlocked, sealed under the tab's key. */
export async function sealClientBox(key: Uint8Array, userId: number, aks: Unlocked[], pinKey?: Uint8Array | null): Promise<Uint8Array> {
  const list: Array<{ g: number; k: string } | { p: string }> = aks.map(u => ({ g: u.generation, k: b64(u.ak) }));
  if (pinKey) list.push({ p: b64(pinKey) }); // the pin MAC key (pins.ts), only in this box
  const json = JSON.stringify(list);
  return sealBox(key, enc.encode(json), clientBoxAAD(userId));
}

export async function openClientBox(key: Uint8Array, userId: number, box: Uint8Array): Promise<Unlocked[]> {
  const plain = await openBox(key, box, clientBoxAAD(userId));
  const list = JSON.parse(new TextDecoder().decode(plain)) as Array<{ g?: number; k?: string; p?: string }>;
  return list.filter(x => typeof x.g === "number" && typeof x.k === "string").map(x => ({ generation: x.g!, ak: unb64(x.k!) }));
}

/** The pin MAC key in a client box, if the tab that sealed it held one. */
export async function openClientBoxPin(key: Uint8Array, userId: number, box: Uint8Array): Promise<Uint8Array | null> {
  const plain = await openBox(key, box, clientBoxAAD(userId));
  const list = JSON.parse(new TextDecoder().decode(plain)) as Array<{ p?: string }>;
  const p = list.find(x => typeof x.p === "string")?.p;
  return p ? unb64(p) : null;
}

// ── secrets people type ────────────────────────────────────────────────────

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** 160 random bits as 32 base32 characters in groups of four (crypt.NewRecoveryKey). */
export function newRecoveryKey(): string {
  const raw = randomBytes(20);
  let bits = 0, value = 0, s = "";
  for (const byte of raw) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      s += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return s.match(/.{4}/g)!.join("-");
}

/** crypt.NormalizeRecoveryKey: null when it is not a recovery key. */
export function normalizeRecoveryKey(input: string): string | null {
  let s = "";
  for (const ch of input.toUpperCase()) {
    if ((ch >= "A" && ch <= "Z") || (ch >= "2" && ch <= "7")) s += ch;
    else if (ch === "0") s += "O";
    else if (ch === "1") s += "I";
    else if (ch === "8") s += "B";
    else if (ch === " " || ch === "-" || ch === "\t" || ch === "\n" || ch === "\r") continue;
    else return null;
  }
  return s.length === 32 ? s : null;
}

/** auth.NormalizeAppPassword */
export function normalizeAppPassword(s: string): string {
  return s.replace(/[ -]/g, "").toLowerCase();
}

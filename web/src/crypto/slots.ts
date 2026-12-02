// Opening the password slots of an account in the browser (docs/E2EE.md,
// stage B). Kept apart from unlock.ts (which talks to the API) so that
// scripts/crypto-check.mjs can run it on Node.

import { deriveAccount, passwordKEKv1, secretKEK, slotAAD, unb64, unwrapAK, type KDF, type Unlocked } from "./kdf.ts"; // .ts: Node runs this file directly

type Slot = { generation: number; kind: string; salt: string; kdf: KDF; wrapped: string };

/** The part of the key material (GET /api/keys/slots) that opening needs. */
export type SlotMaterial = {
  userId: number;
  /** users.auth_salt and the KDF of the master key (base64 salt). */
  salt: string;
  kdf: KDF;
  slots: Slot[];
  /** The recovery slots of every generation (keyring.Material.Recovery). */
  recovery?: Slot[];
};

/** Every AK that kek opens among the password slots. */
export async function openSlots(mat: SlotMaterial, kek: Uint8Array): Promise<Unlocked[]> {
  const out: Unlocked[] = [];
  for (const s of mat.slots) {
    if (s.kind !== "password" || s.kdf.alg !== "v2") continue;
    try {
      out.push({ generation: s.generation, ak: await unwrapAK(kek, unb64(s.wrapped), slotAAD(mat.userId, s.generation, "password")) });
    } catch {
      // another password's slot (an older generation)
    }
  }
  return out;
}

/**
 * The password slots of generations from before a reset: each keeps the salt
 * of its time, so the password is stretched once more per such salt. Stage A
 * slots (kdf argon2id) carry their own Argon2id parameters and salt and open
 * as crypt.DeriveKEK does (passwordKEKv1). skip holds the generations already
 * open (and gets the new ones). asTyped: the password is not normalised
 * (kdf.ts legacyPasswordForm).
 */
export async function openOlderSlots(mat: SlotMaterial, password: string, skip: Set<number>, asTyped = false): Promise<Unlocked[]> {
  const out: Unlocked[] = [];
  const take = (u: Unlocked) => {
    if (skip.has(u.generation)) return;
    skip.add(u.generation);
    out.push(u);
  };
  const older = mat.slots.filter(s => s.kind === "password" && s.kdf.alg === "v2" && s.salt !== mat.salt && !skip.has(s.generation));
  for (const salt of new Set(older.map(s => s.salt))) {
    const keys = await deriveAccount(password, unb64(salt), mat.kdf, asTyped);
    try {
      for (const u of await openSlots({ ...mat, slots: older.filter(s => s.salt === salt) }, keys.kek)) take(u);
    } finally {
      keys.authKey.fill(0);
      keys.kek.fill(0);
    }
  }
  // Stage A: one Argon2id per distinct salt and parameters.
  const groups = new Map<string, Slot[]>();
  for (const s of mat.slots) {
    if (s.kind !== "password" || s.kdf.alg !== "argon2id" || skip.has(s.generation)) continue;
    const key = s.salt + "|" + JSON.stringify(s.kdf);
    groups.set(key, [...(groups.get(key) ?? []), s]);
  }
  for (const group of groups.values()) {
    if (group.every(s => skip.has(s.generation))) continue;
    let kek: Uint8Array;
    try {
      kek = await passwordKEKv1(password, unb64(group[0].salt), group[0].kdf, asTyped);
    } catch {
      continue; // parameters this browser cannot run
    }
    try {
      for (const s of group) {
        try {
          take({ generation: s.generation, ak: await unwrapAK(kek, unb64(s.wrapped), slotAAD(mat.userId, s.generation, "password")) });
        } catch {
          // another password's slot
        }
      }
    } finally {
      kek.fill(0);
    }
  }
  return out;
}

/**
 * Every AK the recovery key opens (keyring.Material.Recovery): HKDF with info
 * "uplance/kek/recovery/v1" over the normalized key, as crypt.DeriveKEK.
 */
export async function openRecoverySlots(mat: SlotMaterial, normalized: string): Promise<Unlocked[]> {
  const out: Unlocked[] = [];
  for (const s of mat.recovery ?? []) {
    if (s.kind !== "recovery" || s.kdf.alg !== "hkdf") continue;
    const kek = await secretKEK("recovery", normalized, unb64(s.salt));
    try {
      out.push({ generation: s.generation, ak: await unwrapAK(kek, unb64(s.wrapped), slotAAD(mat.userId, s.generation, "recovery")) });
    } catch {
      // another recovery key's slot
    } finally {
      kek.fill(0);
    }
  }
  return out;
}

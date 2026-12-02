// Making an account key in the browser (docs/E2EE.md, sign-up v2 and v2
// accounts without an active key): the OpenPGP key, the account key (AK)
// that seals it, the recovery key, and their slots. The server only gets
// them wrapped (POST /api/keys/setup).

import { api, isApiError } from "@/api/client";
import { b64, newRecoveryKey, normalizeRecoveryKey, privateAAD, randomBytes, sealBox, secretKEK, slotAAD, unb64, wrapAK } from "./kdf";
import type { KeyMaterial } from "./unlock";

/**
 * Generates and uploads the next key generation. kek and authKey come from
 * the account password (deriveAccount with material.salt). Returns the new
 * recovery key to show once, or "" when another tab made the key meanwhile.
 */
export async function runSetup(mat: KeyMaterial, kek: Uint8Array, authKey: Uint8Array, email: string): Promise<string> {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await setupOnce(mat, kek, authKey, email);
    } catch (e) {
      if (!isApiError(e, "generation_changed") || attempt > 0) throw e;
      mat = await api.get<KeyMaterial>("/api/keys/slots");
      if (!mat.needsSetup) return "";
    }
  }
  return "";
}

/** A key generation made here, as POST /api/keys/setup (and a password change's "setup") takes it. */
export type NewGeneration = {
  generation: number;
  fingerprint: string;
  publicKey: string;
  sealedPrivate: string;
  slots: { kind: "password" | "recovery"; salt: string; kdf: { alg: string }; wrapped: string }[];
};

/**
 * Makes generation gen of user uid: the OpenPGP key, its AK (sealing the
 * private key), the password slot under kek with salt (the account's
 * auth_salt, or a password change's new salt) and a recovery slot. Returns
 * the upload, the recovery key to show once, and the AK (the caller wipes it).
 */
export async function makeGeneration(uid: number, gen: number, kek: Uint8Array, salt: Uint8Array, email: string):
  Promise<{ body: NewGeneration; recovery: string; ak: Uint8Array }> {
  // Ed25519 + Curve25519 v4 (crypt.GenerateKey); back-dated a little, so
  // a device clock that runs ahead does not make a key from the future.
  const { generateKey } = await import("openpgp");
  const { privateKey, publicKey } = await generateKey({
    type: "ecc", curve: "curve25519Legacy", userIDs: [{ email }], format: "object",
    date: new Date(Date.now() - 5 * 60 * 1000),
  });
  const fingerprint = privateKey.getFingerprint().toUpperCase();
  const ak = randomBytes(32);
  try {
    const sealedPrivate = await sealBox(ak, privateKey.write() as Uint8Array, privateAAD(uid, gen, fingerprint));
    const pw = await wrapAK(kek, ak, slotAAD(uid, gen, "password"));
    const recovery = newRecoveryKey();
    const recSalt = randomBytes(16);
    const recKEK = await secretKEK("recovery", normalizeRecoveryKey(recovery)!, recSalt);
    const rec = await wrapAK(recKEK, ak, slotAAD(uid, gen, "recovery"));
    const body: NewGeneration = {
      generation: gen,
      fingerprint,
      publicKey: b64(publicKey.write() as Uint8Array),
      sealedPrivate: b64(sealedPrivate),
      slots: [
        { kind: "password", salt: b64(salt), kdf: { alg: "v2" }, wrapped: b64(pw) },
        { kind: "recovery", salt: b64(recSalt), kdf: { alg: "hkdf" }, wrapped: b64(rec) },
      ],
    };
    return { body, recovery, ak };
  } catch (e) {
    ak.fill(0);
    throw e;
  }
}

async function setupOnce(mat: KeyMaterial, kek: Uint8Array, authKey: Uint8Array, email: string): Promise<string> {
  const { body, recovery, ak } = await makeGeneration(mat.userId, mat.nextGeneration, kek, unb64(mat.salt), email);
  try {
    await api.post("/api/keys/setup", { authKey: b64(authKey), ...body });
    return recovery;
  } finally {
    ak.fill(0);
  }
}

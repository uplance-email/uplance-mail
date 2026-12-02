// User IDs for the paired address (docs/E2EE.md): adds a user ID with a fresh
// self-certification for the paired partner of the key's own primary
// address (name@uplance.email for name@uplance.cloud). Runs where the
// decrypted private key is (the mail worker, mailworker.ts); the server
// checks the result (PUT /api/keys/public, internal/crypt MergeUserIDs) and
// keeps only the new user ID with its self-certification.
//
// The address to sign is derived here, from the key and PAIRED_DOMAINS,
// never taken from the server: a compromised server (or one the desktop
// app talks to) must not get the user's key to certify an alias or someone
// else's address. The server's list is only a hint whether the partner
// address is active on the account.
//
// Nothing else of the key changes: the primary key, the subkeys and their
// binding signatures, the existing user IDs and their signatures stay as
// the server has them (the fingerprint therefore too). The new
// certification carries the primary user's key expiry, flags, features and
// preferences (the server requires that) and does not claim the primary
// user ID, so the sign-up address stays primary.

import * as openpgp from "openpgp";

/**
 * The paired platform domains (internal/paired, UPLANCEMAIL_DOMAINS_PAIRED
 * on the server): each domain's partner. A built-in constant on purpose,
 * see above.
 */
export const PAIRED_DOMAINS: Readonly<Record<string, string>> = { "uplance.cloud": "uplance.email", "uplance.email": "uplance.cloud" };

/** User IDs an account key carries at most: the sign-up address and its partner. */
export const MAX_USER_IDS = 2;

/** The addresses of a key's user IDs, lower case, in key order. */
export function keyEmails(key: openpgp.Key): string[] {
  const out: string[] = [];
  for (const u of key.users) {
    const e = u.userID?.email?.toLowerCase();
    if (e && !out.includes(e)) out.push(e);
  }
  return out;
}

/** The partner of email under pairs, or null. */
export function pairedAddress(email: string, pairs: Readonly<Record<string, string>> = PAIRED_DOMAINS): string | null {
  const at = email.lastIndexOf("@");
  if (at <= 0) return null;
  const partner = pairs[email.slice(at + 1).toLowerCase()];
  return partner ? email.slice(0, at).toLowerCase() + "@" + partner : null;
}

/**
 * Adds the user ID "<partner>" for the paired partner of the stored key's
 * primary user ID (binary, as GET /api/keys/user-ids answers it), signed by
 * privateKey's primary key. hint: the server's list of the account's
 * addresses; the partner is added only if it is on it (null: no hint).
 * Returns the key to upload, or null when there is nothing to add. Throws
 * when privateKey is not the stored key or cannot sign. The signature is
 * dated 5 minutes back (as setup dates the key), so a device clock that runs
 * ahead does not make it one from the future; never before the key itself.
 */
export async function addPairedUserID(privateKey: openpgp.PrivateKey, storedPublic: Uint8Array, hint: string[] | null,
  opts: { pairs?: Readonly<Record<string, string>>; date?: Date } = {}): Promise<{ key: Uint8Array; added: string[] } | null> {
  const pub = await openpgp.readKey({ binaryKey: storedPublic });
  const date = opts.date ?? new Date(Math.max(Date.now() - 5 * 60 * 1000, pub.getCreationTime().getTime()));
  if (pub.getFingerprint() !== privateKey.getFingerprint()) throw new Error("not the account's key");
  const signer = privateKey.keyPacket;
  if (!signer.isDecrypted()) throw new Error("the key is locked");
  const primary = (await pub.getPrimaryUser()).user.userID?.email?.toLowerCase() ?? "";
  const partner = pairedAddress(primary, opts.pairs);
  if (!partner || keyEmails(pub).includes(partner)) return null;
  if (hint && !hint.map(a => a.trim().toLowerCase()).includes(partner)) return null;
  if (pub.users.length >= MAX_USER_IDS) return null;
  const todo = [partner];

  // The preferences and flags of the new certifications are those of the
  // primary user's self-certification, so the key reads the same whichever
  // user ID a sender picks.
  const { selfCertification: ref } = await pub.getPrimaryUser();
  const config = { ...openpgp.config };
  const packets: openpgp.AnyPacket[] = [];
  for (const email of todo) {
    const userID = openpgp.UserIDPacket.fromObject({ email });
    const sig = new openpgp.SignaturePacket();
    sig.signatureType = openpgp.enums.signature.certPositive;
    sig.publicKeyAlgorithm = signer.algorithm;
    sig.hashAlgorithm = openpgp.enums.hash.sha256;
    sig.keyFlags = ref.keyFlags;
    sig.keyExpirationTime = ref.keyExpirationTime;
    sig.preferredSymmetricAlgorithms = ref.preferredSymmetricAlgorithms;
    sig.preferredHashAlgorithms = ref.preferredHashAlgorithms;
    sig.preferredCompressionAlgorithms = ref.preferredCompressionAlgorithms;
    sig.preferredAEADAlgorithms = ref.preferredAEADAlgorithms;
    sig.features = ref.features;
    const s = sig as unknown as { keyNeverExpires: boolean | null; preferredCipherSuites: unknown; isPrimaryUserID: boolean | null };
    const r = ref as unknown as typeof s;
    s.keyNeverExpires = r.keyNeverExpires;
    s.preferredCipherSuites = r.preferredCipherSuites;
    s.isPrimaryUserID = null;
    const data = { userID, key: signer };
    // sign() takes the config as a fifth argument (its typing leaves it out).
    await (sig.sign as (k: unknown, d: unknown, date: Date, detached: boolean, c: unknown) => Promise<void>)
      .call(sig, signer, data, date, false, config);
    await sig.verify(pub.keyPacket, openpgp.enums.signature.certPositive, { userID, key: pub.keyPacket }, date, false, config);
    packets.push(userID, sig);
  }

  // The stored key with the new user IDs before the first subkey.
  const list = pub.toPacketList();
  let at = list.findIndex(p => (p.constructor as unknown as { tag: number }).tag === openpgp.enums.packet.publicSubkey);
  if (at < 0) at = list.length;
  const out = new openpgp.PacketList<openpgp.AnyPacket>();
  out.push(...list.slice(0, at), ...packets, ...list.slice(at));
  const key = out.write();

  // What goes up must read as the same key with the new user IDs.
  const check = await openpgp.readKey({ binaryKey: key });
  const subs = (k: openpgp.Key) => k.getSubkeys().map(s => s.getFingerprint()).join(",");
  if (check.getFingerprint() !== pub.getFingerprint() || subs(check) !== subs(pub)) throw new Error("the key changed");
  for (const email of todo) {
    if (!keyEmails(check).includes(email)) throw new Error("a user ID went missing");
  }
  return { key, added: todo };
}

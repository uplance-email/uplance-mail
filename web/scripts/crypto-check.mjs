// Checks src/crypto/kdf.ts against the Go test vectors (docs/E2EE.md,
// sign-in v2): Argon2id, HKDF, AES-GCM boxes and the AAD strings must match
// internal/crypt byte for byte. The vectors come from
// internal/crypt/vectors_test.go (UPLANCE_WRITE_VECTORS=1 makes them again).
// Node runs the TypeScript sources directly (type stripping, Node ≥ 23.6).
//
//   node scripts/crypto-check.mjs

import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { generateKey } from "openpgp";
import {
  b64, clientBoxAAD, deriveAccount, legacyPasswordForm, newRecoveryKey, normalizePassword, normalizeAppPassword, normalizeRecoveryKey, openBox, openClientBox,
  openPrivateKey, passwordKEKv1, privateAAD, randomBytes, sealBox, sealClientBox, secretKEK, setKDFFloorForTests, sha256, slotAAD, unb64,
  unwrapAK, WeakKDFError, wrapAK, WrongSecretError,
} from "../src/crypto/kdf.ts";
import { openOlderSlots, openRecoverySlots, openSlots } from "../src/crypto/slots.ts";
import * as openpgp from "openpgp";
import PostalMime from "postal-mime";
import { newMessageId } from "../src/crypto/mime.ts";
import {
  buildEncryptedMail, buildEncryptedSend, decryptWithPassword, deriveAccess, encryptWithPassword, HIDDEN_SUBJECT, MAX_PLAINTEXT, openInlinePgp, OpenRefusedError, openSecureMime, passwordStrength,
  SECURE_KDF, verifiedWhole,
} from "../src/crypto/pgpmime.ts";
import { decryptWith } from "../src/crypto/pgp.ts";
import { addPairedUserID, keyEmails, MAX_USER_IDS, pairedAddress } from "../src/crypto/uids.ts";

// The Go vectors use cheap Argon2id parameters, below what the browser
// accepts from a server; the floor itself is checked further down.
setKDFFloorForTests(false);

const v = JSON.parse(await readFile(new URL("../src/crypto/testdata/vectors.json", import.meta.url), "utf8"));
const u = s => unb64(s);
const eq = (a, b, what) => assert.equal(b64(a), b64(b), what);

let failed = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log("ok  ", name);
  } catch (e) {
    failed++;
    console.log("FAIL", name);
    console.log("     ", e instanceof Error ? e.message : e);
  }
}

let keys;
await check("Argon2id + HKDF: authKey and KEK", async () => {
  keys = await deriveAccount(v.password, u(v.salt), v.kdf);
  eq(keys.authKey, u(v.authKey), "authKey");
  eq(keys.kek, u(v.kek), "kek");
  eq(await sha256(keys.authKey), u(v.verifier), "verifier");
});

await check("AAD strings", () => {
  assert.equal(slotAAD(v.userId, v.generation, "password"), v.slotAAD);
  assert.equal(privateAAD(v.userId, v.generation, v.fingerprint), v.privateAAD);
  assert.equal(clientBoxAAD(v.userId), v.boxAAD);
  assert.equal(slotAAD(v.userId, v.generation, "recovery"), v.recovery.aad);
  assert.equal(slotAAD(v.userId, v.generation, "app", "7"), v.app.aad);
});

await check("password slot: Go's box opens, ours opens in Go's format", async () => {
  const kek = u(v.kek);
  eq(await unwrapAK(kek, u(v.wrapped), v.slotAAD), u(v.ak), "ak");
  const mine = await wrapAK(kek, u(v.ak), v.slotAAD);
  assert.equal(mine[0], 1, "box version");
  assert.equal(mine.length, u(v.wrapped).length, "box size");
  eq(await unwrapAK(kek, mine, v.slotAAD), u(v.ak), "round trip");
  await assert.rejects(unwrapAK(kek, u(v.wrapped), slotAAD(v.userId, v.generation + 1, "password")), WrongSecretError);
});

await check("sealed private key opens with OpenPGP.js", async () => {
  const key = await openPrivateKey(v.userId, v.generation, v.fingerprint, u(v.ak), u(v.sealedPrivate));
  assert.equal(key.getFingerprint().toUpperCase(), v.fingerprint);
  assert.ok(key.isDecrypted());
});

await check("client box (sessions.client_box)", async () => {
  const aks = await openClientBox(u(v.boxKey), v.userId, u(v.clientBox));
  assert.equal(aks.length, 1);
  assert.equal(aks[0].generation, v.generation);
  eq(aks[0].ak, u(v.ak), "ak");
  const mine = await sealClientBox(u(v.boxKey), v.userId, aks);
  const back = await openBox(u(v.boxKey), mine, v.boxAAD);
  const json = JSON.parse(new TextDecoder().decode(back));
  assert.deepEqual(json, [{ g: v.generation, k: v.ak }], "Go's JSON shape");
});

await check("recovery and app slots", async () => {
  assert.equal(normalizeRecoveryKey(v.recovery.secret), v.recovery.normalized);
  assert.equal(normalizeAppPassword(v.app.secret), v.app.normalized);
  for (const [kind, s] of [["recovery", v.recovery], ["app", v.app]]) {
    const kek = await secretKEK(kind, s.normalized, u(s.salt));
    eq(kek, u(s.kek), kind + " kek");
    eq(await unwrapAK(kek, u(s.wrapped), s.aad), u(v.ak), kind + " ak");
  }
});

await check("new recovery keys have crypt.NewRecoveryKey's format", () => {
  for (let i = 0; i < 50; i++) {
    const k = newRecoveryKey();
    assert.match(k, /^[A-Z2-7]{4}(-[A-Z2-7]{4}){7}$/);
    assert.equal(normalizeRecoveryKey(k), k.replaceAll("-", ""));
  }
});

await check("a box with another AAD or key does not open", async () => {
  const box = await sealBox(u(v.boxKey), new Uint8Array([1, 2, 3]), "a");
  await assert.rejects(openBox(u(v.boxKey), box, "b"), WrongSecretError);
  await assert.rejects(openBox(u(v.kek), box, "a"), WrongSecretError);
});

// After a reset, the older generation's password slot keeps the salt of its
// time: the unlock dialog opens it with the earlier password.
await check("older generation under an earlier salt", async () => {
  const userId = 7, oldSalt = randomBytes(16), newSalt = randomBytes(16);
  const ak1 = randomBytes(32), ak2 = randomBytes(32);
  const oldKeys = await deriveAccount("old password", oldSalt, v.kdf);
  const newKeys = await deriveAccount("new password", newSalt, v.kdf);
  const slot = async (gen, kek, ak, salt) => ({ generation: gen, kind: "password", salt: b64(salt), kdf: { alg: "v2" },
    wrapped: b64(await wrapAK(kek, ak, slotAAD(userId, gen, "password"))) });
  const mat = { userId, salt: b64(newSalt), kdf: v.kdf, slots: [await slot(1, oldKeys.kek, ak1, oldSalt), await slot(2, newKeys.kek, ak2, newSalt)] };
  const current = await openSlots(mat, newKeys.kek);
  assert.deepEqual(current.map(x => x.generation), [2], "the current password opens the current generation only");
  eq(current[0].ak, ak2, "current ak");
  assert.deepEqual(await openOlderSlots(mat, "new password", new Set([2])), [], "the new password opens no older slot");
  assert.deepEqual(await openOlderSlots(mat, "wrong", new Set()), [], "a wrong password opens nothing");
  const skip = new Set([2]);
  const older = await openOlderSlots(mat, "old password", skip);
  assert.deepEqual(older.map(x => x.generation), [1], "the earlier password opens the older generation");
  eq(older[0].ak, ak1, "older ak");
  assert.ok(skip.has(1), "skip gets the opened generation");
});

// A stage A password slot (kdf argon2id, its own salt and parameters), made
// by Go (vectors passwordV1): the unlock dialog opens it like crypt.DeriveKEK.
await check("stage A argon2id password slot (Go vector)", async () => {
  const p = v.passwordV1;
  eq(await passwordKEKv1(p.password, u(p.salt), p.kdf), u(p.kek), "kek");
  const gen = v.generation - 1;
  assert.equal(slotAAD(v.userId, gen, "password"), p.aad);
  const mat = { userId: v.userId, salt: v.salt, kdf: v.kdf, slots: [
    { generation: gen, kind: "password", salt: b64(u(p.salt)), kdf: p.kdf, wrapped: b64(u(p.wrapped)) },
  ] };
  assert.deepEqual(await openOlderSlots(mat, "wrong", new Set()), [], "a wrong password opens nothing");
  assert.deepEqual(await openOlderSlots(mat, p.password, new Set([gen])), [], "an open generation is skipped");
  const skip = new Set();
  const got = await openOlderSlots(mat, p.password, skip);
  assert.deepEqual(got.map(x => x.generation), [gen]);
  eq(got[0].ak, u(v.ak), "ak");
  assert.ok(skip.has(gen), "skip gets the opened generation");
});

// The unlock dialog's recovery key (keyring.Material.Recovery), Go's slot.
await check("recovery slots in the key material", async () => {
  const s = v.recovery;
  const mat = { userId: v.userId, salt: v.salt, kdf: v.kdf, slots: [],
    recovery: [{ generation: v.generation, kind: "recovery", salt: b64(u(s.salt)), kdf: { alg: "hkdf" }, wrapped: b64(u(s.wrapped)) }] };
  const got = await openRecoverySlots(mat, s.normalized);
  assert.deepEqual(got.map(x => x.generation), [v.generation]);
  eq(got[0].ak, u(v.ak), "ak");
  assert.deepEqual(await openRecoverySlots(mat, normalizeRecoveryKey(newRecoveryKey())), [], "another recovery key opens nothing");
});

// A key as setup.ts makes it, sealed under the vectors' AK. Written once;
// internal/crypt's TestBrowserKey checks that Go reads it (validation at
// POST /api/keys/setup, and the private key for mail apps).
const keyFile = new URL("../src/crypto/testdata/browser-key.json", import.meta.url);
await check("browser key fixture", async () => {
  let fx;
  try {
    fx = JSON.parse(await readFile(keyFile, "utf8"));
  } catch {
    const email = "anna@example.org";
    const { privateKey, publicKey } = await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email }], format: "object" });
    const fingerprint = privateKey.getFingerprint().toUpperCase();
    const sealed = await sealBox(u(v.ak), privateKey.write(), privateAAD(v.userId, v.generation, fingerprint));
    fx = { email, fingerprint, publicKey: b64(publicKey.write()), sealedPrivate: b64(sealed) };
    await writeFile(keyFile, JSON.stringify(fx, null, 2) + "\n");
    console.log("     wrote", keyFile.pathname);
  }
  const key = await openPrivateKey(v.userId, v.generation, fx.fingerprint, u(v.ak), u(fx.sealedPrivate));
  assert.equal(key.getFingerprint().toUpperCase(), fx.fingerprint);
});

// ── user IDs for the paired address (src/crypto/uids.ts) ──
// Both kinds of account key: one OpenPGP.js made (the browser key fixture)
// and one go-crypto made (crypt.GenerateKey, the vectors), both for
// anna@example.org, paired here (test pairs) with uplance.email. The uploads
// are written once to testdata/browser-uids.json; internal/crypt's
// TestBrowserUserIDs checks that MergeUserIDs accepts them.
const alice0 = (await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "x@example.org" }], format: "object" })).privateKey;
const testPairs = { "example.org": "uplance.email" };
const uidsFile = new URL("../src/crypto/testdata/browser-uids.json", import.meta.url);
const uidCases = [];
for (const kind of ["openpgpjs", "go"]) {
  await check(`paired user ID (${kind} key): added, fingerprint, subkeys and old mail unchanged`, async () => {
    const fx = JSON.parse(await readFile(keyFile, "utf8"));
    const [fp, pubB64, sealed] = kind === "go" ? [v.fingerprint, v.publicKey, v.sealedPrivate] : [fx.fingerprint, fx.publicKey, fx.sealedPrivate];
    const key = await openPrivateKey(v.userId, v.generation, fp, u(v.ak), u(sealed));
    const stored = u(pubB64);
    const before = await openpgp.readKey({ binaryKey: stored });
    const signup = keyEmails(before)[0];
    assert.equal(signup, "anna@example.org");
    const old = await openpgp.encrypt({ message: await openpgp.createMessage({ binary: new TextEncoder().encode("old mail") }),
      encryptionKeys: before, format: "binary" });

    // The hint is what the server lists; anything on it but the derived partner is ignored.
    const hint = [signup, "anna@uplance.email", "mellow.storm.1443@uplance.cloud", "ceo@bank.example"];
    const t0 = Date.now();
    const res = await addPairedUserID(key, stored, hint, { pairs: testPairs });
    assert.ok(res, "something added");
    assert.deepEqual(res.added, ["anna@uplance.email"]);
    const after = await openpgp.readKey({ binaryKey: res.key });
    assert.equal(after.getFingerprint(), before.getFingerprint(), "fingerprint");
    assert.deepEqual(after.getSubkeys().map(s => s.getFingerprint()), before.getSubkeys().map(s => s.getFingerprint()), "subkeys");
    assert.deepEqual(keyEmails(after), [signup, "anna@uplance.email"]);
    assert.equal((await after.getPrimaryUser()).user.userID.email, signup, "the sign-up address stays primary");
    for (const r of await after.verifyAllUsers()) assert.equal(r.valid, true, `self-certification of ${r.userID}`);
    assert.equal((await after.getEncryptionKey()).getFingerprint(), (await before.getEncryptionKey()).getFingerprint(), "encryption subkey");
    assert.equal(String(await after.getExpirationTime()), String(await before.getExpirationTime()), "expiry");
    const props = c => JSON.stringify([c.preferredSymmetricAlgorithms, c.preferredHashAlgorithms, c.preferredCompressionAlgorithms,
      c.keyFlags && [...c.keyFlags], c.features && [...c.features], c.keyExpirationTime || 0]);
    const ref = (await before.getPrimaryUser()).selfCertification;
    const added = after.users[1].selfCertifications[0];
    assert.equal(props(added), props(ref), "expiry, flags, features and preferences copied");
    assert.ok(!added.isPrimaryUserID, "not primary");
    const back = t0 - added.created.getTime();
    assert.ok(back > 4 * 60 * 1000 && back < 6 * 60 * 1000, `dated 5 minutes back (${back} ms)`);
    assert.equal(after.toPacketList().length, before.toPacketList().length + 2, "one user ID and one certification more");

    // Old mail opens, new mail to the new key opens, signatures verify with it.
    eq(await decryptWith([key], old), new TextEncoder().encode("old mail"), "old mail");
    const fresh = await openpgp.encrypt({ message: await openpgp.createMessage({ text: "new" }), encryptionKeys: after, signingKeys: key, format: "binary" });
    const opened = await openpgp.decrypt({ message: await openpgp.readMessage({ binaryMessage: fresh }), decryptionKeys: key, verificationKeys: after, expectSigned: true });
    assert.equal(opened.data, "new");

    // Idempotent; nothing when the server does not list the partner; the
    // built-in pairs do not pair example.org; the wrong key.
    assert.equal(await addPairedUserID(key, res.key, hint, { pairs: testPairs }), null, "nothing left to add");
    assert.equal(await addPairedUserID(key, stored, [signup, "ceo@bank.example"], { pairs: testPairs }), null, "partner not active");
    assert.equal(await addPairedUserID(key, stored, hint), null, "example.org is not a paired domain");
    await assert.rejects(addPairedUserID(alice0, stored, hint, { pairs: testPairs }), /not the account's key/);
    uidCases.push({ kind, fingerprint: fp, stored: pubB64, upload: b64(res.key), added: res.added });
  });
}

// Security review: a compromised server lists any addresses (an alias, an
// external address) and any limit; the browser signs only the partner it
// derives itself from the key and the built-in pairs.
await check("paired user ID: never an address only the server names", async () => {
  const { privateKey, publicKey } = await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "anna@uplance.cloud" }],
    format: "object", date: new Date(Date.now() - 3600_000) });
  assert.equal(pairedAddress("Anna@uplance.cloud"), "anna@uplance.email");
  assert.equal(pairedAddress("anna@uplance.email"), "anna@uplance.cloud");
  assert.equal(pairedAddress("anna@example.org"), null);
  const res = await addPairedUserID(privateKey, publicKey.write(), ["anna@uplance.email", "mellow.storm.1443@uplance.cloud", "ceo@bank.example"]);
  assert.deepEqual(res.added, ["anna@uplance.email"]);
  const k = await openpgp.readKey({ binaryKey: res.key });
  assert.deepEqual(keyEmails(k), ["anna@uplance.cloud", "anna@uplance.email"]);
  // Only foreign addresses on the list: nothing is signed at all.
  assert.equal(await addPairedUserID(privateKey, publicKey.write(), ["mellow.storm.1443@uplance.cloud", "ceo@bank.example"]), null);
  // A key that has MAX_USER_IDS already gets nothing more.
  assert.equal(MAX_USER_IDS, 2);
  const two = (await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "bob@uplance.cloud" }, { email: "bob@x.test" }], format: "object" })).privateKey;
  assert.equal(await addPairedUserID(two, two.toPublic().write(), ["bob@uplance.email"]), null);
});

// Security review, round 2. Compatibility: OpenPGP.js keys as setup.ts
// makes them and go-crypto keys as crypt.GenerateKey makes them
// (testdata/go-keys.json, written by internal/crypt's TestWriteGoKeys) all
// get the paired user ID here, and internal/crypt's TestBrowserReviewFixture
// checks that the server takes every one of them (no legitimate key locked
// out). Residual: OpenPGP.js self-certifications whose features (0x03) and
// v5 AEAD preferences, or two key-flag octets, differ from the primary
// user's, which the server must refuse.
const reviewFile = new URL("../src/crypto/testdata/browser-uids-review.json", import.meta.url);
await check("paired user ID: setup-style keys of both kinds all get it", async () => {
  const hint = ["anna@uplance.cloud", "anna@uplance.email"];
  const compat = [];
  for (let i = 0; i < 20; i++) {
    const { privateKey, publicKey } = await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "anna@uplance.cloud" }],
      format: "object", date: new Date(Date.now() - 5 * 60 * 1000) });
    const stored = publicKey.write();
    const res = await addPairedUserID(privateKey, stored, hint);
    assert.deepEqual(res?.added, ["anna@uplance.email"], `openpgpjs key ${i}`);
    compat.push({ kind: "openpgpjs", fingerprint: privateKey.getFingerprint().toUpperCase(), stored: b64(stored), upload: b64(res.key) });
  }
  const goKeys = JSON.parse(await readFile(new URL("../src/crypto/testdata/go-keys.json", import.meta.url), "utf8"));
  assert.ok(goKeys.length >= 10, "go keys");
  for (const g of goKeys) {
    const priv = await openpgp.readPrivateKey({ binaryKey: u(g.private) });
    const res = await addPairedUserID(priv, u(g.stored), hint);
    assert.deepEqual(res?.added, ["anna@uplance.email"], `go key ${g.fingerprint}`);
    const after = await openpgp.readKey({ binaryKey: res.key });
    for (const r of await after.verifyAllUsers()) assert.equal(r.valid, true, `self-certification of ${r.userID}`);
    compat.push({ kind: "go", fingerprint: g.fingerprint, stored: g.stored, upload: b64(res.key) });
  }

  // The reviewer's residual variants, signed by hand with OpenPGP.js.
  const { privateKey, publicKey } = await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "anna@uplance.cloud" }],
    format: "object", date: new Date(Date.now() - 3600_000) });
  const pub = await openpgp.readKey({ binaryKey: publicKey.write() });
  const { selfCertification: ref } = await pub.getPrimaryUser();
  const signer = privateKey.keyPacket;
  const uploads = {};
  const variants = {
    features03_aeadOCB: s => { s.features = [0x03]; s.preferredAEADAlgorithms = [openpgp.enums.aead.ocb]; },
    flags2octets: s => { s.keyFlags = [ref.keyFlags[0], 0x08]; },
  };
  for (const [name, mut] of Object.entries(variants)) {
    const userID = openpgp.UserIDPacket.fromObject({ email: "anna@uplance.email" });
    const sig = new openpgp.SignaturePacket();
    sig.signatureType = openpgp.enums.signature.certPositive;
    sig.publicKeyAlgorithm = signer.algorithm;
    sig.hashAlgorithm = openpgp.enums.hash.sha256;
    sig.keyFlags = ref.keyFlags; sig.keyExpirationTime = ref.keyExpirationTime;
    sig.preferredSymmetricAlgorithms = ref.preferredSymmetricAlgorithms; sig.preferredHashAlgorithms = ref.preferredHashAlgorithms;
    sig.preferredCompressionAlgorithms = ref.preferredCompressionAlgorithms; sig.preferredAEADAlgorithms = ref.preferredAEADAlgorithms;
    sig.features = ref.features; sig.keyNeverExpires = ref.keyNeverExpires; sig.preferredCipherSuites = ref.preferredCipherSuites;
    mut(sig);
    await sig.sign(signer, { userID, key: signer }, new Date(Date.now() - 60_000), false, { ...openpgp.config });
    // OpenPGP.js itself takes them as valid: only the server's raw comparison stops them.
    await sig.verify(pub.keyPacket, openpgp.enums.signature.certPositive, { userID, key: pub.keyPacket }, new Date(), false, openpgp.config);
    const list = pub.toPacketList();
    const at = list.findIndex(p => p.constructor.tag === openpgp.enums.packet.publicSubkey);
    const pl = new openpgp.PacketList();
    pl.push(...list.slice(0, at), userID, sig, ...list.slice(at));
    uploads[name] = b64(pl.write());
  }
  try {
    await readFile(reviewFile, "utf8");
  } catch {
    await writeFile(reviewFile, JSON.stringify({ compat, residual: { stored: b64(publicKey.write()), uploads } }, null, 1) + "\n");
    console.log("     wrote", reviewFile.pathname);
  }
});

await check("user IDs fixture for Go", async () => {
  try {
    await readFile(uidsFile, "utf8");
  } catch {
    assert.equal(uidCases.length, 2, "both cases ran");
    await writeFile(uidsFile, JSON.stringify({ cases: uidCases }, null, 2) + "\n");
    console.log("     wrote", uidsFile.pathname);
  }
});

// ── stage C: PGP/MIME, signatures, password messages (src/crypto/pgpmime.ts) ──

const newKey = async email => (await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email }], format: "object" })).privateKey;
const alice = await newKey("alice@example.org"), bob = await newKey("bob@remote.test"), mallory = await newKey("alice@example.org");
const keysOf = map => async email => map[email] ?? [];

await check("PGP/MIME: build, sign, encrypt → decrypt, verify, parse (protected headers)", async () => {
  const { bytes } = await buildEncryptedMail({
    from: { name: "Alice", email: "alice@example.org" }, to: [{ email: "bob@remote.test" }], bcc: [{ email: "hidden@x.test" }],
    subject: "Geheimer Betreff äö", date: new Date(), messageId: "m1@example.org", text: "secret body",
    attachments: [{ filename: "a.bin", contentType: "application/octet-stream", data: new Uint8Array([1, 2, 3]) }],
  }, [bob.toPublic(), alice.toPublic()], alice);
  const outer = new TextDecoder().decode(bytes);
  assert.ok(outer.includes("Subject: " + HIDDEN_SUBJECT) && outer.includes("multipart/encrypted"), "outer form");
  assert.ok(!outer.includes("secret body") && !outer.includes("Geheim") && !outer.includes("hidden@x.test"), "plaintext outside");
  for (const [who, key] of [["bob", bob], ["alice (Sent copy)", alice]]) {
    const o = await openSecureMime(bytes, { decryptionKeys: [key], keysFor: keysOf({ "alice@example.org": [alice.toPublic()] }) });
    assert.ok(o, who);
    assert.deepEqual([o.security.encrypted, o.security.signature], [true, "verified"], who);
    const e = await PostalMime.parse(o.raw, { attachmentEncoding: "arraybuffer" });
    assert.equal(e.subject, "Geheimer Betreff äö", who + " subject");
    assert.equal(e.text.trim(), "secret body");
    assert.equal(e.attachments.length, 1);
    assert.equal(e.messageId, "<m1@example.org>");
    assert.ok(!e.bcc?.length, "no Bcc inside");
  }
  // Without a key for the sender: encrypted, signature unverified (never verified).
  const u = await openSecureMime(bytes, { decryptionKeys: [bob], keysFor: keysOf({}) });
  assert.equal(u.security.signature, "unverified");
  // Another key claiming the address: not verified either.
  const m = await openSecureMime(bytes, { decryptionKeys: [bob], keysFor: keysOf({ "alice@example.org": [mallory.toPublic()] }) });
  assert.equal(m.security.signature, "unverified");
  // Not for this key.
  await assert.rejects(openSecureMime(bytes, { decryptionKeys: [mallory], keysFor: keysOf({}) }));
});

// A hide-my-email alias (docs/ARCHITECTURE.md 5b): nothing that goes out may
// name the account key (fingerprint, key id) or the account's address.
await check("alias: unsigned, encrypted to the recipients only; the Sent copy to the user only", async () => {
  const main = "anna@example.org", aliasAddr = "quiet.river.4821@example.org", aliasAddr2 = "brave.fox.1234@example.org";
  const anna = await newKey(main), carl = await newKey("carl@remote.test");
  const ownIds = new Set(anna.getKeyIDs().map(k => k.toHex()));
  const fpr = anna.getFingerprint().toLowerCase();
  const pkesk = async bytes => {
    const armored = new TextDecoder().decode(bytes).match(/-----BEGIN PGP MESSAGE-----[\s\S]+?-----END PGP MESSAGE-----/)[0];
    const msg = await openpgp.readMessage({ armoredMessage: armored });
    return { msg, ids: msg.getEncryptionKeyIDs().map(k => k.toHex()), tags: Array.from(msg.packets, p => p.constructor.tag) };
  };
  const leaks = (text, what) => {
    const low = text.toLowerCase();
    assert.ok(!low.includes(main) && !low.includes("anna@"), what + ": main address");
    assert.ok(!low.includes(fpr) && ![...ownIds].some(id => low.includes(id)), what + ": key fingerprint or id");
  };
  const sent = [];
  for (const from of [aliasAddr, aliasAddr2]) {
    const inner = { from: { name: "", email: from }, to: [{ email: "bob@remote.test" }], cc: [{ email: "carl@remote.test" }],
      subject: "Order", date: new Date(), messageId: newMessageId(from), inReplyTo: "x1@shop.test", references: ["x1@shop.test"], text: "hello" };
    const { message, sentCopy } = await buildEncryptedSend(inner, [bob.toPublic(), carl.toPublic()], anna, true);
    sent.push(message);
    // Outer header and armor: no address, fingerprint or key id of the account.
    leaks(new TextDecoder().decode(message.bytes), "outer");
    assert.ok(inner.messageId.endsWith("@example.org") && !inner.messageId.includes("anna"), "Message-ID");
    // Session keys: the recipients' keys only.
    const out = await pkesk(message.bytes);
    assert.equal(out.ids.length, 2, "two session keys");
    assert.ok(out.ids.every(id => !ownIds.has(id)), "no session key for the account key");
    for (const k of [bob, carl]) assert.ok(out.ids.some(id => k.getKeyIDs().some(x => x.toHex() === id)), "a session key for each recipient");
    await assert.rejects(openpgp.decrypt({ message: out.msg, decryptionKeys: anna }), "the account key cannot open it");
    // Inside: no signature, no attached key, no main address.
    const dec = await openpgp.decrypt({ message: (await pkesk(message.bytes)).msg, decryptionKeys: bob, format: "binary" });
    assert.equal(dec.signatures.length, 0, "not signed");
    const plain = new TextDecoder().decode(dec.data);
    leaks(plain, "inner");
    assert.ok(!plain.includes("BEGIN PGP PUBLIC KEY") && !/application\/pgp-keys/i.test(plain), "no attached key");
    assert.ok(plain.includes(from), "inner From is the alias");
    const o = await openSecureMime(message.bytes, { decryptionKeys: [bob], keysFor: keysOf({ [from]: [anna.toPublic()] }) });
    assert.deepEqual([o.security.encrypted, o.security.signature], [true, "none"], "reader: encrypted, unsigned");
    // The Sent copy: the same message, to the account key alone.
    const c = await pkesk(sentCopy.bytes);
    assert.equal(c.ids.length, 1);
    assert.ok(ownIds.has(c.ids[0]), "Sent copy for the user");
    const mine = await openSecureMime(sentCopy.bytes, { decryptionKeys: [anna], keysFor: keysOf({}) });
    assert.equal((await PostalMime.parse(mine.raw)).messageId, "<" + inner.messageId + ">", "Sent copy is the same message");
    await assert.rejects(openSecureMime(sentCopy.bytes, { decryptionKeys: [bob], keysFor: keysOf({}) }), "recipients cannot open the copy");
    // A Bcc copy: without a Sent copy.
    assert.equal((await buildEncryptedSend(inner, [bob.toPublic()], anna, true, false)).sentCopy, undefined);
  }
  // Two aliases: no session key id in common beyond the shared recipients.
  const [a, b] = await Promise.all(sent.map(m => pkesk(m.bytes)));
  assert.deepEqual(new Set(a.ids), new Set(b.ids), "only the recipients' key ids, the same for both");
  // Not an alias: signed and encrypted to the user as before.
  const plainInner = { from: { email: main }, to: [{ email: "bob@remote.test" }], subject: "s", messageId: "m3@example.org", text: "hi" };
  const normal = await buildEncryptedSend(plainInner, [bob.toPublic()], anna, false);
  assert.equal(normal.sentCopy, undefined);
  assert.ok((await pkesk(normal.message.bytes)).ids.some(id => ownIds.has(id)), "account mail is encrypted to the sender");
  const signed = await openSecureMime(normal.message.bytes, { decryptionKeys: [bob], keysFor: keysOf({ [main]: [anna.toPublic()] }) });
  assert.equal(signed.security.signature, "verified");
});

await check("PGP/MIME: a tampered message does not decrypt", async () => {
  const { bytes } = await buildEncryptedMail({ from: { email: "alice@example.org" }, to: [{ email: "bob@remote.test" }], subject: "s", messageId: "m2@example.org", text: "hello" },
    [bob.toPublic()], alice);
  const s = new TextDecoder().decode(bytes);
  const at = s.indexOf("-----BEGIN PGP MESSAGE-----") + 120;
  const flipped = s.slice(0, at) + (s[at] === "A" ? "B" : "A") + s.slice(at + 1);
  await assert.rejects(openSecureMime(new TextEncoder().encode(flipped), { decryptionKeys: [bob], keysFor: keysOf({}) }));
});

/** Wraps an armored OpenPGP message as RFC 3156 multipart/encrypted. */
const pgpMime = armored => new TextEncoder().encode([
  "From: alice@example.org", "To: bob@remote.test", "Subject: ...", "MIME-Version: 1.0",
  'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="e1"', "",
  "--e1", "Content-Type: application/pgp-encrypted", "", "Version: 1", "",
  "--e1", "Content-Type: application/octet-stream", "", armored, "--e1--", "",
].join("\r\n"));

await check("PGP/MIME: a decompression bomb is refused quickly, memory stays bounded (decrypted once)", async () => {
  // ~400 KB armored that inflates to 300 MB; generated as a stream, so the
  // check itself never holds the 300 MB.
  const CHUNK = 1 << 20, TOTAL = 300;
  let sent = 0;
  const source = new ReadableStream({
    pull(c) {
      if (sent++ >= TOTAL) return c.close();
      c.enqueue(new Uint8Array(CHUNK).fill(65));
    },
  });
  const stream = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: source }), encryptionKeys: bob.toPublic(), signingKeys: alice,
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.zlib },
  });
  let armored = "";
  for await (const part of stream) armored += part;
  assert.ok(armored.length < 1 << 20, `bomb is small (${armored.length})`);
  global.gc?.();
  const before = process.memoryUsage();
  let peak = 0;
  const probe = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 5);
  const t0 = performance.now();
  const err = await openSecureMime(pgpMime(armored), { decryptionKeys: [bob], keysFor: keysOf({}) }).then(() => null, e => e);
  const ms = performance.now() - t0;
  clearInterval(probe);
  peak = Math.max(peak, process.memoryUsage().rss);
  assert.ok(err instanceof OpenRefusedError && err.reason === "tooLarge", `refused as too large: ${err}`);
  assert.ok(ms < 5000, `refused in ${ms.toFixed(0)} ms`);
  const grown = (peak - before.rss) / (1 << 20);
  assert.ok(grown < MAX_PLAINTEXT / (1 << 20) * 4, `memory grew ${grown.toFixed(0)} MB (cap ${MAX_PLAINTEXT >> 20} MB)`);
  console.log(`      bomb refused in ${ms.toFixed(0)} ms, rss +${grown.toFixed(0)} MB`);
  // Compressed mail below the cap still opens, signature checked from the same pass.
  const small = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: new TextEncoder().encode("Content-Type: text/plain\r\nFrom: alice@example.org\r\n\r\n" + "x".repeat(1 << 20)) }),
    encryptionKeys: bob.toPublic(), signingKeys: alice, config: { preferredCompressionAlgorithm: openpgp.enums.compression.zlib },
  });
  const ok = await openSecureMime(pgpMime(small), { decryptionKeys: [bob], keysFor: keysOf({ "alice@example.org": [alice.toPublic()] }) });
  assert.deepEqual([ok.security.encrypted, ok.security.signature], [true, "verified"]);
});

await check("PGP/MIME: no integrity protection (SED, no MDC) is refused as insecure; wrong key as keys", async () => {
  const sk = await openpgp.generateSessionKey({ encryptionKeys: bob.toPublic() });
  const msg = await openpgp.encryptSessionKey({ ...sk, encryptionKeys: bob.toPublic(), format: "object" });
  const lit = new openpgp.LiteralDataPacket();
  lit.setBytes(new TextEncoder().encode("Content-Type: text/plain\r\n\r\nno mdc"), openpgp.enums.literal.binary);
  const sed = new openpgp.SymmetricallyEncryptedDataPacket();
  sed.packets = new openpgp.PacketList();
  sed.packets.push(lit);
  await sed.encrypt(openpgp.enums.write(openpgp.enums.symmetric, sk.algorithm), sk.data, { ...openpgp.config, allowUnauthenticatedMessages: true });
  msg.packets.push(sed);
  const err = await openSecureMime(pgpMime(msg.armor()), { decryptionKeys: [bob], keysFor: keysOf({}) }).then(() => null, e => e);
  assert.ok(err instanceof OpenRefusedError && err.reason === "insecure", `insecure: ${err} ${err?.cause?.message ?? ""}`);
  const { bytes } = await buildEncryptedMail({ from: { email: "alice@example.org" }, to: [{ email: "bob@remote.test" }], subject: "s", messageId: "m3@example.org", text: "hello" },
    [bob.toPublic()], alice);
  const wrong = await openSecureMime(bytes, { decryptionKeys: [mallory], keysFor: keysOf({}) }).then(() => null, e => e);
  assert.ok(wrong instanceof OpenRefusedError && wrong.reason === "keys", `keys: ${wrong}`);
});

await check("PGP/MIME: a signature by a revoked key is bad (never green) and says revoked", async () => {
  const carol = await newKey("carol@example.org");
  const { bytes } = await buildEncryptedMail({ from: { email: "carol@example.org" }, to: [{ email: "bob@remote.test" }], subject: "s", messageId: "m4@example.org", text: "hello" },
    [bob.toPublic()], carol);
  const { publicKey: revoked } = await openpgp.revokeKey({ key: carol, format: "object" });
  const o = await openSecureMime(bytes, { decryptionKeys: [bob], keysFor: keysOf({ "carol@example.org": [revoked] }) });
  assert.deepEqual([o.security.signature, o.security.signerRevoked], ["bad", true]);
  assert.equal(verifiedWhole(o.security), false);
  const live = await openSecureMime(bytes, { decryptionKeys: [bob], keysFor: keysOf({ "carol@example.org": [carol.toPublic()] }) });
  assert.deepEqual([live.security.signature, live.security.signerRevoked], ["verified", undefined]);
});

await check("PGP/MIME signed: good signature verified, changed text flagged bad", async () => {
  const NL = "\r\n";
  const signedPart = ["Content-Type: text/plain; charset=utf-8", "", "signed words", ""].join(NL);
  const sig = await openpgp.sign({ message: await openpgp.createMessage({ binary: new TextEncoder().encode(signedPart) }), signingKeys: alice, detached: true });
  const mk = part => new TextEncoder().encode([
    "From: alice@example.org", "To: bob@remote.test", "Subject: signed", "MIME-Version: 1.0",
    'Content-Type: multipart/signed; micalg=pgp-sha256; protocol="application/pgp-signature"; boundary="s1"', "",
    "--s1", part, "--s1", "Content-Type: application/pgp-signature", "", sig, "--s1--", "",
  ].join(NL));
  const keys = keysOf({ "alice@example.org": [alice.toPublic()] });
  const good = await openSecureMime(mk(signedPart), { decryptionKeys: [bob], keysFor: keys });
  assert.deepEqual([good.security.encrypted, good.security.signature], [false, "verified"]);
  assert.equal((await PostalMime.parse(good.raw)).text.trim(), "signed words");
  const bad = await openSecureMime(mk(signedPart.replace("signed words", "signed wordz")), { decryptionKeys: [bob], keysFor: keys });
  assert.equal(bad.security.signature, "bad");
  const unknown = await openSecureMime(mk(signedPart), { decryptionKeys: [bob], keysFor: keysOf({}) });
  assert.equal(unknown.security.signature, "unverified");
});

await check("inline PGP: encrypted and cleartext-signed text", async () => {
  const armored = await openpgp.encrypt({ message: await openpgp.createMessage({ text: "inline secret" }), encryptionKeys: bob.toPublic(), signingKeys: alice });
  const o = await openInlinePgp("Hi\n" + armored, "alice@example.org", { decryptionKeys: [bob], keysFor: keysOf({ "alice@example.org": [alice.toPublic()] }) });
  assert.ok(o.text.includes("inline secret") && o.security.encrypted && o.security.signature === "verified");
  const clear = await openpgp.sign({ message: await openpgp.createCleartextMessage({ text: "clear words" }), signingKeys: alice });
  const c = await openInlinePgp(clear, "alice@example.org", { decryptionKeys: [bob], keysFor: keysOf({ "alice@example.org": [alice.toPublic()] }) });
  assert.equal(c.security.signature, "verified");
  const forged = clear.replace("clear words", "clear wordz");
  const f = await openInlinePgp(forged, "alice@example.org", { decryptionKeys: [bob], keysFor: keysOf({ "alice@example.org": [alice.toPublic()] }) });
  assert.equal(f.security.signature, "bad");
});

// ── audit regressions: what a "verified" badge may stand for ──

const NL = "\r\n";
const signedMime = async (signer, outerFrom, innerHead, body = "the text") => {
  const part = [...innerHead, "Content-Type: text/plain; charset=utf-8", "", body, ""].join(NL);
  const sig = await openpgp.sign({ message: await openpgp.createMessage({ binary: new TextEncoder().encode(part) }), signingKeys: signer, detached: true });
  return [
    `From: ${outerFrom}`, "To: bob@remote.test", "Subject: s", "MIME-Version: 1.0",
    'Content-Type: multipart/signed; micalg=pgp-sha256; protocol="application/pgp-signature"; boundary="s1"', "",
    "--s1", part, "--s1", "Content-Type: application/pgp-signature", "", sig, "--s1--", "",
  ].join(NL);
};
const mallet = await newKey("mallet@evil.test");

await check("H1: a signed part naming another sender is never verified, and the outer From is shown", async () => {
  // Mallet signs with his own key and puts the victim's address inside.
  const raw = await signedMime(mallet, "mallet@evil.test", ["From: Alice Bank <alice@example.org>", "Subject: Wire instructions"]);
  const keys = keysOf({ "mallet@evil.test": [mallet.toPublic()], "alice@example.org": [alice.toPublic()] });
  const o = await openSecureMime(new TextEncoder().encode(raw), { decryptionKeys: [], keysFor: keys });
  assert.notEqual(o.security.signature, "verified");
  assert.equal(o.security.fromMismatch, "alice@example.org");
  assert.equal(verifiedWhole(o.security), false);
  const e = await PostalMime.parse(o.raw);
  assert.equal(e.from.address, "mallet@evil.test", "the shown From is the outer one");
  // The same with both layers agreeing: verified, for that address.
  const ok = await signedMime(mallet, "mallet@evil.test", ["From: Mallet <mallet@evil.test>"]);
  const v = await openSecureMime(new TextEncoder().encode(ok), { decryptionKeys: [], keysFor: keys });
  assert.ok(verifiedWhole({ ...v.security, signerTrust: "confirmed" }) && v.security.signerAddress === "mallet@evil.test");
  // Two From headers in one layer: never verified.
  const two = await signedMime(mallet, "mallet@evil.test", ["From: mallet@evil.test", "From: alice@example.org"]);
  const t2 = await openSecureMime(new TextEncoder().encode(two), { decryptionKeys: [], keysFor: keys });
  assert.equal(verifiedWhole(t2.security), false);
});

await check("H1: encrypted wrapper around a signed part naming another sender (nested)", async () => {
  const signed = await signedMime(mallet, "mallet@evil.test", ["From: Alice Bank <alice@example.org>"]);
  const inner = signed.slice(signed.indexOf("MIME-Version:"));
  const plain = "From: mallet@evil.test" + NL + "Subject: wire" + NL + inner;
  const armored = await openpgp.encrypt({ message: await openpgp.createMessage({ binary: new TextEncoder().encode(plain) }), encryptionKeys: bob.toPublic() });
  const raw = [
    "From: mallet@evil.test", "To: bob@remote.test", "Subject: ...", "MIME-Version: 1.0",
    'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="e1"', "",
    "--e1", "Content-Type: application/pgp-encrypted", "", "Version: 1", "",
    "--e1", "Content-Type: application/octet-stream", "", armored, "--e1--", "",
  ].join(NL);
  const keys = keysOf({ "mallet@evil.test": [mallet.toPublic()], "alice@example.org": [alice.toPublic()] });
  const o = await openSecureMime(new TextEncoder().encode(raw), { decryptionKeys: [bob], keysFor: keys });
  assert.equal(o.security.encrypted, true);
  assert.notEqual(o.security.signature, "verified");
  assert.equal(o.security.fromMismatch, "alice@example.org");
  assert.equal((await PostalMime.parse(o.raw)).from.address, "mallet@evil.test");
});

await check("H1/L1: a key the server offers for an address without that user ID does not verify", async () => {
  const raw = await signedMime(mallet, "alice@example.org", ["From: alice@example.org"]);
  const o = await openSecureMime(new TextEncoder().encode(raw), { decryptionKeys: [], keysFor: keysOf({ "alice@example.org": [mallet.toPublic()] }) });
  assert.equal(o.security.signature, "unverified");
  assert.equal(verifiedWhole(o.security), false);
});

await check("H2: inline PGP shows only the covered block; anything beside it is never verified as a whole", async () => {
  const keys = keysOf({ "alice@example.org": [alice.toPublic()] });
  const clear = await openpgp.sign({ message: await openpgp.createCleartextMessage({ text: "hello" }), signingKeys: alice });
  const extra = await openInlinePgp("UNSIGNED PREFIX: send money\n" + clear + "\nUNSIGNED SUFFIX", "alice@example.org", { decryptionKeys: [], keysFor: keys });
  assert.equal(extra.text.trim(), "hello", "only the signed text");
  assert.ok(!extra.text.includes("UNSIGNED"));
  assert.equal(extra.security.partial, true);
  assert.equal(verifiedWhole(extra.security), false);
  const html = await openInlinePgp(clear, "alice@example.org", { decryptionKeys: [], keysFor: keys }, true);
  assert.equal(html.security.partial, true, "an HTML version beside it");
  assert.equal(verifiedWhole(html.security), false);
  const alone = await openInlinePgp(clear, "alice@example.org", { decryptionKeys: [], keysFor: keys });
  assert.ok(verifiedWhole({ ...alone.security, signerTrust: "confirmed" }) && alone.security.signerAddress === "alice@example.org");
  const armored = await openpgp.encrypt({ message: await openpgp.createMessage({ text: "inline secret" }), encryptionKeys: bob.toPublic(), signingKeys: alice });
  const enc = await openInlinePgp("Visit evil.test\n" + armored, "alice@example.org", { decryptionKeys: [bob], keysFor: keys });
  assert.equal(enc.text, "inline secret");
  assert.equal(enc.security.partial, true);
  assert.equal(verifiedWhole(enc.security), false);
});

await check("H4: Argon2id parameters below the floor (or above the ceiling) are refused before any derivation", async () => {
  setKDFFloorForTests(true);
  try {
    const salt = randomBytes(16);
    for (const kdf of [
      { alg: "argon2id", t: 1, m: 65536, p: 1 }, { alg: "argon2id", t: 3, m: 8192, p: 1 }, { alg: "argon2id", t: 3, m: 65536, p: 0 },
      { alg: "argon2id", t: 3, m: 4 * 1024 * 1024, p: 1 }, { alg: "argon2id", t: 50, m: 65536, p: 1 }, { alg: "argon2id", t: 3.5, m: 65536, p: 1 },
      { alg: "hkdf" }, { alg: "argon2id" },
    ]) {
      await assert.rejects(deriveAccount("pw", salt, kdf), WeakKDFError, JSON.stringify(kdf));
      await assert.rejects(deriveAccess("pw", salt, kdf), WeakKDFError, JSON.stringify(kdf));
      await assert.rejects(passwordKEKv1("pw", salt, kdf), WeakKDFError, JSON.stringify(kdf));
    }
    // What accounts (crypt.PasswordKDF) and password messages use passes.
    assert.equal((await deriveAccess("pw", salt, SECURE_KDF)).length, 32);
    assert.equal((await deriveAccount("pw", salt, { alg: "argon2id", t: 3, m: 65536, p: 1 })).authKey.length, 32);
  } finally {
    setKDFFloorForTests(false);
  }
});

await check("password message: encrypt, decrypt, wrong password, access key", async () => {
  const data = new TextEncoder().encode("Subject: hi\r\n\r\nfor your eyes");
  const pw = "Kartoffel-Salat 42!";
  const blob = await encryptWithPassword(data, pw);
  const pkts = Array.from((await openpgp.readMessage({ binaryMessage: blob })).packets.map(p => p.constructor.tag));
  assert.deepEqual(pkts, [3, 18], "SKESK + SEIPD");
  eq(await decryptWithPassword(blob, pw), data, "round trip");
  await assert.rejects(decryptWithPassword(blob, "Kartoffel-Salat 43!"));
  const salt = randomBytes(16);
  const kdf = { alg: "argon2id", t: 1, m: 19456, p: 1 };
  eq(await deriveAccess(pw, salt, kdf), await deriveAccess(pw, salt, kdf), "deterministic");
  assert.notEqual(b64(await deriveAccess(pw, salt, kdf)), b64(await deriveAccess(pw + "x", salt, kdf)));
  assert.equal(passwordStrength("aaaaaaaaaaaa").ok, false);
  assert.equal(passwordStrength("12345678901").ok, false);
  assert.equal(passwordStrength("short1!").ok, false);
  assert.equal(passwordStrength(pw).ok, true);
});

// Account passwords are stretched in Unicode NFC (auth.NormalizePassword):
// the same password typed precomposed or decomposed gives the same keys.
// Slots made before that, from a decomposed form as typed, open once with
// asTyped (kdf.ts legacyPasswordForm).
await check("password normalisation: NFC and NFD, legacy slots", async () => {
  const nfc = "caf\u00e9 cr\u00e8me", nfd = "cafe\u0301 cre\u0300me";
  assert.notEqual(nfc, nfd);
  assert.equal(normalizePassword(nfd), nfc);
  assert.equal(legacyPasswordForm(nfc), null, "an NFC password has no legacy form");
  assert.equal(legacyPasswordForm("plain ascii"), null);
  assert.equal(legacyPasswordForm(nfd), nfd);
  const salt = randomBytes(16);
  const a = await deriveAccount(nfc, salt, v.kdf), b = await deriveAccount(nfd, salt, v.kdf);
  eq(a.authKey, b.authKey, "authKey of NFC and NFD");
  eq(a.kek, b.kek, "kek of NFC and NFD");
  eq((await deriveAccount(nfc, salt, v.kdf, true)).authKey, a.authKey, "asTyped of an NFC password");
  const typed = await deriveAccount(nfd, salt, v.kdf, true);
  assert.notEqual(b64(typed.authKey), b64(a.authKey), "asTyped keeps the decomposed form");
  eq(await passwordKEKv1(nfd, salt, v.kdf), await passwordKEKv1(nfc, salt, v.kdf), "stage A kek of NFC and NFD");

  // A v2 slot and a stage A slot wrapped under the decomposed form as typed.
  const userId = 9, ak1 = randomBytes(32), ak2 = randomBytes(32), oldSalt = randomBytes(16), v1Salt = randomBytes(16);
  const oldKeys = await deriveAccount(nfd, oldSalt, v.kdf, true);
  const v1kek = await passwordKEKv1(nfd, v1Salt, v.kdf, true);
  const mat = { userId, salt: b64(salt), kdf: v.kdf, slots: [
    { generation: 1, kind: "password", salt: b64(v1Salt), kdf: v.kdf, wrapped: b64(await wrapAK(v1kek, ak1, slotAAD(userId, 1, "password"))) },
    { generation: 2, kind: "password", salt: b64(oldSalt), kdf: { alg: "v2" }, wrapped: b64(await wrapAK(oldKeys.kek, ak2, slotAAD(userId, 2, "password"))) },
  ] };
  assert.deepEqual(await openOlderSlots(mat, nfd, new Set()), [], "the NFC form does not open legacy slots");
  const skip = new Set();
  const got = await openOlderSlots(mat, nfd, skip, true);
  assert.deepEqual(got.map(x => x.generation).sort(), [1, 2], "the form as typed opens them");
  assert.ok(skip.has(1) && skip.has(2));
});

await check("stage A seal (pgp.ts decryptWith): a decompression bomb is refused as too large; a small seal opens", async () => {
  const { privateKey } = await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "seal@example.org" }], format: "object" });
  // ~300 KB binary message that inflates to 120 MB (streamed: the check never holds it whole).
  const CHUNK = 1 << 20, TOTAL = 120;
  let sent = 0;
  const source = new ReadableStream({
    pull(c) {
      if (sent++ >= TOTAL) return c.close();
      c.enqueue(new Uint8Array(CHUNK).fill(66));
    },
  });
  const stream = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: source }), encryptionKeys: privateKey.toPublic(), format: "binary",
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.zlib },
  });
  const parts = [];
  for await (const p of stream) parts.push(p);
  const bomb = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { bomb.set(p, o); o += p.length; }
  assert.ok(bomb.length < 1 << 20, `bomb is small (${bomb.length})`);
  const err = await decryptWith([privateKey], bomb).then(() => null, e => e);
  assert.ok(err instanceof OpenRefusedError && err.reason === "tooLarge", `refused as too large: ${err}`);
  const plain = new TextEncoder().encode("Subject: hi\r\n\r\nsealed");
  const small = await openpgp.encrypt({ message: await openpgp.createMessage({ binary: plain }), encryptionKeys: privateKey.toPublic(), format: "binary" });
  eq(await decryptWith([privateKey], small), plain, "small seal round trip");
});

await check("password message (/s/ page): a decompression bomb is refused as too large", async () => {
  // ~200 KB password message that inflates to 80 MB, built streamed.
  const CHUNK = 1 << 20, TOTAL = 80;
  let sent = 0;
  const source = new ReadableStream({
    pull(c) {
      if (sent++ >= TOTAL) return c.close();
      c.enqueue(new Uint8Array(CHUNK).fill(67));
    },
  });
  const pw = "Kartoffel-Salat 42!";
  const stream = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: source }), passwords: [pw], format: "binary",
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.zlib },
  });
  const parts = [];
  for await (const p of stream) parts.push(p);
  const bomb = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { bomb.set(p, o); o += p.length; }
  assert.ok(bomb.length < 1 << 20, `bomb is small (${bomb.length})`);
  const err = await decryptWithPassword(bomb, pw).then(() => null, e => e);
  assert.ok(err instanceof OpenRefusedError && err.reason === "tooLarge", `refused as too large: ${err}`);
});

// ── re-audit regressions ──

await check("headersSigned: a protected-headers marker without a Subject in the signed part does not cover the Subject", async () => {
  const keys = keysOf({ "mallet@evil.test": [mallet.toPublic()] });
  const marked = ["From: Mallet <mallet@evil.test>", 'Content-Type: text/plain; charset=utf-8; protected-headers="v1"'];
  const bare = await openSecureMime(new TextEncoder().encode(await signedMime(mallet, "mallet@evil.test", marked)), { decryptionKeys: [], keysFor: keys });
  assert.ok(verifiedWhole({ ...bare.security, signerTrust: "confirmed" }), "the signature itself is fine");
  assert.equal(bare.headersSigned, false, "the marker alone covers no Subject");
  const withSubject = await openSecureMime(new TextEncoder().encode(await signedMime(mallet, "mallet@evil.test", [...marked, "Subject: inner"])), { decryptionKeys: [], keysFor: keys });
  assert.equal(withSubject.headersSigned, true, "a Subject inside the signed part is covered");
});

// Pre-audit M1: contact key pins the server cannot forge (src/crypto/pins.ts),
// and no green signature without a key the browser vouches for.
// Review F3/F4: pin tags with the pin key from the password (pins.ts). A
// key the server can hold (an older generation, one opened through an app
// password) cannot make one; a stripped or swapped key behind a pin is
// "broken", not confirmed and not silently replaced.
await check("F3: a pin counts only with the pin key's tag; an OpenPGP signature by any account key does not", async () => {
  const { checkPin, pinTag } = await import("../src/crypto/pins.ts");
  const gen = async email => (await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email }], format: "object" })).privateKey;
  const [anna, server, other, serverKnownGeneration] = await Promise.all([gen("anna@remote.example"), gen("anna@remote.example"), gen("bob@remote.example"), gen("me@uplance.test")]);
  const pinKey = (await deriveAccount("my own password 1", new Uint8Array(16), v.kdf)).pinKey;
  const otherPinKey = (await deriveAccount("an earlier password", new Uint8Array(16), v.kdf)).pinKey;
  const row = async (key, email, k = pinKey) => ({ email, fingerprint: key.getFingerprint(), publicKey: key.toPublic().armor(), pinSig: await pinTag(k, email, key.toPublic()) });
  const good = await checkPin(await row(anna, "anna@remote.example"), pinKey);
  assert.ok(good.state === "confirmed" && good.pin.fingerprint === anna.getFingerprint(), "the user's own pin is confirmed");
  assert.equal((await checkPin({ ...(await row(anna, "anna@remote.example")), pinSig: "" }, pinKey)).state, "unconfirmed", "no tag");
  assert.equal((await checkPin(await row(anna, "anna@remote.example"), null)).state, "unconfirmed", "no pin key in this tab");
  assert.equal((await checkPin(await row(anna, "anna@remote.example", otherPinKey), pinKey)).state, "unconfirmed", "another password's pin key");
  // The review's PoC: an OpenPGP signature over the old statement by a key
  // the server knows (any generation in the keyring) is no pin at all now.
  const message = await openpgp.createMessage({ text: "uplance-pin/v1\nanna@remote.example\n" + server.getFingerprint() + "\n" });
  const forged = await openpgp.sign({ message, signingKeys: serverKnownGeneration, detached: true, format: "armored" });
  assert.equal((await checkPin({ email: "anna@remote.example", fingerprint: server.getFingerprint(), publicKey: server.toPublic().armor(), pinSig: forged }, pinKey)).state, "unconfirmed", "server-forged pin");
  const swapped = { ...(await row(anna, "anna@remote.example")), publicKey: server.toPublic().armor(), fingerprint: server.getFingerprint() };
  assert.equal((await checkPin(swapped, pinKey)).state, "broken", "the key swapped behind a pin");
  const keySwap = { ...(await row(anna, "anna@remote.example")), publicKey: server.toPublic().armor() };
  assert.equal((await checkPin(keySwap, pinKey)).state, "broken", "another key under the pinned fingerprint");
  assert.equal((await checkPin(await row(other, "anna@remote.example"), pinKey)).state, "broken", "a key without a user ID for the address");
  const moved = { ...(await row(anna, "anna@remote.example")), email: "ceo@firma.example" };
  assert.equal((await checkPin(moved, pinKey)).state, "broken", "a tag moved to another address");
});

await check("F4: stripping the encryption subkey behind a confirmed pin breaks it", async () => {
  const { checkPin, pinTag } = await import("../src/crypto/pins.ts");
  const bob = (await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "bob@remote.example" }], format: "object" })).publicKey;
  const pinKey = (await deriveAccount("my own password 1", new Uint8Array(16), v.kdf)).pinKey;
  const tag = await pinTag(pinKey, "bob@remote.example", bob);
  const stripped = await openpgp.readKey({ binaryKey: bob.toPacketList().filter(p => !(p instanceof openpgp.PublicSubkeyPacket) && !(p instanceof openpgp.SignaturePacket && p.signatureType === openpgp.enums.signature.subkeyBinding)).write() });
  assert.equal(stripped.getFingerprint(), bob.getFingerprint(), "same primary key");
  const st = await checkPin({ email: "bob@remote.example", fingerprint: bob.getFingerprint(), publicKey: stripped.armor(), pinSig: tag }, pinKey);
  assert.equal(st.state, "broken", "a pin over a stripped key is broken (sending blocked), not confirmed");
});

await check("F6: a user ID without a self-certification does not count", async () => {
  const { keyHasAddress } = await import("../src/crypto/pgpmime.ts");
  const { publicKey } = await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "alice@uplance.test" }], format: "object" });
  const pl = publicKey.toPacketList();
  pl.push(openpgp.UserIDPacket.fromObject({ email: "ceo@firma.example" }));
  const forged = await openpgp.readKey({ binaryKey: pl.write() });
  assert.equal(forged.getFingerprint(), publicKey.getFingerprint());
  assert.equal(await keyHasAddress(forged, "ceo@firma.example"), false, "appended unsigned user ID");
  assert.equal(await keyHasAddress(forged, "alice@uplance.test"), true, "the key's own user ID");
});

await check("M1: a good signature by a key only the server offered is never green", () => {
  const s = { encrypted: false, signature: "verified", signerAddress: "ceo@firma.example" };
  assert.equal(verifiedWhole(s), false, "no trust set");
  assert.equal(verifiedWhole({ ...s, signerTrust: "unconfirmed" }), false, "first contact");
  assert.ok(verifiedWhole({ ...s, signerTrust: "confirmed" }) && verifiedWhole({ ...s, signerTrust: "own" }));
});

// M3: a server that lies about the account in /api/keys/slots must not get
// the password (src/crypto/unlock.ts). unlock.ts is written for Vite: the
// hooks resolve its "@/" imports. The network and storage are stubs.
{
  const { registerHooks } = await import("node:module");
  registerHooks(await import("./ts-hooks.mjs"));
  const memStore = () => {
    const m = new Map();
    return { getItem: k => m.get(k) ?? null, setItem: (k, val) => m.set(k, String(val)), removeItem: k => m.delete(k), clear: () => m.clear(),
      key: i => [...m.keys()][i] ?? null, get length() { return m.size; } };
  };
  globalThis.localStorage = memStore();
  globalThis.sessionStorage = memStore();
  const sent = [];
  let slots = null;
  let loginNeedsPassword = false;
  globalThis.fetch = async (url, init = {}) => {
    const path = String(url);
    sent.push({ path, body: String(init.body ?? "") });
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
    if (path === "/api/keys/slots") return json(slots);
    if (path === "/api/auth/prelogin") return json({ version: 2, salt: v.salt, kdf: v.kdf });
    if (path === "/api/auth/login") {
      const body = JSON.parse(init.body);
      if (loginNeedsPassword && !body.password) return json({ error: { code: "password_required", message: "x" } }, 409);
      return json({ needsSecondFactor: true });
    }
    return json({ error: { code: "bad", message: "x" } }, 400);
  };
  const unlock = await import("../src/crypto/unlock.ts");
  const { setConfirmer } = await import("../src/crypto/keys.ts");
  const material = (userId, version) => ({ userId, version, salt: v.salt, kdf: v.kdf, slots: [], recovery: [], privateKeys: [], needsSetup: false, nextGeneration: 1 });
  const passwordSent = () => sent.some(r => r.body.includes("hunter2hunter2"));
  const refused = async (what, fn) => {
    sent.length = 0;
    const r = await fn().then(x => x, e => e);
    assert.ok(r instanceof Error, `${what}: not refused (${JSON.stringify(r)})`);
    assert.ok(!passwordSent(), `${what}: the password was sent`);
  };
  const fresh = () => { localStorage.clear(); sessionStorage.clear(); };

  await check("M3: v1 material under another user id (never seen on v2) is refused", async () => {
    fresh();
    unlock.setTabUser({ id: 7, authVersion: 2 });
    slots = material(7, 2);
    const c = await unlock.credential("hunter2hunter2");
    assert.ok("authKey" in c, "honest v2 material: an auth key");
    slots = material(999, 1);
    for (const [name, fn] of [
      ["credential", () => unlock.credential("hunter2hunter2")],
      ["changePassword", () => unlock.changePassword("hunter2hunter2", "another-password-1")],
      ["createAppPassword", () => unlock.createAppPassword("phone", "hunter2hunter2")],
      ["newRecoveryKey", () => unlock.newRecoveryKey("hunter2hunter2")],
      ["unlockWithPassword", () => unlock.unlockWithPassword("hunter2hunter2")],
    ]) await refused(name, fn);
    slots = material(7, 1);
    await refused("v1 for the tab's own user id", () => unlock.credential("hunter2hunter2"));
  });

  await check("M3: material of another user id is refused, v2 too", async () => {
    fresh();
    unlock.setTabUser({ id: 7, authVersion: 2 });
    slots = material(8, 2);
    await refused("v2 of user 8", () => unlock.credential("hunter2hunter2"));
  });

  await check("M3: v1 paths in a signed-in tab only for a session on v1 in a browser that never saw v2", async () => {
    fresh();
    unlock.setTabUser({ id: 7, authVersion: 1 });
    slots = material(7, 1);
    await refused("a session from before v2, no way to ask", () => unlock.credential("hunter2hunter2"));
    setConfirmer(async () => true);
    assert.deepEqual(await unlock.credential("hunter2hunter2"), { password: "hunter2hunter2" }, "a session from before v2, confirmed");
    setConfirmer(null);
    fresh();
    unlock.setTabUser({ id: 7, authVersion: 2 });
    await refused("the session says v2", () => unlock.credential("hunter2hunter2"));
    fresh();
    unlock.setTabUser({ id: 7, authVersion: 1 });
    localStorage.setItem("uplance.v2.any", "1");
    await refused("this browser saw another account on v2", () => unlock.credential("hunter2hunter2"));
    unlock.setTabUser(null);
    fresh();
    slots = material(7, 1);
    await refused("no signed-in user known", () => unlock.credential("hunter2hunter2"));
  });

  await check("H1: the sign-in switch (password_required) always asks first, in an empty profile too", async () => {
    fresh();
    loginNeedsPassword = true;
    localStorage.setItem("uplance.v2.any", "1");
    await refused("no way to ask", () => unlock.signIn("someone@example.org", "hunter2hunter2"));
    setConfirmer(async () => false);
    await refused("the user said no", () => unlock.signIn("someone@example.org", "hunter2hunter2"));
    setConfirmer(async () => true);
    sent.length = 0;
    await unlock.signIn("someone@example.org", "hunter2hunter2");
    assert.ok(passwordSent(), "confirmed: the one-time switch goes on");
    setConfirmer(null);
    fresh();
    await refused("empty profile, no way to ask", () => unlock.signIn("someone@example.org", "hunter2hunter2"));
    let asked = 0;
    setConfirmer(async () => { asked++; return false; });
    await refused("empty profile, the user said no", () => unlock.signIn("someone@example.org", "hunter2hunter2"));
    assert.equal(asked, 1, "an empty profile asks too");
    setConfirmer(null);
    loginNeedsPassword = false;
  });
}

// Review F5/F6: the lookup answer's fingerprint is the parsed key's own;
// a missing one still shows "unconfirmed"; a wrong one is refused; "own"
// only for the user's own addresses. (features/mail/keylookup.ts, network
// stubbed as above.)
{
  const anna = (await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "anna@remote.example" }], format: "object" })).publicKey;
  let answer = null;
  globalThis.fetch = async (url) => {
    const path = String(url);
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
    if (path.startsWith("/api/keys/lookup")) return json(answer);
    if (path === "/api/send/identities") return json({ items: [{ email: "me@uplance.test" }] });
    if (path === "/api/keys/contacts") return json({ items: [] });
    return json({ error: { code: "bad", message: "x" } }, 400);
  };
  const kl = await import("../src/features/mail/keylookup.ts");
  const base = { found: true, usable: true, source: "wkd", publicKey: anna.armor(), expired: false, revoked: false, pinned: false };

  await check("F5: an answer without a fingerprint still shows the parsed one, unconfirmed", async () => {
    kl.forgetLookups();
    answer = base;
    const r = await kl.lookupKey("anna@remote.example");
    assert.equal(r.fingerprint, anna.getFingerprint());
    assert.equal(r.trust, "unconfirmed");
    assert.ok(r.usable);
  });

  await check("F5: an answer naming another fingerprint is refused", async () => {
    kl.forgetLookups();
    answer = { ...base, fingerprint: "00".repeat(20) };
    const r = await kl.lookupKey("anna@remote.example");
    assert.ok(r.refused && !r.usable && !r.publicKey);
  });

  await check("F6: own trust only for the user's own addresses", async () => {
    const { setKeyring } = await import("../src/crypto/keys.ts");
    const mine = (await generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email: "me@uplance.test" }, { email: "ceo@firma.example" }], format: "object" })).privateKey;
    setKeyring({ userId: 7, keys: [mine] });
    try {
      assert.equal(await kl.keyTrust("me@uplance.test", mine.getFingerprint()), "own");
      assert.equal(await kl.keyTrust("ceo@firma.example", mine.getFingerprint()), "unconfirmed");
    } finally {
      setKeyring(null);
    }
  });
}

if (failed) {
  console.log(`\n${failed} check(s) failed`);
  process.exit(1);
}
console.log("\nall crypto checks passed");
process.exit(0); // the API client's BroadcastChannel would keep Node running

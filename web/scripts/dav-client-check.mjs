// Checks of the web app's sealed contacts and calendars (docs/E2EE.md, stage
// D, phase 2) that need no browser: src/features/contacts/sealedStore.ts and
// src/features/calendar/sealedEvents.ts run here with davcore's WebAssembly
// build, OpenPGP.js and a fake of the sealed API (internal/dav/sealed_api.go:
// modseq paging, tombstones, 410, ETags, UID conflicts, and the check that
// every blob is an OpenPGP message to the user's own keys only). Every
// request body is kept, and none may hold a contact's or event's plaintext.
//
//   node scripts/build-wasm.mjs   (once)
//   node scripts/dav-client-check.mjs
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { registerHooks } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInThisContext } from "node:vm";
import * as openpgp from "openpgp";

registerHooks(await import("./ts-hooks.mjs"));
const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const assets = join(web, "public", "assets");
const pick = async re => {
  const names = (await readdir(assets).catch(() => [])).filter(n => re.test(n));
  if (names.length !== 1) {
    console.error(`dav-client-check: expected one ${re} in public/assets; run node scripts/build-wasm.mjs`);
    process.exit(1);
  }
  return join(assets, names[0]);
};
const execPath = join(web, "src", "wasm", "wasm_exec.gen.js");
runInThisContext(await readFile(execPath, "utf8"), { filename: execPath });
const go = new globalThis.Go();
const { instance } = await WebAssembly.instantiate(await readFile(await pick(/^davcore-[0-9a-f]+\.wasm$/)), go.importObject);
go.run(instance);
const core = globalThis.davcore;

const { SealedContacts, photoOf, withUID, searchText, ChangedError } = await import("../src/features/contacts/sealedStore.ts");
const { SealedCalendars } = await import("../src/features/calendar/sealedEvents.ts");
const { fileName, fromB64, toB64 } = await import("../src/crypto/davsync.ts");

let failed = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log("ok  ", name);
  } catch (e) {
    failed++;
    console.log("FAIL", name);
    console.log("     ", e instanceof Error ? (e.stack ?? e.message) : e);
  }
}

// ---------------------------------------------------------------- keys and crypto

const gen = async email => (await openpgp.generateKey({ type: "ecc", curve: "curve25519Legacy", userIDs: [{ email }], format: "object" })).privateKey;
const older = await gen("me@example.test"); // an older generation this tab has not unlocked
const mine = await gen("me@example.test");
const stranger = await gen("eve@example.test");
const keyIDs = k => [k.getKeyID(), ...k.getSubkeys().map(s => s.getKeyID())].map(id => id.toHex());
const ownIDs = new Set([...keyIDs(mine), ...keyIDs(older)]);

const enc = new TextEncoder();
const dec = new TextDecoder();
async function sealTo(key, text) {
  return openpgp.encrypt({
    message: await openpgp.createMessage({ binary: enc.encode(text) }), encryptionKeys: key.toPublic(), format: "binary",
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.uncompressed, aeadProtect: false },
  });
}

/** The DavCrypto of the worker, in Node (same OpenPGP calls). */
function nodeCrypto(keys) {
  const stats = { decrypted: 0, encrypted: 0, calls: [] };
  return {
    stats,
    async decrypt(items, max, onProgress) {
      const out = [];
      for (let i = 0; i < items.length; i++) {
        try {
          const message = await openpgp.readMessage({ binaryMessage: items[i] });
          const { data } = await openpgp.decrypt({ message, decryptionKeys: keys, format: "binary", config: { maxDecompressedMessageSize: max } });
          out.push(dec.decode(data));
        } catch {
          out.push(null);
        }
        stats.decrypted++;
        if ((i + 1) % 25 === 0) onProgress?.(i + 1);
      }
      return out;
    },
    async encrypt(texts) {
      stats.encrypted += texts.length;
      return Promise.all(texts.map(t => sealTo(keys[0], t)));
    },
    async call(fn, input) {
      stats.calls.push(fn);
      return JSON.parse(core.call(fn, JSON.stringify(input)));
    },
  };
}

// ---------------------------------------------------------------- fake sealed API

class HttpError extends Error {
  constructor(status, code, message = code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** The sealed API as internal/dav/sealed_api.go answers it, in memory. */
function fakeServer() {
  const s = { cols: new Map(), objs: new Map(), tombs: [], nextId: 1, nextCol: 1, bodies: [], seal: true };
  const col = (kind, name, displayName, extra = {}) => {
    const c = { id: s.nextCol++, kind, name, displayName, description: "", encProps: null, color: kind === "calendar" ? "#3B82F6FF" : "",
      order: 0, components: kind === "calendar" ? ["VEVENT", "VTODO"] : [], syncSeq: 0, tombFloor: 0, url: `https://x/dav/${name}/`, ...extra };
    s.cols.set(c.id, c);
    return c;
  };
  s.col = col;
  const bump = c => ++c.syncSeq;
  const dto = c => ({ ...c, encProps: c.encProps ? toB64(c.encProps) : null, count: [...s.objs.values()].filter(o => o.collectionId === c.id).length });
  const getCol = id => {
    const c = s.cols.get(Number(id));
    if (!c) throw new HttpError(404, "not_found");
    return c;
  };
  async function blob(field, b64) {
    if (!b64) throw new HttpError(422, "validation_failed", field + " missing");
    const bytes = fromB64(b64);
    let msg;
    try {
      msg = await openpgp.readMessage({ binaryMessage: bytes });
    } catch {
      throw new HttpError(400, "not_sealed");
    }
    const ids = msg.getEncryptionKeyIDs().map(id => id.toHex());
    if (!ids.length || ids.some(id => !ownIDs.has(id))) throw new HttpError(400, "not_sealed");
    return bytes;
  }
  const rowOf = (o, data) => ({
    id: o.id, name: o.name, uid: o.uid, component: o.component, etag: o.etag, size: o.size, storedSize: o.data.length, modseq: o.modseq,
    sealed: o.sealed, encSummary: o.encSummary ? toB64(o.encSummary) : null, ...(data ? { data: toB64(o.data) } : {}),
    createdAt: "2026-11-27T10:00:00Z", updatedAt: "2026-11-27T10:00:00Z",
  });
  const etag = () => Math.random().toString(16).slice(2, 14);
  async function put(body) {
    const c = getCol(body.collectionId);
    const comp = String(body.component).toUpperCase();
    if ((c.kind === "addressbook") !== (comp === "VCARD")) throw new HttpError(400, "unsupported_component");
    const data = await blob("data", body.data);
    // Only cards carry a summary, sealed under 8 KiB (server rule since 2026-11-27).
    if (c.kind === "calendar" && body.summary) throw new HttpError(422, "validation_failed", "summary");
    const summary = c.kind === "addressbook" ? await blob("summary", body.summary) : null;
    if (summary && summary.length > 8 << 10) throw new HttpError(413, "too_large");
    let o = body.id ? s.objs.get(body.id) : [...s.objs.values()].find(x => x.collectionId === c.id && x.uid === body.uid);
    if (body.id && (!o || o.collectionId !== c.id)) throw new HttpError(404, "not_found");
    if (o && !body.ifMatch) throw new HttpError(409, "uid_conflict");
    if (o && body.ifMatch !== "*" && body.ifMatch !== o.etag) throw new HttpError(409, "changed");
    const created = !o;
    if (!o) {
      o = { id: s.nextId++, collectionId: c.id, name: body.uid + (c.kind === "addressbook" ? ".vcf" : ".ics"), uid: body.uid };
      s.objs.set(o.id, o);
    }
    Object.assign(o, { component: comp, data, encSummary: summary, size: body.size, sealed: true, etag: etag(), modseq: bump(c), uid: body.uid });
    return { id: o.id, collectionId: c.id, name: o.name, uid: o.uid, etag: o.etag, modseq: o.modseq, created };
  }
  const del = (o, ifMatch) => {
    if (ifMatch && ifMatch !== "*" && ifMatch !== o.etag) throw new HttpError(409, "changed");
    const c = getCol(o.collectionId);
    s.objs.delete(o.id);
    s.tombs.push({ collectionId: c.id, name: o.name, modseq: bump(c) });
  };
  const keep = (what, body) => s.bodies.push(JSON.stringify({ what, body }));
  s.transport = {
    async collections(kind) {
      return { items: [...s.cols.values()].filter(c => c.kind === kind).map(dto), sealed: s.seal };
    },
    async objects(collectionId, since, data, limit = 200) {
      const c = getCol(collectionId);
      if (since > c.syncSeq) throw new HttpError(400, "invalid_since");
      if (since > 0 && since < c.tombFloor) throw new HttpError(410, "sync_expired");
      const all = [...s.objs.values()].filter(o => o.collectionId === c.id && o.modseq > since).sort((a, b) => a.modseq - b.modseq);
      const items = all.slice(0, limit);
      const more = all.length > limit;
      const end = more ? items[items.length - 1].modseq : Infinity;
      const deleted = since > 0 ? s.tombs.filter(t => t.collectionId === c.id && t.modseq > since && t.modseq <= end).map(t => t.name) : [];
      return { collectionId: c.id, syncSeq: c.syncSeq, items: items.map(o => rowOf(o, data)), deleted, next: more ? end : null };
    },
    async objectData(id) {
      const o = s.objs.get(id);
      if (!o) throw new HttpError(404, "not_found");
      return { bytes: o.data, sealed: o.sealed, etag: o.etag };
    },
    async put(body) {
      keep("put", body);
      return put(body);
    },
    async batch(collectionId, items, deletes) {
      keep("batch", { collectionId, items, deletes });
      const results = [];
      for (const it of items) {
        try {
          results.push(await put({ ...it, collectionId }));
        } catch (e) {
          results.push({ error: { status: e.status, code: e.code, message: e.message } });
        }
      }
      return { results, deleted: [] };
    },
    async remove(id, ifMatch) {
      keep("remove", { id, ifMatch });
      const o = s.objs.get(id);
      if (!o) throw new HttpError(404, "not_found");
      del(o, ifMatch);
    },
    async move(id, collectionId, ifMatch) {
      keep("move", { id, collectionId, ifMatch });
      const o = s.objs.get(id);
      if (!o) throw new HttpError(404, "not_found");
      if (ifMatch && ifMatch !== "*" && ifMatch !== o.etag) throw new HttpError(409, "changed");
      const src = getCol(o.collectionId);
      const dst = getCol(collectionId);
      s.tombs.push({ collectionId: src.id, name: o.name, modseq: bump(src) });
      Object.assign(o, { collectionId: dst.id, modseq: bump(dst) });
      return { id: o.id, collectionId: dst.id, name: o.name, etag: o.etag };
    },
    async createCollection(body) {
      keep("createCollection", body);
      const c = col(body.kind, "c" + s.nextCol, "", { encProps: await blob("encProps", body.encProps), color: body.color ?? "" });
      return dto(c);
    },
    async patchCollection(id, body) {
      keep("patchCollection", body);
      const c = getCol(id);
      if (body.encProps) Object.assign(c, { encProps: await blob("encProps", body.encProps), displayName: "", description: "" });
      if (body.color) c.color = body.color.length === 7 ? body.color + "FF" : body.color;
      bump(c);
      return dto(c);
    },
    async deleteCollection(kind, id) {
      keep("deleteCollection", { kind, id });
      for (const o of [...s.objs.values()]) if (o.collectionId === id) s.objs.delete(o.id);
      s.cols.delete(id);
    },
  };
  /** A row stored as the server would before sealing, or sealed by it (to any key). */
  s.seed = async (collectionId, uid, text, { sealedTo, summary, component = "VCARD" } = {}) => {
    const c = getCol(collectionId);
    const o = { id: s.nextId++, collectionId, name: uid + (component === "VCARD" ? ".vcf" : ".ics"), uid, component, size: enc.encode(text).length,
      etag: etag(), modseq: bump(c), sealed: !!sealedTo, data: sealedTo ? await sealTo(sealedTo, text) : enc.encode(text),
      encSummary: sealedTo && summary ? await sealTo(sealedTo, JSON.stringify(summary)) : null };
    s.objs.set(o.id, o);
    return o;
  };
  /** Fails the test if any request carried one of these strings (plaintext). */
  s.noPlaintext = (...needles) => {
    for (const b of s.bodies) for (const n of needles) assert.ok(!b.includes(n), `plaintext "${n}" sent to the server: ${b.slice(0, 200)}`);
  };
  return s;
}

const vcard = (uid, fn, email, extra = "") =>
  `BEGIN:VCARD\r\nVERSION:3.0\r\nUID:${uid}\r\nFN:${fn}\r\nEMAIL;TYPE=work:${email}\r\n${extra}END:VCARD\r\n`;
const summary = (fullName, email) => ({ fullName, givenName: "", familyName: "", nickname: "", emails: [{ type: "work", value: email }], phones: [], org: "", title: "",
  birthday: "", note: "", addresses: [], urls: [], categories: [], hasPhoto: false });
const PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

// ---------------------------------------------------------------- contacts

const srv = fakeServer();
const book = srv.col("addressbook", "contacts", "Contacts");
const crypto1 = nodeCrypto([mine]);
const store = new SealedContacts({ transport: srv.transport, crypto: crypto1 });
await srv.seed(book.id, "plain-1", vcard("plain-1", "Peter Plain", "peter@plain.test"));
await srv.seed(book.id, "old-1", vcard("old-1", "Olga Old", "olga@old.test"), { sealedTo: older, summary: summary("Olga Old", "olga@old.test") });
await srv.seed(book.id, "seal-1", vcard("seal-1", "Sam Sealed", "sam@sealed.test"), { sealedTo: mine, summary: summary("Sam Sealed", "sam@sealed.test") });

await check("contacts: load reads sealed summaries, plaintext cards (davcore) and counts locked ones", async () => {
  const progress = [];
  await store.load({ onProgress: p => progress.push(p) });
  const names = store.all().map(c => c.fullName);
  assert.deepEqual(names, ["Peter Plain", "Sam Sealed"]);
  assert.equal(store.lockedCount(), 1, "the card sealed to the older key is locked");
  assert.equal(store.addressBooks()[0].count, 3);
  assert.deepEqual(progress.at(-1), { done: 2, total: 2 });
});

let anna;
await check("contacts: create builds the vCard with davcore and sends only ciphertext", async () => {
  anna = await store.create({ ...summary("Anna Example", "anna@example.test"), phones: [{ type: "cell", value: "+49 170 1234567" }], categories: ["Familie"], bookId: book.id });
  assert.equal(anna.fullName, "Anna Example");
  assert.ok(anna.etag && anna.id);
  const row = srv.objs.get(anna.id);
  assert.equal(row.sealed, true);
  const [plain] = await crypto1.decrypt([row.data], 1 << 20);
  assert.match(plain, /FN:Anna Example/);
  assert.match(plain, /TEL;TYPE=cell:\+49 170 1234567/);
  srv.noPlaintext("Anna", "anna@example.test", "1234567", "Familie");
});

await check("contacts: a large card gets a shortened sealed summary; details() reads the whole card", async () => {
  const note = "Notiz ".repeat(1500).trim();
  const big = await store.create({ ...summary("Bea Big", "bea@big.test"), note, bookId: book.id });
  assert.equal(big.note, "", "the sealed summary drops the note");
  const o = srv.objs.get(big.id);
  assert.ok(o.encSummary.length <= 8 << 10, "sealed summary under 8 KiB: " + o.encSummary.length);
  const full = await store.details(big.id);
  assert.equal(full.note, note);
  const u = await store.update(big.id, { ...full, title: "Chefin" });
  assert.equal(u.title, "Chefin");
  assert.equal((await store.details(big.id)).note, note, "an edit from details keeps the note");
  await store.remove(big.id);
});

await check("contacts: search, groups and suggestions run on the decrypted summaries", async () => {
  assert.deepEqual(store.search({ q: "anna@" }).map(c => c.fullName), ["Anna Example"]);
  assert.deepEqual(store.search({ q: "1234567" }).map(c => c.fullName), ["Anna Example"]);
  assert.deepEqual(store.search({ group: "familie" }).map(c => c.fullName), ["Anna Example"]);
  assert.deepEqual(store.groups(), [{ name: "Familie", count: 1 }]);
  assert.deepEqual(store.suggestions("ann"), [{ name: "Anna Example", email: "anna@example.test" }]);
  assert.match(searchText(anna), /anna example/);
});

await check("contacts: update keeps the card's other properties and uses its ETag", async () => {
  const before = srv.objs.get(anna.id);
  const [old] = await crypto1.decrypt([before.data], 1 << 20);
  const u = await store.update(anna.id, { ...anna, title: "Ärztin", emails: [...anna.emails, { type: "home", value: "anna@home.test" }] });
  assert.equal(u.title, "Ärztin");
  assert.notEqual(u.etag, anna.etag);
  const [plain] = await crypto1.decrypt([srv.objs.get(anna.id).data], 1 << 20);
  assert.match(plain, /TITLE:Ärztin/);
  assert.equal(plain.match(/UID:[^\r]*/)[0], old.match(/UID:[^\r]*/)[0]);
  anna = u;
  srv.noPlaintext("Ärztin", "anna@home.test");
});

await check("contacts: a photo is sealed in the card and read back from it", async () => {
  const c = await store.setPhoto(anna.id, "data:image/png;base64," + PNG);
  assert.equal(c.hasPhoto, true);
  const img = await store.photo(anna.id);
  assert.equal(img.type, "image/png");
  assert.deepEqual([...img.bytes.subarray(0, 4)], [0x89, 0x50, 0x4e, 0x47]);
  const none = await store.setPhoto(anna.id, null);
  assert.equal(none.hasPhoto, false);
  anna = none;
  srv.noPlaintext(PNG.slice(0, 40));
});

await check("contacts: photoOf reads vCard 3 (ENCODING=b) and vCard 4 (data:) photos, folded", async () => {
  const folded = PNG.match(/.{1,60}/g).join("\r\n ");
  assert.equal(photoOf(`BEGIN:VCARD\r\nPHOTO;ENCODING=b;TYPE=PNG:${folded}\r\nEND:VCARD`).type, "image/png");
  assert.equal(photoOf(`BEGIN:VCARD\r\nitem1.PHOTO:data:image/png;base64,${PNG}\r\nEND:VCARD`).type, "image/png");
  assert.equal(photoOf(`BEGIN:VCARD\r\nPHOTO;VALUE=uri:https://evil.test/a.png\r\nEND:VCARD`), null);
  assert.equal(photoOf(`BEGIN:VCARD\r\nPHOTO:data:text/html;base64,PGI+eDwvYj4=\r\nEND:VCARD`), null, "only image signatures pass");
});

await check("contacts: duplicates by shared address, merged with davcore; the others are deleted", async () => {
  const twin = await store.create({ ...summary("Anna E.", "ANNA@example.test"), bookId: book.id });
  const dups = store.duplicates();
  assert.equal(dups.length, 1);
  assert.equal(dups[0].email, "anna@example.test");
  assert.deepEqual(dups[0].ids, [anna.id, twin.id]);
  const merged = await store.merge(dups[0].ids);
  assert.equal(merged.id, anna.id);
  assert.equal(store.get(twin.id), null);
  assert.ok(!srv.objs.has(twin.id));
  assert.deepEqual(store.duplicates(), []);
  anna = merged;
});

await check("contacts: import updates by UID, takes over by address, adds the rest (sealed batch)", async () => {
  const peter = store.all().find(c => c.fullName === "Peter Plain");
  const file = vcard(peter.uid, "Peter Plain-Updated", "peter@plain.test")
    + vcard("other-uid", "Sam via Mail", "sam@sealed.test")
    + vcard("new-1", "Nina New", "nina@new.test")
    + vcard("too-long", "x".repeat(1100), "long@x.test");
  const r = await store.importVcf(book.id, file);
  assert.deepEqual(r, { created: 1, updated: 2, skipped: 1 });
  const names = store.all().map(c => c.fullName);
  assert.ok(names.includes("Peter Plain-Updated") && names.includes("Sam via Mail") && names.includes("Nina New"), names.join());
  assert.equal(srv.objs.get(peter.id).sealed, true, "the plaintext card is sealed by its next write");
  const sam = store.all().find(c => c.fullName === "Sam via Mail");
  assert.equal(sam.uid, "seal-1", "the card took over the existing contact's UID");
  srv.noPlaintext("Nina", "nina@new.test", "Plain-Updated");
});

await check("contacts: withUID replaces only the UID line", () => {
  assert.equal(withUID("BEGIN:VCARD\r\nUID:abc\r\n def\r\nFN:x\r\nEND:VCARD", "new"), "BEGIN:VCARD\r\nUID:new\r\nFN:x\r\nEND:VCARD");
});

await check("contacts: export joins the decrypted cards and leaves locked ones out", async () => {
  const r = await store.exportVcf(book.id);
  assert.equal(r.locked, 1);
  assert.equal(r.name, "contacts.vcf");
  assert.equal((r.data.match(/BEGIN:VCARD/g) ?? []).length, store.all().length);
  assert.match(r.data, /FN:Nina New/);
});

await check("contacts: a second tab syncs changes and deletions by modseq", async () => {
  const tab2 = new SealedContacts({ transport: srv.transport, crypto: nodeCrypto([mine]) });
  await tab2.load();
  assert.equal(tab2.all().length, store.all().length);
  const nina = store.all().find(c => c.fullName === "Nina New");
  await store.remove(nina.id);
  await store.update(anna.id, { ...anna, nickname: "Annie" });
  const c2 = nodeCrypto([mine]);
  const tab3 = new SealedContacts({ transport: srv.transport, crypto: c2 });
  await tab3.load();
  const before = c2.stats.decrypted;
  await tab2.load();
  assert.equal(tab2.get(nina.id), null, "deleted by its tombstone");
  assert.equal(tab2.get(anna.id).nickname, "Annie");
  await tab3.load();
  assert.equal(c2.stats.decrypted, before, "nothing changed: nothing decrypted again");
});

await check("contacts: a stale ETag is a conflict: the store reloads and says so", async () => {
  const cur = store.get(anna.id);
  // Another device changes the card.
  const o = srv.objs.get(anna.id);
  o.etag = "elsewhere";
  o.modseq = ++book.syncSeq;
  await assert.rejects(store.remove(anna.id), e => e instanceof ChangedError);
  assert.equal(store.get(anna.id).etag, "elsewhere", "reloaded");
  assert.equal(cur.id, anna.id);
});

await check("contacts: 410 sync_expired loads the collection again", async () => {
  const tab = new SealedContacts({ transport: srv.transport, crypto: nodeCrypto([mine]) });
  await tab.load();
  const n = tab.all().length;
  await store.create({ ...summary("Zoe Late", "zoe@late.test"), bookId: book.id });
  book.tombFloor = book.syncSeq; // the tombstones of the window were pruned
  await tab.load();
  assert.equal(tab.all().length, n + 1);
});

await check("contacts: address books get sealed names; the old API deletes them", async () => {
  const b = await store.createBook("Arbeit Geheim");
  assert.equal(b.displayName, "Arbeit Geheim");
  await store.renameBook(b.id, "Arbeit");
  const tab = new SealedContacts({ transport: srv.transport, crypto: nodeCrypto([mine]) });
  await tab.load();
  assert.ok(tab.addressBooks().some(x => x.displayName === "Arbeit" && x.sealed));
  srv.noPlaintext("Arbeit");
  await store.deleteBook(b.id);
  assert.ok(!store.addressBooks().some(x => x.id === b.id));
});

await check("contacts: davcore field errors come back with their fields", async () => {
  await assert.rejects(store.create({ ...summary("", "not-an-address"), bookId: book.id }), e => e.code === "invalid" && !!e.fields.emails);
});

// ---------------------------------------------------------------- calendars

const csrv = fakeServer();
const work = csrv.col("calendar", "calendar", "Calendar");
const home = csrv.col("calendar", "home", "", { encProps: await sealTo(mine, JSON.stringify({ displayName: "Zuhause", description: "" })) });
const ccrypto = nodeCrypto([mine]);
const cal = new SealedCalendars({ transport: csrv.transport, crypto: ccrypto });
const TZ = "Europe/Berlin";
const ics = (uid, summary, start, extra = "") =>
  `BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:${uid}\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:${start}\r\nDURATION:PT1H\r\nSUMMARY:${summary}\r\n${extra}END:VEVENT\r\nEND:VCALENDAR\r\n`;
await csrv.seed(work.id, "plain-ev", ics("plain-ev", "Plain Meeting", "20261203T090000Z"), { component: "VEVENT" });
await csrv.seed(work.id, "old-ev", ics("old-ev", "Old Secret", "20261204T090000Z"), { component: "VEVENT", sealedTo: older });

await check("calendar: load decrypts names and events; plaintext ones are read as they are", async () => {
  await cal.load();
  assert.deepEqual(cal.calendars().map(c => c.displayName), ["Calendar", "Zuhause"]);
  assert.equal(cal.lockedCount(), 1);
  const r = await cal.events("2026-12-01T00:00:00Z", "2026-12-08T00:00:00Z", TZ, "me@example.test");
  assert.deepEqual(r.items.map(o => o.title), ["Plain Meeting"]);
});

let standup;
await check("calendar: a weekly series is created sealed and expanded by davcore", async () => {
  standup = await cal.createEvent({ calendarId: work.id, title: "Standup Geheim", location: "Raum 1", notes: "", allDay: false,
    start: "2026-12-07T09:30", end: "2026-12-07T10:00", tz: TZ, rrule: "FREQ=WEEKLY", reminders: [10] });
  const r = await cal.events("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", TZ, "me@example.test");
  const occ = r.items.filter(o => o.title === "Standup Geheim");
  assert.equal(occ.length, 4, occ.map(o => o.start).join());
  assert.ok(occ.every(o => o.recurring && o.rrule === "FREQ=WEEKLY"));
  assert.equal(occ[0].start, "2026-12-07T08:30:00Z");
  csrv.noPlaintext("Standup", "Raum 1");
});

await check("calendar: this occurrence / the whole series / one deleted (overrides, EXDATE)", async () => {
  const range = () => cal.events("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", TZ, "me@example.test").then(r => r.items.filter(o => o.uid === standup.uid));
  let occ = await range();
  const second = occ[1];
  await cal.updateEvent(second, { calendarId: work.id, title: "Standup (verschoben)", location: "", notes: "", allDay: false, start: "2026-12-14T15:00",
    end: "2026-12-14T15:30", tz: TZ, scope: "this", recurrenceId: second.recurrenceId, etag: second.etag }, "me@example.test");
  occ = await range();
  assert.equal(occ[1].title, "Standup (verschoben)");
  assert.equal(occ[1].override, true);
  await cal.deleteEvent(occ[2], "this", TZ);
  occ = await range();
  assert.equal(occ.length, 3);
  await cal.updateEvent(occ[0], { calendarId: work.id, title: "Daily", location: "", notes: "", allDay: false, start: "2026-12-07T09:30",
    end: "2026-12-07T09:45", tz: TZ, scope: "all", etag: occ[0].etag }, "me@example.test");
  occ = await range();
  assert.ok(occ.some(o => o.title === "Daily"));
  csrv.noPlaintext("verschoben", "Daily");
});

await check("calendar: a stale ETag from the dialog is a conflict", async () => {
  const [o] = (await cal.events("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", TZ, "")).items.filter(x => x.uid === standup.uid);
  await assert.rejects(cal.updateEvent({ ...o, etag: "stale" }, { title: "x", location: "", notes: "", allDay: false, start: "2026-12-07T09:30",
    end: "2026-12-07T10:00", tz: TZ, etag: "stale" }, ""), e => e.code === "changed");
});

await check("calendar: moving the series to another calendar", async () => {
  const [o] = (await cal.events("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", TZ, "")).items.filter(x => x.uid === standup.uid);
  const r = await cal.updateEvent(o, { calendarId: home.id, title: "Daily", location: "", notes: "", allDay: false, start: "2026-12-07T09:30",
    end: "2026-12-07T09:45", tz: TZ, scope: "all", etag: o.etag }, "");
  assert.equal(r.calendarId, home.id);
  const after = (await cal.events("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", TZ, "")).items.filter(x => x.uid === standup.uid);
  assert.ok(after.length > 0 && after.every(x => x.calendarId === home.id));
  const tab = new SealedCalendars({ transport: csrv.transport, crypto: nodeCrypto([mine]) });
  await tab.load();
  const seen = (await tab.events("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", TZ, "")).items.filter(x => x.uid === standup.uid);
  assert.ok(seen.length > 0 && seen.every(x => x.calendarId === home.id), "another tab sees it moved");
});

await check("calendar: .ics import adds, replaces by UID and lists what failed", async () => {
  const file = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n"
    + "BEGIN:VEVENT\r\nUID:plain-ev\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261203T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Plain Meeting Moved\r\nEND:VEVENT\r\n"
    + "BEGIN:VEVENT\r\nUID:imp-1\r\nDTSTAMP:20261101T000000Z\r\nDTSTART;VALUE=DATE:20261224\r\nSUMMARY:Heiligabend Import\r\nEND:VEVENT\r\n"
    + "BEGIN:VEVENT\r\nUID:bad-1\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261205T100000Z\r\nRRULE:FREQ=BOGUS\r\nSUMMARY:Bad Rule\r\nEND:VEVENT\r\n"
    + "END:VCALENDAR\r\n";
  const r = await cal.importIcs(work.id, file);
  assert.equal(r.imported, 1);
  assert.equal(r.updated, 1);
  assert.equal(r.skipped, 1);
  assert.equal(r.errors[0]?.code, "invalid_rrule", JSON.stringify(r));
  const titles = (await cal.events("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", TZ, "")).items.map(o => o.title);
  assert.ok(titles.includes("Plain Meeting Moved") && titles.includes("Heiligabend Import"), titles.join());
  csrv.noPlaintext("Heiligabend", "Plain Meeting Moved");
});

await check("calendar: export joins the readable events; one event exports as it is", async () => {
  const r = await cal.exportCalendar(work.id);
  assert.equal(r.name, "calendar.ics");
  assert.equal(r.locked, 1);
  assert.match(r.data, /SUMMARY:Heiligabend Import/);
  assert.equal((r.data.match(/BEGIN:VCALENDAR/g) ?? []).length, 1);
  const ev = (await cal.events("2026-12-20T00:00:00Z", "2026-12-31T00:00:00Z", TZ, "")).items.find(o => o.title === "Heiligabend Import");
  const one = cal.exportEvent(ev.calendarId, ev.id, ev.title);
  assert.equal(one.name, "heiligabend-import.ics");
  assert.match(one.data, /UID:imp-1/);
});

await check("calendar: calendars are created and renamed with sealed names", async () => {
  const c = await cal.createCalendar("Projekt X", "#10B981");
  await cal.updateCalendar(c.id, { displayName: "Projekt Y", color: "#EF4444" });
  const tab = new SealedCalendars({ transport: csrv.transport, crypto: nodeCrypto([mine]) });
  await tab.load();
  const seen = tab.calendars().find(x => x.id === c.id);
  assert.equal(seen.displayName, "Projekt Y");
  assert.equal(seen.color, "#EF4444FF");
  csrv.noPlaintext("Projekt");
});

await check("davsync: fileName as davcore.ICSFileName", () => {
  assert.equal(fileName("Mein Kalender!", "calendar", ".ics"), "mein-kalender.ics");
  assert.equal(fileName("  ", "calendar", ".ics"), "calendar.ics");
  assert.equal(fileName("Ärzte_Termine", "x", ".vcf"), "ärzte-termine.vcf");
});

await check("davsync: a blob to someone else's key is refused by the (fake) server check", async () => {
  const evil = { ...nodeCrypto([mine]), encrypt: async texts => Promise.all(texts.map(t => sealTo(stranger, t))) };
  const s2 = new SealedContacts({ transport: srv.transport, crypto: evil });
  await s2.load();
  await assert.rejects(s2.create({ ...summary("Mallory", "m@x.test"), bookId: book.id }), e => e.code === "not_sealed");
});

await check("suggest: with many sealed contacts the first query is pending, and the gate calls the input back when they are there", async () => {
  const { SuggestGate } = await import("../src/features/contacts/suggest.ts");
  const t = fakeServer();
  const b = t.col("addressbook", "contacts", "Contacts");
  for (let i = 0; i < 1400; i++) {
    const name = i === 1399 ? "Erika Spät" : `Person ${i}`;
    await t.seed(b.id, `s${i}`, "x", { sealedTo: mine, summary: summary(name, i === 1399 ? "erika@late.test" : `p${i}@example.test`) });
  }
  const s = new SealedContacts({ transport: t.transport, crypto: nodeCrypto([mine]) });
  const gate = new SuggestGate();
  let inflight = null;
  const load = () => (inflight ??= s.load({ plain: false }));
  let calls = 0;
  const ready = new Promise(resolve => gate.onReady(() => { calls++; resolve(); }));
  const first = await gate.suggest(s, load, "erik", 8, 10);
  assert.deepEqual(first, { items: [], pending: true }, "answers before the summaries are there");
  await gate.suggest(s, load, "erika", 8, 10); // typing on joins the same load
  await ready;
  await new Promise(r => setTimeout(r, 0));
  assert.equal(calls, 1, "one callback for one load");
  const again = await gate.suggest(s, load, "erik", 8, 10);
  assert.deepEqual(again, { items: [{ name: "Erika Spät", email: "erika@late.test" }], pending: false });
  // A load that fails does not call back (no loop) and is not pending.
  const broken = { hasSummaries: false, suggestions: () => [] };
  const g2 = new SuggestGate();
  let back = 0;
  g2.onReady(() => back++);
  const r = await g2.suggest(broken, () => Promise.reject(new Error("offline")), "x", 8, 50);
  assert.deepEqual(r, { items: [], pending: false });
  assert.equal(back, 0);
});

// ---------------------------------------------------------------- timing

await check("timing: decrypting 100 and 1000 sealed summaries (Node, one thread)", async () => {
  const t = fakeServer();
  const b = t.col("addressbook", "contacts", "Contacts");
  const sums = [];
  for (let i = 0; i < 1000; i++) sums.push(summary(`Person ${i}`, `p${i}@example.test`));
  const sealed = await Promise.all(sums.map(s => sealTo(mine, JSON.stringify(s))));
  for (let i = 0; i < 1000; i++) {
    const o = { id: t.nextId++, collectionId: b.id, name: `u${i}.vcf`, uid: `u${i}`, component: "VCARD", size: 100, etag: "e" + i, modseq: ++b.syncSeq,
      sealed: true, data: sealed[i], encSummary: sealed[i] };
    t.objs.set(o.id, o);
  }
  for (const n of [100, 1000]) {
    const tt = fakeServer();
    const bb = tt.col("addressbook", "contacts", "Contacts");
    for (const o of [...t.objs.values()].slice(0, n)) tt.objs.set(o.id, { ...o, collectionId: bb.id });
    bb.syncSeq = 1000;
    const s = new SealedContacts({ transport: tt.transport, crypto: nodeCrypto([mine]) });
    const t0 = performance.now();
    await s.load({ plain: false });
    const ms = performance.now() - t0;
    assert.equal(s.all().length, n);
    console.log(`      ${n} summaries: ${ms.toFixed(0)} ms (${(ms / n).toFixed(2)} ms each)`);
  }
});

if (failed) {
  console.error(`dav-client-check: ${failed} check(s) failed`);
  process.exit(1);
}
console.log("dav-client-check: all checks passed");
process.exit(0); // the Go program never exits on its own

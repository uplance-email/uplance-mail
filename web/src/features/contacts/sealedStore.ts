// Sealed contacts in the browser (docs/E2EE.md, stage D, phase 2). The
// server lists each card with its sealed summary (the fields the page shows,
// without the photo); this store decrypts the summaries once per tab, keeps
// them in memory and answers the page from there: search, groups,
// duplicates, the recipient autocomplete. Writes build the vCard with
// davcore, encrypt it and its summary to the user's key and PUT them with
// the ETag they were made from. Cards the server still holds in plaintext
// (before the sealing job reached them) are read as they are and sealed on
// their next write.

import {
  davcore, decryptRows, fileName, fromB64, isConflict, MAX_OBJECT, MAX_SMALL, Mirror, openProps, readObject, rowOf, sealedBody, sealProps, Serial,
  utf8Text, type DavDeps, type Entry, type PutBody, type SealedCollectionDTO, type SealedRow,
} from "@/crypto/davsync";
import type { AddressBook, Contact, ContactFields, ContactInput, Duplicate, Group, ImportResult } from "./types";

/** davcore.Summary: the edited fields and whether the card has a photo. */
export type Summary = ContactFields & { hasPhoto: boolean };

export type SealedContact = Contact & { etag: string };
export type SealedBook = AddressBook & { locked: boolean; sealed: boolean };
export type LoadProgress = { done: number; total: number };

/** The changed-elsewhere case: the store reloaded; the user should try again. */
export class ChangedError extends Error {
  readonly status = 409;
  readonly code = "changed";
  constructor() {
    super("The entry was changed elsewhere; reload and try again");
    this.name = "ChangedError";
  }
}

const FIELD_KEYS = ["fullName", "givenName", "familyName", "nickname", "emails", "phones", "org", "title", "birthday", "note", "addresses", "urls", "categories"] as const;

/** Exactly davcore.Fields (davcore refuses unknown keys). */
export function fieldsOf(x: Partial<ContactFields>): ContactFields {
  const out = {} as Record<string, unknown>;
  for (const k of FIELD_KEYS) {
    const v = x[k];
    if (v !== undefined) out[k] = v;
  }
  return {
    fullName: "", givenName: "", familyName: "", nickname: "", emails: [], phones: [], org: "", title: "", birthday: "", note: "",
    addresses: [], urls: [], categories: [], ...out,
  } as ContactFields;
}

function summaryOf(raw: unknown): Summary | null {
  if (!raw || typeof raw !== "object") return null;
  const s = raw as Partial<Summary>;
  const f = fieldsOf(s);
  return {
    ...f,
    emails: (f.emails ?? []).map(e => ({ type: String(e?.type ?? ""), value: String(e?.value ?? "") })),
    phones: (f.phones ?? []).map(e => ({ type: String(e?.type ?? ""), value: String(e?.value ?? "") })),
    urls: (f.urls ?? []).map(String),
    categories: (f.categories ?? []).map(String),
    addresses: f.addresses ?? [],
    hasPhoto: !!s.hasPhoto,
  };
}

/** An address as the server keys it (davcore.CardInfoOf): lower case, without mailto:. */
export function normEmail(s: string): string {
  let e = s.trim().toLowerCase();
  if (e.startsWith("mailto:")) e = e.slice(7);
  return e.includes("@") && e.length <= 320 ? e : "";
}

/** The lower-case text a search matches (davcore.CardInfoOf's search). */
export function searchText(s: Summary): string {
  const parts = [s.fullName, s.nickname, s.org, ...s.emails.map(e => normEmail(e.value)), ...s.phones.map(p => p.value.replace(/^tel:/, "")), ...s.categories];
  return parts.filter(Boolean).join(" ").toLowerCase();
}

const byName = (a: SealedContact, b: SealedContact) => {
  const x = a.fullName.toLowerCase();
  const y = b.fullName.toLowerCase();
  return x < y ? -1 : x > y ? 1 : a.id - b.id;
};

/** Replaces a card's UID (an import taking over an existing contact). */
export function withUID(vcard: string, uid: string): string {
  const lines = vcard.split(/\r\n/);
  const out: string[] = [];
  let skip = false;
  let done = false;
  for (const l of lines) {
    if (skip && /^[ \t]/.test(l)) continue;
    skip = false;
    if (!done && /^(?:[A-Za-z0-9-]+\.)?UID[;:]/i.test(l)) {
      out.push("UID:" + uid.replace(/[\r\n]/g, ""));
      skip = done = true;
      continue;
    }
    out.push(l);
  }
  return out.join("\r\n");
}

const MAGIC: Array<[string, (b: Uint8Array) => boolean]> = [
  ["image/jpeg", b => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff],
  ["image/png", b => [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a].every((x, i) => b[i] === x)],
  ["image/gif", b => /^GIF8[79]a/.test(String.fromCharCode(...b.subarray(0, 6)))],
  ["image/webp", b => b.length >= 14 && String.fromCharCode(...b.subarray(0, 4)) === "RIFF" && String.fromCharCode(...b.subarray(8, 14)) === "WEBPVP"],
];

/** The card's embedded photo and its sniffed type (davcore.PhotoOf), or null. */
export function photoOf(vcard: string): { bytes: Uint8Array; type: string } | null {
  const unfolded = vcard.replace(/\r?\n[ \t]/g, "");
  const line = unfolded.split(/\r?\n/).find(l => /^(?:[A-Za-z0-9-]+\.)?PHOTO[;:]/i.test(l));
  if (!line) return null;
  // The value starts after the first colon outside a quoted parameter.
  let quoted = false;
  let at = -1;
  for (let i = 0; i < line.length; i++) {
    if (line[i] === '"') quoted = !quoted;
    else if (line[i] === ":" && !quoted) { at = i; break; }
  }
  if (at < 0) return null;
  const params = line.slice(0, at).toUpperCase();
  const value = line.slice(at + 1).trim();
  let raw: string;
  if (/^data:/i.test(value)) {
    const comma = value.indexOf(",");
    if (comma < 0 || !/;base64/i.test(value.slice(0, comma))) return null;
    raw = value.slice(comma + 1);
  } else if (/;ENCODING=(B|BASE64)(;|$)/.test(params)) {
    raw = value;
  } else {
    return null;
  }
  const b64 = raw.replace(/\s+/g, "").replace(/=+$/, "");
  let bytes: Uint8Array;
  try {
    bytes = fromB64(b64.padEnd(Math.ceil(b64.length / 4) * 4, "="));
  } catch {
    return null;
  }
  const type = MAGIC.find(([, test]) => test(bytes))?.[0];
  return type ? { bytes, type } : null;
}

export class SealedContacts {
  private books: SealedBook[] = [];
  private mirrors = new Map<number, Mirror<Summary>>();
  private serial = new Serial();
  private loaded = false;
  private summaries = false;

  private readonly d: DavDeps;
  constructor(d: DavDeps) {
    this.d = d;
  }

  /** Forgets everything decrypted (the keyring went away). */
  clear() {
    this.books = [];
    this.mirrors.clear();
    this.loaded = this.summaries = false;
  }

  /** Everything is read, the plaintext cards too. */
  get isLoaded() { return this.loaded; }
  /** The sealed summaries are read (enough for the autocomplete). */
  get hasSummaries() { return this.summaries; }

  /**
   * Brings the address books and their cards up to date: only what changed
   * since the last call is fetched and decrypted. plain: also read the cards
   * the server holds in plaintext (needs davcore; the autocomplete leaves
   * them to the server's own search).
   */
  load(opts: { plain?: boolean; onProgress?: (p: LoadProgress) => void } = {}): Promise<void> {
    return this.serial.run(() => this.doLoad(opts));
  }

  private async doLoad({ plain = true, onProgress }: { plain?: boolean; onProgress?: (p: LoadProgress) => void }) {
    const { items } = await this.d.transport.collections("addressbook");
    await this.setBooks(items);
    const sealed: Array<{ entry: Entry<Summary>; row: SealedRow }> = [];
    for (const b of this.books) {
      const m = this.mirror(b.id);
      for (const t of await m.sync(this.d.transport, false)) {
        if (t.row.sealed) sealed.push(t);
      }
    }
    const total = sealed.length;
    if (total) onProgress?.({ done: 0, total });
    const texts = await decryptRows(this.d.crypto, sealed.map(t => t.row), r => r.encSummary, MAX_SMALL, done => onProgress?.({ done, total }));
    sealed.forEach((t, i) => {
      let v: Summary | null = null;
      try { v = texts[i] === null ? null : summaryOf(JSON.parse(texts[i] as string)); } catch { v = null; }
      t.entry.value = v;
    });
    if (total) onProgress?.({ done: total, total });
    if (plain) await this.readPlain();
    for (const b of this.books) b.count = this.mirror(b.id).entries.size;
    this.summaries = true;
    if (plain) this.loaded = true;
  }

  /** Parses the cards still in plaintext on the server (davcore), few at a time or by a full listing with data. */
  private async readPlain() {
    for (const b of this.books) {
      const m = this.mirror(b.id);
      const todo = [...m.entries.values()].filter(e => !e.row.sealed && e.value === undefined);
      if (!todo.length) continue;
      const texts = new Map<number, string>();
      if (todo.length <= 20) {
        for (const e of todo) {
          const o = await readObject(this.d, e.row.id).catch(() => null);
          if (o?.text != null && !o.sealed) texts.set(e.row.id, o.text);
        }
      } else {
        let since = 0;
        for (;;) {
          const page = await this.d.transport.objects(b.id, since, true, 500);
          for (const r of page.items) if (!r.sealed && r.data) texts.set(r.id, utf8Text(fromB64(r.data)));
          if (page.next == null) break;
          since = page.next;
        }
      }
      for (const e of todo) {
        const text = texts.get(e.row.id);
        if (text === undefined) continue;
        try {
          const r = await davcore<{ cards: Array<{ summary: Summary }> }>(this.d.crypto, "parseVCard", { data: text });
          e.value = summaryOf(r.cards[0]?.summary) ?? null;
        } catch {
          e.value = null;
        }
      }
    }
  }

  private async setBooks(items: SealedCollectionDTO[]) {
    const props = await openProps(this.d.crypto, items);
    this.books = items.map(c => {
      const p = props.get(c.id) ?? { displayName: c.displayName, description: c.description, locked: false };
      return { id: c.id, name: c.name, displayName: p.displayName, description: p.description, count: c.count, url: c.url, locked: p.locked, sealed: !!c.encProps };
    });
    const ids = new Set(items.map(c => c.id));
    for (const id of [...this.mirrors.keys()]) if (!ids.has(id)) this.mirrors.delete(id);
  }

  private mirror(id: number): Mirror<Summary> {
    let m = this.mirrors.get(id);
    if (!m) {
      m = new Mirror<Summary>(id);
      this.mirrors.set(id, m);
    }
    return m;
  }

  private find(id: number): { m: Mirror<Summary>; e: Entry<Summary> } {
    for (const m of this.mirrors.values()) {
      const e = m.entries.get(id);
      if (e) return { m, e };
    }
    throw Object.assign(new Error("Not found"), { status: 404, code: "not_found" });
  }

  private defaultBook(bookId?: number): number {
    const id = bookId || this.books[0]?.id;
    if (!id) throw Object.assign(new Error("No address book"), { status: 404, code: "not_found" });
    return id;
  }

  private contact(m: Mirror<Summary>, e: Entry<Summary>): SealedContact | null {
    if (!e.value) return null;
    return { ...e.value, id: e.row.id, bookId: m.collectionId, uid: e.row.uid, updatedAt: e.row.updatedAt, etag: e.row.etag };
  }

  // ---------------------------------------------------------------- reads

  addressBooks(): SealedBook[] { return this.books.map(b => ({ ...b })); }

  /** Every readable contact, sorted as the server sorts (lower-case name, then id). */
  all(bookId?: number): SealedContact[] {
    const out: SealedContact[] = [];
    for (const m of this.mirrors.values()) {
      if (bookId && m.collectionId !== bookId) continue;
      for (const e of m.entries.values()) {
        const c = this.contact(m, e);
        if (c) out.push(c);
      }
    }
    return out.sort(byName);
  }

  /** Cards the tab's keys do not open (sealed to an older key generation). */
  lockedCount(): number {
    let n = 0;
    for (const m of this.mirrors.values()) for (const e of m.entries.values()) if (e.value === null) n++;
    return n;
  }

  search(p: { q?: string; bookId?: number; group?: string }): SealedContact[] {
    const q = (p.q ?? "").trim().toLowerCase();
    const g = (p.group ?? "").trim().toLowerCase();
    return this.all(p.bookId).filter(c => (!q || searchText(c).includes(q)) && (!g || c.categories.some(x => x.toLowerCase() === g)));
  }

  get(id: number): SealedContact | null {
    try {
      const { m, e } = this.find(id);
      return this.contact(m, e);
    } catch {
      return null;
    }
  }

  groups(): Group[] {
    const counts = new Map<string, Group>();
    for (const c of this.all()) {
      for (const cat of c.categories) {
        const k = cat.toLowerCase();
        const g = counts.get(k);
        if (g) g.count++;
        else counts.set(k, { name: cat, count: 1 });
      }
    }
    return [...counts.values()].sort((a, b) => (a.name.toLowerCase() < b.name.toLowerCase() ? -1 : a.name.toLowerCase() > b.name.toLowerCase() ? 1 : 0));
  }

  /** Contacts that share an email address (as GET /api/contacts/duplicates). */
  duplicates(): Duplicate[] {
    const by = new Map<string, SealedContact[]>();
    for (const c of [...this.all()].sort((a, b) => a.id - b.id)) {
      const seen = new Set<string>();
      for (const e of c.emails) {
        const k = normEmail(e.value);
        if (!k || seen.has(k)) continue;
        seen.add(k);
        by.set(k, [...(by.get(k) ?? []), c]);
      }
    }
    const out: Duplicate[] = [];
    const sets = new Set<string>();
    for (const email of [...by.keys()].sort()) {
      const cs = by.get(email) ?? [];
      if (cs.length < 2) continue;
      const key = cs.map(c => c.id).join(",");
      if (sets.has(key)) continue;
      sets.add(key);
      out.push({ email, ids: cs.map(c => c.id), names: cs.map(c => c.fullName) });
    }
    return out;
  }

  /** Recipients for the compose autocomplete: name or address contains q. */
  suggestions(q: string, limit = 8): Array<{ name: string; email: string }> {
    const s = q.trim().toLowerCase();
    if (!s) return [];
    const out: Array<{ name: string; email: string }> = [];
    const seen = new Set<string>();
    for (const c of this.all()) {
      const nameHit = c.fullName.toLowerCase().includes(s) || c.nickname.toLowerCase().includes(s);
      for (const e of c.emails) {
        const email = normEmail(e.value);
        if (!email || seen.has(email) || !(nameHit || email.includes(s))) continue;
        seen.add(email);
        out.push({ name: c.fullName, email });
        if (out.length >= limit) return out;
      }
    }
    return out;
  }

  /** The full card text (fetched and decrypted now) and the ETag it has. */
  async card(id: number): Promise<{ text: string; etag: string }> {
    const o = await readObject(this.d, id);
    if (o.text === null) throw Object.assign(new Error("This contact is locked"), { status: 423, code: "locked" });
    return { text: o.text, etag: o.etag };
  }

  /**
   * The contact with every field, read from the card itself: the sealed
   * summary of a large card is shortened (davcore.SealedSummaryOf drops the
   * note, then cuts long values and list entries), so the editor and the
   * detail view start from this. Never sealed or sent anywhere.
   */
  async details(id: number): Promise<SealedContact> {
    const { m, e } = this.find(id);
    const cur = await this.card(id);
    const r = await davcore<{ cards: Array<{ summary: Summary }> }>(this.d.crypto, "parseVCard", { data: cur.text });
    const s = summaryOf(r.cards[0]?.summary);
    if (!s) throw Object.assign(new Error("This contact cannot be read"), { status: 422, code: "invalid_data" });
    return { ...s, id, bookId: m.collectionId, uid: e.row.uid, updatedAt: e.row.updatedAt, etag: e.row.etag };
  }

  async photo(id: number): Promise<{ bytes: Uint8Array; type: string } | null> {
    const c = this.get(id);
    if (!c?.hasPhoto) return null;
    return photoOf((await this.card(id)).text);
  }

  // ---------------------------------------------------------------- writes

  /** A write that met a newer version: reload, then tell the user. */
  private async conflict(e: unknown): Promise<never> {
    if (isConflict(e)) {
      await this.doLoad({}).catch(() => {});
      throw new ChangedError();
    }
    throw e;
  }

  private async putCard(bookId: number, base: Omit<PutBody, "data" | "summary" | "size" | "collectionId" | "component">, data: string, summary: Summary): Promise<SealedContact> {
    const body = await sealedBody(this.d.crypto, { ...base, collectionId: bookId, component: "VCARD" }, data, summary);
    const res = await this.d.transport.put(body).catch(e => this.conflict(e));
    const m = this.mirror(bookId);
    m.put(rowOf(res, body), summaryOf(summary));
    return this.contact(m, m.entries.get(res.id) as Entry<Summary>) as SealedContact;
  }

  create(input: ContactInput): Promise<SealedContact> {
    return this.serial.run(async () => {
      const bookId = this.defaultBook(input.bookId);
      const r = await davcore<{ uid: string; data: string; summary: Summary }>(this.d.crypto, "buildVCard", { fields: fieldsOf(input) });
      return this.putCard(bookId, { uid: r.uid }, r.data, r.summary);
    });
  }

  /** Edits a card's fields; a different bookId moves it there afterwards. */
  update(id: number, input: ContactInput): Promise<SealedContact> {
    return this.serial.run(async () => {
      const { m, e } = this.find(id);
      const cur = await this.card(id);
      const r = await davcore<{ data: string; summary: Summary }>(this.d.crypto, "buildVCard", { data: cur.text, fields: fieldsOf(input) });
      let saved = await this.putCard(m.collectionId, { id, uid: e.row.uid, ifMatch: cur.etag }, r.data, r.summary);
      if (input.bookId && input.bookId !== m.collectionId) saved = await this.moveTo(saved, input.bookId);
      return saved;
    });
  }

  private async moveTo(c: SealedContact, bookId: number): Promise<SealedContact> {
    const src = this.mirror(c.bookId);
    const e = src.entries.get(c.id);
    const res = await this.d.transport.move(c.id, bookId, c.etag).catch(err => this.conflict(err));
    src.entries.delete(c.id);
    const dst = this.mirror(bookId);
    if (e) dst.put({ ...e.row, id: res.id, name: res.name, etag: res.etag }, e.value);
    return { ...c, id: res.id, bookId, etag: res.etag };
  }

  remove(id: number): Promise<void> {
    return this.serial.run(async () => {
      const { m, e } = this.find(id);
      await this.d.transport.remove(id, e.row.etag).catch(err => this.conflict(err));
      m.entries.delete(id);
    });
  }

  /** photo: a data: URL (or base64) of a JPEG, PNG, WebP or GIF; null removes it. */
  setPhoto(id: number, photo: string | null): Promise<SealedContact> {
    return this.serial.run(async () => {
      const { m, e } = this.find(id);
      const cur = await this.card(id);
      const r = await davcore<{ data: string; summary: Summary }>(this.d.crypto, "buildVCard",
        photo ? { data: cur.text, photo } : { data: cur.text, removePhoto: true });
      return this.putCard(m.collectionId, { id, uid: e.row.uid, ifMatch: cur.etag }, r.data, r.summary);
    });
  }

  /** Merges 2 to 20 contacts into the first; the others are deleted. */
  merge(ids: number[]): Promise<SealedContact> {
    return this.serial.run(async () => {
      const uniq = [...new Set(ids)];
      if (uniq.length < 2 || uniq.length > 20) throw Object.assign(new Error("Choose 2 to 20 contacts to merge"), { status: 400, code: "invalid_ids" });
      const parts = [];
      for (const id of uniq) parts.push({ id, ...this.find(id), cur: await this.card(id) });
      const r = await davcore<{ data: string; summary: Summary }>(this.d.crypto, "mergeVCards", { cards: parts.map(p => p.cur.text) });
      const [keep, ...rest] = parts;
      const saved = await this.putCard(keep.m.collectionId, { id: keep.id, uid: keep.e.row.uid, ifMatch: keep.cur.etag }, r.data, r.summary);
      for (const p of rest) {
        await this.d.transport.remove(p.id, p.cur.etag).catch(err => this.conflict(err));
        p.m.entries.delete(p.id);
      }
      return saved;
    });
  }

  /**
   * Imports a .vcf file into an address book (as POST /api/contacts/import):
   * a card whose UID is in the book (or in another book) updates that
   * contact, one sharing an email address with a contact of the book takes
   * it over; the rest are new. Sealed in batches of 200.
   */
  importVcf(bookId: number | undefined, text: string, onProgress?: (p: LoadProgress) => void): Promise<ImportResult> {
    return this.serial.run(async () => {
      const target = this.defaultBook(bookId);
      const split = await davcore<{ cards: Array<{ uid: string; data: string; emails: Array<{ email: string }>; summary: Summary }>; skipped: number }>(
        this.d.crypto, "splitVCards", { data: text });
      const res: ImportResult = { created: 0, updated: 0, skipped: split.skipped };
      const plans = new Map<number, Array<{ body: Omit<PutBody, "data" | "summary" | "size">; data: string; summary: Summary }>>();
      const claimed = new Set<number>();
      const tm = this.mirror(target);
      for (const c of split.cards) {
        let book = target;
        let hit = tm.byUID(c.uid);
        if (!hit) {
          for (const m of this.mirrors.values()) {
            const other = m.collectionId === target ? undefined : m.byUID(c.uid);
            if (other) { hit = other; book = m.collectionId; break; }
          }
        }
        let data = c.data;
        let uid = c.uid;
        if (!hit) {
          const mails = new Set(c.emails.map(x => normEmail(x.email)).filter(Boolean));
          for (const e of tm.entries.values()) {
            if (claimed.has(e.row.id) || !e.value?.emails.some(x => mails.has(normEmail(x.value)))) continue;
            hit = e;
            uid = e.row.uid;
            data = withUID(c.data, uid);
            break;
          }
        }
        if (hit) claimed.add(hit.row.id);
        const body = hit
          ? { collectionId: book, id: hit.row.id, uid, component: "VCARD", ifMatch: "*" }
          : { collectionId: book, uid, component: "VCARD" };
        plans.set(book, [...(plans.get(book) ?? []), { body, data, summary: c.summary }]);
      }
      const total = split.cards.length;
      let done = 0;
      let full: unknown = null;
      for (const [book, list] of plans) {
        for (let i = 0; i < list.length; i += 200) {
          const chunk = list.slice(i, i + 200);
          if (full) { res.skipped += chunk.length; continue; }
          const bodies: PutBody[] = [];
          for (const p of chunk) bodies.push(await sealedBody(this.d.crypto, p.body, p.data, p.summary));
          const ans = await this.d.transport.batch(book, bodies, []);
          const m = this.mirror(book);
          ans.results.forEach((r, k) => {
            if (r.error || !r.id || !r.etag) {
              res.skipped++;
              if (r.error?.code === "contacts_limit") full = r.error;
              return;
            }
            if (r.created) res.created++;
            else res.updated++;
            m.put(rowOf(r as Parameters<typeof rowOf>[0], bodies[k]), summaryOf(chunk[k].summary));
          });
          done += chunk.length;
          onProgress?.({ done, total });
        }
      }
      for (const b of this.books) b.count = this.mirror(b.id).entries.size;
      if (full && res.created + res.updated === 0) {
        const e = full as { code: string; message: string };
        throw Object.assign(new Error(e.message), { status: 507, code: e.code });
      }
      return res;
    });
  }

  /** One .vcf of an address book (or of all): every card fetched with its data and decrypted here. */
  exportVcf(bookId?: number, onProgress?: (p: LoadProgress) => void): Promise<{ name: string; data: string; locked: number }> {
    return this.serial.run(async () => {
      const books = bookId ? this.books.filter(b => b.id === bookId) : this.books;
      const rows: SealedRow[] = [];
      for (const b of books) {
        let since = 0;
        for (;;) {
          const page = await this.d.transport.objects(b.id, since, true, 500);
          rows.push(...page.items);
          if (page.next == null) break;
          since = page.next;
        }
      }
      const sealed = rows.filter(r => r.sealed);
      const total = sealed.length;
      const texts = await decryptRows(this.d.crypto, sealed, r => r.data, MAX_OBJECT, done => onProgress?.({ done, total }));
      const byId = new Map(sealed.map((r, i) => [r.id, texts[i]]));
      const objects: string[] = [];
      let locked = 0;
      for (const r of rows) {
        const t = r.sealed ? byId.get(r.id) : r.data ? utf8Text(fromB64(r.data)) : null;
        if (t == null) locked++;
        else objects.push(t);
      }
      const { data } = await davcore<{ data: string }>(this.d.crypto, "joinVCards", { objects });
      const name = books.length === 1 ? fileName(books[0].displayName, "contacts", ".vcf") : "contacts.vcf";
      return { name, data, locked };
    });
  }

  // ---------------------------------------------------------------- address books

  createBook(displayName: string): Promise<SealedBook> {
    return this.serial.run(async () => {
      const encProps = await sealProps(this.d.crypto, { displayName: displayName.trim(), description: "" });
      const c = await this.d.transport.createCollection({ kind: "addressbook", encProps });
      const book: SealedBook = { id: c.id, name: c.name, displayName: displayName.trim(), description: "", count: 0, url: c.url, locked: false, sealed: true };
      this.books.push(book);
      return book;
    });
  }

  renameBook(id: number, displayName: string): Promise<void> {
    return this.serial.run(async () => {
      const b = this.books.find(x => x.id === id);
      const encProps = await sealProps(this.d.crypto, { displayName: displayName.trim(), description: b?.description ?? "" });
      await this.d.transport.patchCollection(id, { encProps });
      if (b) Object.assign(b, { displayName: displayName.trim(), sealed: true });
    });
  }

  deleteBook(id: number): Promise<void> {
    return this.serial.run(async () => {
      await this.d.transport.deleteCollection("addressbook", id);
      this.books = this.books.filter(b => b.id !== id);
      this.mirrors.delete(id);
    });
  }
}

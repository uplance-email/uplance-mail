// The shared core of sealed contacts and calendars in the browser
// (docs/E2EE.md, stage D, phase 2): the shapes of the sealed web API
// (internal/dav/sealed_api.go), a per-collection mirror kept in step by
// modseq, and the helpers both stores use. It knows nothing of HTTP, the
// worker or React: the transport and the crypto are handed in, so Node can
// run it against a fake server (scripts/dav-client-check.mjs). Decrypted
// data lives only in these objects, in memory; the stores drop them when
// the keyring goes away.

export type DavKind = "addressbook" | "calendar";

/** GET /api/dav/collections items. encProps: base64 OpenPGP of {displayName, description}; null for a plaintext collection. */
export type SealedCollectionDTO = {
  id: number;
  kind: DavKind;
  name: string;
  displayName: string;
  description: string;
  encProps: string | null;
  color: string;
  order: number;
  components: string[];
  syncSeq: number;
  count: number;
  url: string;
};

/**
 * The answer of GET /api/dav/collections. sealed (asked of the server, see
 * davmode.ts): this account's contacts and calendars take the sealed path.
 */
export type CollectionsAnswer = { items: SealedCollectionDTO[]; sealed?: boolean };

/** One member, as GET /api/dav/objects lists it. encSummary and data are base64. */
export type SealedRow = {
  id: number;
  name: string;
  uid: string;
  component: string;
  etag: string;
  size: number;
  storedSize: number;
  modseq: number;
  sealed: boolean;
  encSummary: string | null;
  data?: string;
  createdAt: string;
  updatedAt: string;
};

export type ObjectsPage = { collectionId: number; syncSeq: number; items: SealedRow[]; deleted: string[]; next: number | null };

/** PUT /api/dav/objects (and one item of a batch). data and summary: base64 OpenPGP. */
export type PutBody = {
  collectionId: number;
  id?: number;
  uid: string;
  component: string;
  data: string;
  summary?: string;
  size: number;
  ifMatch?: string;
};
export type PutResult = { id: number; collectionId: number; name: string; uid: string; etag: string; modseq: number; created: boolean };
export type DavApiError = { status?: number; code: string; message: string; fields?: Record<string, string> };
export type BatchAnswer = {
  results: Array<Partial<PutResult> & { error?: DavApiError }>;
  deleted: Array<{ id: number; error?: DavApiError }>;
};
export type MoveResult = { id: number; collectionId: number; name: string; etag: string };
export type CollectionBody = { kind?: DavKind; encProps?: string; color?: string; order?: number; components?: string[] };

/** The sealed web API. Errors carry the HTTP status and the API's code (ApiError in the browser). */
export interface DavTransport {
  collections(kind: DavKind): Promise<CollectionsAnswer>;
  objects(collectionId: number, since: number, data: boolean, limit?: number): Promise<ObjectsPage>;
  /** One object's stored bytes (an OpenPGP message when sealed) and its ETag. */
  objectData(id: number): Promise<{ bytes: Uint8Array; sealed: boolean; etag: string }>;
  put(body: PutBody): Promise<PutResult>;
  batch(collectionId: number, items: PutBody[], deletes: Array<{ id: number; ifMatch?: string }>): Promise<BatchAnswer>;
  remove(id: number, ifMatch: string): Promise<void>;
  move(id: number, collectionId: number, ifMatch: string): Promise<MoveResult>;
  createCollection(body: CollectionBody): Promise<SealedCollectionDTO>;
  patchCollection(id: number, body: CollectionBody): Promise<SealedCollectionDTO>;
  /** Deleting a collection sends no content: the old API does it (DELETE /api/contacts/books/{id}, /api/calendar/calendars/{id}). */
  deleteCollection(kind: DavKind, id: number): Promise<void>;
}

export type DavcoreAnswer =
  | { ok: true; result: unknown }
  | { ok: false; error: { code: string; message: string; fields?: Record<string, string> } };

/** OpenPGP with the tab's keys, and davcore (both in the worker in the browser). */
export interface DavCrypto {
  /** UTF-8 text of each message; null where the tab's keys do not open it (locked) or it is damaged. */
  decrypt(items: Uint8Array[], max: number, onProgress?: (done: number) => void): Promise<(string | null)[]>;
  /** Each text encrypted to the user's newest key (binary OpenPGP). */
  encrypt(texts: string[]): Promise<Uint8Array[]>;
  call(fn: string, input: unknown): Promise<DavcoreAnswer>;
}

export type DavDeps = { transport: DavTransport; crypto: DavCrypto };

/** A davcore answer with ok false. */
export class DavcoreError extends Error {
  readonly code: string;
  readonly fields: Record<string, string>;
  constructor(code: string, message: string, fields: Record<string, string> = {}) {
    super(message);
    this.name = "DavcoreError";
    this.code = code;
    this.fields = fields;
  }
}

/** Calls a davcore function; throws DavcoreError when it answers ok: false. */
export async function davcore<T>(c: DavCrypto, fn: string, input: unknown): Promise<T> {
  const a = await c.call(fn, input);
  if (!a.ok) throw new DavcoreError(a.error.code, a.error.message, a.error.fields);
  return a.result as T;
}

/** The entry changed elsewhere since it was read (409 changed, 412), or a UID collided (409 uid_conflict). */
export function isConflict(e: unknown): boolean {
  const s = (e as { status?: number } | null)?.status;
  return s === 409 || s === 412;
}

function isExpired(e: unknown): boolean {
  return (e as { status?: number } | null)?.status === 410;
}

// ---------------------------------------------------------------- bytes

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8");

export const utf8Bytes = (s: string): Uint8Array => enc.encode(s);
export const utf8Text = (b: Uint8Array): string => dec.decode(b);
export const utf8Len = (s: string): number => enc.encode(s).length;

export function toB64(data: Uint8Array): string {
  let s = "";
  for (let i = 0; i < data.length; i += 0x8000) s += String.fromCharCode(...data.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromB64(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/** Plaintext caps for decryption: a summary or collection props, and a whole object. */
export const MAX_SMALL = 1 << 20;
export const MAX_OBJECT = 16 << 20;

// ---------------------------------------------------------------- collections

/** A collection's name and description: decrypted from encProps, or as the server has them in plaintext. */
export type CollectionProps = { displayName: string; description: string; locked: boolean };

export async function openProps(c: DavCrypto, cols: SealedCollectionDTO[]): Promise<Map<number, CollectionProps>> {
  const out = new Map<number, CollectionProps>();
  const sealed = cols.filter(x => x.encProps);
  const texts = await c.decrypt(sealed.map(x => fromB64(x.encProps as string)), MAX_SMALL);
  sealed.forEach((x, i) => {
    try {
      const p = JSON.parse(texts[i] ?? "null") as { displayName?: unknown; description?: unknown } | null;
      if (!p) throw new Error("locked");
      out.set(x.id, { displayName: String(p.displayName ?? ""), description: String(p.description ?? ""), locked: false });
    } catch {
      out.set(x.id, { displayName: "", description: "", locked: true });
    }
  });
  for (const x of cols) if (!x.encProps) out.set(x.id, { displayName: x.displayName, description: x.description, locked: false });
  return out;
}

/** Seals a collection's {displayName, description} (encProps, base64). */
export async function sealProps(c: DavCrypto, p: { displayName: string; description: string }): Promise<string> {
  const [b] = await c.encrypt([JSON.stringify({ displayName: p.displayName, description: p.description })]);
  return toB64(b);
}

// ---------------------------------------------------------------- mirror

/**
 * One member as the tab knows it. value: the decoded content (a card's
 * summary, an event's iCalendar text); null when the tab's keys do not open
 * it (locked); undefined while not decoded (a plaintext card before it is
 * parsed).
 */
export type Entry<V> = { row: SealedRow; value: V | null | undefined };

/** The members of one collection, kept in step with the server by modseq. */
export class Mirror<V> {
  syncSeq = 0;
  readonly entries = new Map<number, Entry<V>>();
  readonly collectionId: number;
  constructor(collectionId: number) {
    this.collectionId = collectionId;
  }

  byName(name: string): Entry<V> | undefined {
    for (const e of this.entries.values()) if (e.row.name === name) return e;
    return undefined;
  }

  byUID(uid: string): Entry<V> | undefined {
    for (const e of this.entries.values()) if (e.row.uid === uid) return e;
    return undefined;
  }

  /** Records a write this tab made (the next sync brings the same ETag back and keeps the value). */
  put(row: SealedRow, value: V | null | undefined) {
    this.entries.set(row.id, { row: { ...row, data: undefined }, value });
  }

  /**
   * Pulls what changed since the last sync (everything the first time, or
   * again after 410 sync_expired) and applies it: deleted names go, changed
   * rows replace theirs and keep their decoded value when the ETag is the
   * same. Answers the entries that need decoding, with their rows (data
   * included when asked for).
   */
  async sync(t: DavTransport, withData: boolean): Promise<Array<{ entry: Entry<V>; row: SealedRow }>> {
    let since = this.syncSeq;
    let pulled: Awaited<ReturnType<typeof pull>>;
    try {
      pulled = await pull(t, this.collectionId, since, withData);
    } catch (e) {
      if (!isExpired(e) || since === 0) throw e;
      since = 0;
      pulled = await pull(t, this.collectionId, 0, withData);
    }
    if (since === 0) {
      // A full listing: what it does not name is gone.
      const seen = new Set(pulled.rows.map(r => r.id));
      for (const id of [...this.entries.keys()]) if (!seen.has(id)) this.entries.delete(id);
    }
    for (const name of pulled.deleted) {
      const e = this.byName(name);
      if (e) this.entries.delete(e.row.id);
    }
    const todo: Array<{ entry: Entry<V>; row: SealedRow }> = [];
    for (const row of pulled.rows) {
      const old = this.entries.get(row.id);
      const meta = { ...row, data: undefined };
      if (old && old.row.etag === row.etag && old.value !== undefined) {
        old.row = meta;
        continue;
      }
      const entry: Entry<V> = { row: meta, value: undefined };
      this.entries.set(row.id, entry);
      todo.push({ entry, row });
    }
    this.syncSeq = pulled.syncSeq;
    return todo;
  }
}

/** Every page of changes since `since`. */
export async function pull(t: DavTransport, collectionId: number, since: number, withData: boolean): Promise<{ rows: SealedRow[]; deleted: string[]; syncSeq: number }> {
  const rows: SealedRow[] = [];
  const deleted: string[] = [];
  let cursor = since;
  let syncSeq = since;
  for (let guard = 0; guard < 100_000; guard++) {
    const page = await t.objects(collectionId, cursor, withData);
    rows.push(...page.items);
    deleted.push(...page.deleted);
    syncSeq = page.syncSeq;
    if (page.next === null || page.next === undefined) break;
    cursor = page.next;
  }
  return { rows, deleted, syncSeq };
}

/**
 * Decrypts the sealed blobs of many rows in one worker job (pick names the
 * base64 blob of a row: its summary or its data), reporting progress.
 */
export async function decryptRows(c: DavCrypto, rows: SealedRow[], pick: (r: SealedRow) => string | null | undefined, max: number,
  onProgress?: (done: number) => void): Promise<(string | null)[]> {
  const blobs: Uint8Array[] = [];
  const at: number[] = [];
  rows.forEach((r, i) => {
    const b = pick(r);
    if (b) {
      blobs.push(fromB64(b));
      at.push(i);
    }
  });
  const texts = await c.decrypt(blobs, max, onProgress);
  const out: (string | null)[] = rows.map(() => null);
  at.forEach((i, k) => { out[i] = texts[k]; });
  return out;
}

/** The plaintext of one object: decrypted when sealed. null when the tab's keys do not open it. */
export async function readObject(d: DavDeps, id: number): Promise<{ text: string | null; etag: string; sealed: boolean }> {
  const { bytes, sealed, etag } = await d.transport.objectData(id);
  if (!sealed) return { text: utf8Text(bytes), etag, sealed };
  const [text] = await d.crypto.decrypt([bytes], MAX_OBJECT);
  return { text, etag, sealed };
}

/** Builds a sealed PUT body: the data (and a summary) encrypted, size the plaintext's length in bytes. */
export async function sealedBody(c: DavCrypto, base: Omit<PutBody, "data" | "summary" | "size">, data: string, summary?: unknown): Promise<PutBody> {
  const texts = summary === undefined ? [data] : [data, JSON.stringify(summary)];
  const [d, s] = await c.encrypt(texts);
  const body: PutBody = { ...base, data: toB64(d), size: utf8Len(data) };
  if (s) body.summary = toB64(s);
  return body;
}

/** The row a sealed write leaves, for the mirror (until the next sync brings the server's). */
export function rowOf(res: PutResult, body: PutBody, now = new Date().toISOString()): SealedRow {
  return {
    id: res.id, name: res.name, uid: res.uid, component: body.component, etag: res.etag, size: body.size, storedSize: 0,
    modseq: res.modseq, sealed: true, encSummary: null, createdAt: now, updatedAt: now,
  };
}

/** Runs tasks one after another (the stores serialize their loads and writes). */
export class Serial {
  private tail: Promise<unknown> = Promise.resolve();
  run<T>(fn: () => Promise<T>): Promise<T> {
    const p = this.tail.then(fn, fn);
    this.tail = p.catch(() => undefined);
    return p;
  }
}

/** A file name from a collection's or entry's name (davcore.ICSFileName). */
export function fileName(name: string, def: string, ext: string): string {
  let s = "";
  for (const ch of name.trim().toLowerCase()) {
    const cp = ch.codePointAt(0) ?? 0;
    if (ch === " " || ch === "-" || ch === "_") s += "-";
    else if (cp < 0x80 ? /[a-z0-9]/.test(ch) : cp !== 0xfffd) s += ch;
    if (s.length > 80) break;
  }
  s = s.replace(/^-+|-+$/g, "");
  return (s || def) + ext;
}

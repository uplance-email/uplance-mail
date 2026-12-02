// Where the Contacts page reads and writes: the old plaintext API
// (/api/contacts) for accounts without a key, or the sealed store
// (sealedStore.ts) when the account's contacts are sealed (davapi.ts
// sealedDavEnabled). Both answer in the page's types; nothing of a sealed
// contact goes to the server in plaintext.

import { createContext, useContext } from "react";
import { api, ApiError, query, withAccount, type Page } from "@/api";
import { browserDeps, sealedDavEnabled } from "@/crypto/davapi";
import { DavcoreError } from "@/crypto/davsync";
import { getKeyring, onKeyringChange } from "@/crypto/keys";
import { LockedError } from "@/crypto/pgp";
import { downloadUrl, saveFile } from "@/lib/download";
import { t } from "./i18n";
import { ChangedError, SealedContacts, type LoadProgress, type SealedContact } from "./sealedStore";
import { SuggestGate } from "./suggest";
import type { AddressBook, Contact, ContactInput, Duplicate, Group, ImportResult } from "./types";

export type ContactsBackend = {
  sealed: boolean;
  /** Brings the tab's copy up to date (sealed; the plain API has none). */
  refresh(): Promise<void>;
  books(): Promise<AddressBook[]>;
  groups(): Promise<Group[]>;
  duplicates(): Promise<Duplicate[]>;
  list(p: { q: string; bookId?: number; group?: string; cursor?: string; limit: number }): Promise<Page<Contact>>;
  /** The contact with every field (a sealed list shows a shortened summary of a large card). */
  details(c: Contact): Promise<Contact>;
  create(body: ContactInput): Promise<Contact>;
  update(c: Contact, body: ContactInput): Promise<Contact>;
  remove(c: Contact): Promise<void>;
  importVcf(bookId: number | undefined, data: string): Promise<ImportResult>;
  /** Saves a .vcf; answers how many locked contacts were left out. */
  exportVcf(bookId?: number): Promise<number>;
  merge(ids: number[]): Promise<Contact>;
  setPhoto(c: Contact, dataUrl: string): Promise<Contact>;
  removePhoto(c: Contact): Promise<Contact>;
  /** The photo to show: a URL of ours, or an object URL of the decrypted image. */
  photo(c: Contact): string | Promise<string | null>;
  createBook(name: string): Promise<AddressBook>;
  renameBook(b: AddressBook, name: string): Promise<void>;
  deleteBook(b: AddressBook): Promise<void>;
  /** Contacts the tab's keys do not open. */
  locked(): number;
  /** Decryption progress while loading; subscribe returns the unsubscribe function. */
  onProgress(fn: (p: LoadProgress | null) => void): () => void;
};

// ---------------------------------------------------------------- plain

export const plainContacts: ContactsBackend = {
  sealed: false,
  refresh: async () => {},
  books: () => api.get<{ items: AddressBook[] }>("/api/contacts/books").then(r => r.items),
  groups: () => api.get<{ items: Group[] }>("/api/contacts/groups").then(r => r.items),
  duplicates: () => api.get<{ items: Duplicate[] }>("/api/contacts/duplicates").then(r => r.items),
  list: p => api.get<Page<Contact>>("/api/contacts" + query({ q: p.q.trim(), bookId: p.bookId || undefined, group: p.group || undefined, cursor: p.cursor, limit: p.limit })),
  details: async c => c,
  create: body => api.post<Contact>("/api/contacts", body),
  update: (c, body) => api.put<Contact>(`/api/contacts/${c.id}`, body),
  remove: c => api.delete(`/api/contacts/${c.id}`),
  importVcf: (bookId, data) => api.post<ImportResult>("/api/contacts/import", { bookId: bookId || undefined, data }),
  exportVcf: async bookId => { downloadUrl(withAccount("/api/contacts/export" + query({ bookId: bookId || undefined }))); return 0; },
  merge: ids => api.post<Contact>("/api/contacts/merge", { ids }),
  setPhoto: (c, data) => api.put<Contact>(`/api/contacts/photo/${c.id}`, { data }),
  removePhoto: c => api.delete<Contact>(`/api/contacts/photo/${c.id}`),
  photo: c => withAccount(`/api/contacts/photo/${c.id}?v=${encodeURIComponent(c.updatedAt)}`),
  createBook: name => api.post<AddressBook>("/api/contacts/books", { displayName: name }),
  renameBook: (b, name) => api.patch(`/api/contacts/books/${b.id}`, { displayName: name }),
  deleteBook: b => api.delete(`/api/contacts/books/${b.id}`),
  locked: () => 0,
  onProgress: () => () => {},
};

// ---------------------------------------------------------------- sealed

let store = new SealedContacts(browserDeps);
let loading: Promise<void> | null = null;
let progress: LoadProgress | null = null;
const listeners = new Set<(p: LoadProgress | null) => void>();
const photos = new Map<string, Promise<string | null>>();

function setProgress(p: LoadProgress | null) {
  progress = p && p.done < p.total ? p : null;
  for (const fn of [...listeners]) fn(progress);
}

/** Drops everything decrypted when the keyring changes (signed out, locked, or more keys unlocked). */
onKeyringChange(() => {
  store = new SealedContacts(browserDeps);
  loading = null;
  for (const p of photos.values()) void p.then(u => { if (u) URL.revokeObjectURL(u); });
  photos.clear();
  setProgress(null);
});

/** Store errors in the API's shape, in the user's language where they are new. */
function asApi(e: unknown): unknown {
  if (e instanceof ApiError) return e;
  if (e instanceof LockedError) return new ApiError(423, "mailbox_locked", e.message);
  if (e instanceof ChangedError) return new ApiError(409, "dav_changed", t("sealed.changed"));
  if (e instanceof DavcoreError) return new ApiError(422, e.code === "invalid" ? "validation_failed" : e.code, e.message, e.fields);
  const s = e as { status?: number; code?: string; message?: string } | null;
  if (s?.status === 423) return new ApiError(423, "dav_locked", t("sealed.entryLocked"));
  if (s?.status === 413) return new ApiError(413, "dav_too_large", t("sealed.tooLarge"));
  if (s?.status && s.code) return new ApiError(s.status, s.code, s.message ?? "");
  return e;
}

async function wrap<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    throw asApi(e);
  }
}

function startLoad(plain: boolean): Promise<void> {
  const p = store.load({ plain, onProgress: setProgress }).finally(() => {
    if (loading === p) loading = null;
    setProgress(null);
  });
  loading = p;
  return p;
}

/** Loads the tab's copy once (later calls wait for the same load). */
async function ensure(): Promise<void> {
  if (!getKeyring()?.keys.length) throw new LockedError();
  while (!store.isLoaded) await (loading ?? startLoad(true));
}

function books(): AddressBook[] {
  return store.addressBooks().map(b => (b.locked ? { ...b, displayName: t("sealed.lockedBook") } : b));
}

export const sealedContacts: ContactsBackend = {
  sealed: true,
  refresh: () => wrap(async () => {
    if (!store.isLoaded) return ensure();
    await store.load({ onProgress: setProgress });
    setProgress(null);
  }),
  books: () => wrap(async () => { await ensure(); return books(); }),
  groups: () => wrap(async () => { await ensure(); return store.groups(); }),
  duplicates: () => wrap(async () => { await ensure(); return store.duplicates(); }),
  list: p => wrap(async () => {
    await ensure();
    const all = store.search({ q: p.q, bookId: p.bookId, group: p.group });
    const from = Number(p.cursor) || 0;
    const items = all.slice(from, from + p.limit);
    return { items, nextCursor: from + p.limit < all.length ? String(from + p.limit) : null };
  }),
  details: c => wrap(() => store.details(c.id)),
  create: body => wrap(() => store.create(body)),
  update: (c, body) => wrap(() => store.update(c.id, body)),
  remove: c => wrap(() => store.remove(c.id)),
  importVcf: (bookId, data) => wrap(async () => { await ensure(); return store.importVcf(bookId, data); }),
  exportVcf: bookId => wrap(async () => {
    await ensure();
    const r = await store.exportVcf(bookId, setProgress);
    setProgress(null);
    saveFile(r.name, r.data, "text/vcard;charset=utf-8");
    return r.locked;
  }),
  merge: ids => wrap(() => store.merge(ids)),
  setPhoto: (c, data) => wrap(() => store.setPhoto(c.id, data)),
  removePhoto: c => wrap(() => store.setPhoto(c.id, null)),
  photo: c => {
    if (!c.hasPhoto) return Promise.resolve(null);
    const key = `${c.id}:${(c as SealedContact).etag ?? c.updatedAt}`;
    let p = photos.get(key);
    if (!p) {
      p = store.photo(c.id).then(img => (img ? URL.createObjectURL(new Blob([img.bytes as BlobPart], { type: img.type })) : null), () => null);
      photos.set(key, p);
    }
    return p;
  },
  createBook: name => wrap(() => store.createBook(name)),
  renameBook: (b, name) => wrap(() => store.renameBook(b.id, name)),
  deleteBook: b => wrap(() => store.deleteBook(b.id)),
  locked: () => store.lockedCount(),
  onProgress: fn => {
    listeners.add(fn);
    fn(progress);
    return () => { listeners.delete(fn); };
  },
};

/** The backend for this account (asks the server once per tab). */
export async function contactsBackend(): Promise<ContactsBackend> {
  return (await sealedDavEnabled("addressbook")) ? sealedContacts : plainContacts;
}

const gate = new SuggestGate();

/**
 * Recipients from the decrypted contacts for the compose autocomplete (the
 * server's search still finds the plaintext ones). Empty when the contacts
 * are not sealed or the tab holds no key. The first call starts decrypting
 * the summaries (no davcore needed) and waits at most waitMs; pending says
 * they are still loading, and onSealedSuggestionsReady calls back when they
 * are there, so the input can ask again (suggest.ts).
 */
export async function sealedSuggestions(q: string, limit = 8, waitMs = 400): Promise<{ items: Array<{ name: string; email: string }>; pending: boolean }> {
  if (!getKeyring()?.keys.length || !(await sealedDavEnabled("addressbook").catch(() => false))) return { items: [], pending: false };
  return gate.suggest(store, () => loading ?? startLoad(false), q, limit, waitMs);
}

/** Calls fn when the sealed contacts' summaries have finished loading for the autocomplete. */
export const onSealedSuggestionsReady = (fn: () => void) => gate.onReady(fn);

export const ContactsBackendContext = createContext<ContactsBackend>(plainContacts);
export const useContactsBackend = () => useContext(ContactsBackendContext);

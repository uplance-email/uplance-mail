// Sealed mail in lists and search (docs/E2EE.md, stage B): the subjects and
// previews the browser decrypted (a cache for the tab, filled by the meta
// worker as rows appear), and the local search index built from them.
// End-to-end mail (stage C) has "..." as its sealed subject: those rows are
// opened in the background as well (a few at a time, once per message), for
// the protected subject and a preview. Everything here lives in memory only.

import { useEffect, useMemo, useSyncExternalStore } from "react";
import { getKeyring, onKeyringChange } from "@/crypto/keys";
import { decryptE2EEMeta, decryptMetas } from "@/crypto/mailworker";
import type { SealedMeta } from "@/crypto/pgp";
import { HIDDEN_SUBJECT, type OpenRefusal } from "@/crypto/pgpmime";
import { MetaIndex } from "@/crypto/search";
import { fetchStored, mailApi, type SearchParams } from "./api";
import type { Address, Message } from "./types";
import { findMailbox, mailboxKey } from "./util";

/** By message id; null: the tab's keys cannot open it. */
const metas = new Map<number, SealedMeta | null>();
const pending = new Set<number>();
let version = 0;
const listeners = new Set<() => void>();

function bump() {
  version++;
  for (const fn of [...listeners]) fn();
}

function subscribe(fn: () => void): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

onKeyringChange(() => {
  keyGen++;
  if (!getKeyring()) {
    // Signed out or locked: nothing decrypted stays in memory.
    metas.clear();
    pending.clear();
    e2e.clear();
    e2eRetry.clear();
    for (const w of e2eQueue.splice(0)) w.resolve();
    index.clear();
    indexBuild = null;
  } else {
    // A newly unlocked older generation may open what failed before.
    for (const [id, m] of metas) if (m === null) metas.delete(id);
    for (const [id, m] of e2e) if (typeof m === "string") e2e.delete(id);
    e2eRetry.clear();
  }
  bump();
});

/** True while the tab holds an unlocked keyring (re-renders on change). */
export function useHasKeyring(): boolean {
  return useSyncExternalStore(onKeyringChange, () => getKeyring() !== null);
}

/** The sealed meta of an end-to-end message: its subject is the outer "...". */
const isHidden = (meta: SealedMeta) => meta.subject.trim() === HIDDEN_SUBJECT;

/** The subject and preview to show: the sealed meta, or for end-to-end mail what its protected part says. */
function shownMeta(id: number): SealedMeta | null | undefined {
  const meta = metas.get(id);
  if (!meta || !isHidden(meta)) return meta;
  const opened = e2e.get(id);
  return typeof opened === "string" ? null : opened;
}

/** Why a "failed" row did not open: keys, or refused as insecure or too large (end-to-end mail). */
export function failReason(m: Message): OpenRefusal {
  const opened = e2e.get(m.id);
  return typeof opened === "string" ? opened : "keys";
}

/** The message with its decrypted subject and preview, once known. */
export function withMeta<T extends Message>(m: T): T {
  if (!m.sealed) return m;
  const meta = shownMeta(m.id);
  return meta ? { ...m, subject: meta.subject, preview: meta.preview, locked: false } : m;
}

/**
 * How a row's subject shows: plain (or decrypted), still decrypting, locked
 * (no keyring: "Encrypted – unlock") or not decryptable with the tab's keys.
 */
export type SealedState = "plain" | "pending" | "locked" | "failed";

export function sealedState(m: Message): SealedState {
  if (!m.sealed) return m.locked ? "locked" : "plain";
  const meta = shownMeta(m.id);
  if (meta) return "plain";
  if (meta === null) return "failed";
  return getKeyring() ? "pending" : "locked";
}

const BATCH = 40;

/** Decrypts the metas of these messages that are not known yet, in list order. */
export function requestMetas(items: Message[]): Promise<void> {
  if (!getKeyring()) return Promise.resolve();
  for (const m of items) {
    const meta = m.sealed ? metas.get(m.id) : undefined;
    if (meta && isHidden(meta) && !e2e.has(m.id)) void requestE2E(m);
  }
  const want = items.filter(m => m.sealed && m.encMeta && !metas.has(m.id) && !pending.has(m.id));
  if (!want.length) return Promise.resolve();
  for (const m of want) pending.add(m.id);
  const jobs: Promise<void>[] = [];
  for (let i = 0; i < want.length; i += BATCH) {
    const batch = want.slice(i, i + BATCH);
    jobs.push(decryptMetas(batch.map(m => ({ id: m.id, encMeta: m.encMeta! }))).then(res => {
      for (const m of batch) {
        pending.delete(m.id);
        const r = res.get(m.id);
        if (r === undefined) continue; // the keyring went away meanwhile
        metas.set(m.id, r);
        if (r && isHidden(r)) void requestE2E(m);
        else if (r && indexBuild) indexPut(m);
      }
      bump();
    }, () => {
      for (const m of batch) pending.delete(m.id);
    }));
  }
  return Promise.all(jobs).then(() => {});
}

// ── end-to-end rows ──────────────────────────────────────────────────────────

/** End-to-end messages opened at a time (each is fetched whole). */
const E2E_PARALLEL = 2;
/** A row whose fetch failed (network, server) is tried again after this long. */
const E2E_RETRY = 60_000;

/** By message id: the protected subject and preview, or why it was not opened. */
const e2e = new Map<number, SealedMeta | OpenRefusal>();
const e2eRetry = new Map<number, number>();
const e2eJobs = new Map<number, Promise<void>>();
const e2eQueue: { m: Message; resolve: () => void }[] = [];
let e2eRunning = 0;
/** Bumped on every keyring change: answers from before it are dropped. */
let keyGen = 0;

/** Opens an end-to-end row in the background (queued, a few at a time; once per message). */
function requestE2E(m: Message): Promise<void> {
  if (!getKeyring() || e2e.has(m.id) || Date.now() - (e2eRetry.get(m.id) ?? 0) < E2E_RETRY) return Promise.resolve();
  let job = e2eJobs.get(m.id);
  if (!job) {
    job = new Promise<void>(resolve => e2eQueue.push({ m, resolve }));
    e2eJobs.set(m.id, job);
    pumpE2E();
  }
  return job;
}

function pumpE2E() {
  while (e2eRunning < E2E_PARALLEL && e2eQueue.length) {
    const { m, resolve } = e2eQueue.shift()!;
    const gen = keyGen;
    e2eRunning++;
    fetchStored(m.id)
      .then(({ data, sealed }) => decryptE2EEMeta(m.id, data, sealed))
      .then(r => {
        if (gen !== keyGen) return;
        if (r === undefined) {
          e2eRetry.set(m.id, Date.now());
          return;
        }
        e2e.set(m.id, r);
        if (typeof r !== "string" && indexBuild) indexPut(m);
        bump();
      }, () => {
        if (gen === keyGen) e2eRetry.set(m.id, Date.now());
      })
      .finally(() => {
        e2eRunning--;
        e2eJobs.delete(m.id);
        resolve();
        pumpE2E();
      });
  }
}

/** The rows with decrypted subjects; decrypts what is missing in the background. */
export function useSealed<T extends Message>(items: T[] | null): T[] | null {
  const v = useSyncExternalStore(subscribe, () => version);
  useEffect(() => {
    if (items) void requestMetas(items);
  }, [items, v]);
  // v: the cache changed
  // eslint-disable-next-line react-hooks/exhaustive-deps
  return useMemo(() => items?.map(withMeta) ?? null, [items, v]);
}

/** Remembers a meta decrypted elsewhere (the reader parsed the whole message). */
export function rememberMeta(m: Message, meta: SealedMeta): void {
  if (!m.sealed) return;
  const known = metas.get(m.id);
  if (known && !isHidden(known)) return;
  // End-to-end: the reader opened the protected part.
  if (known) {
    if (typeof e2e.get(m.id) === "object") return;
    e2e.set(m.id, meta);
  } else metas.set(m.id, meta);
  if (indexBuild) indexPut(m);
  bump();
}

// ── local search ───────────────────────────────────────────────────────────

/** Bound of the index (messages listed per tab). */
const INDEX_MAX = 20000;
/** A full re-listing after changes, at most this often; new mail is added as it is decrypted. */
const REBUILD_AFTER = 5 * 60_000;

const index = new MetaIndex<Message>();
let indexBuild: Promise<void> | null = null;
let builtAt = 0;
let dirty = false;

const addrText = (list: Address[] | undefined) => (list ?? []).map(a => `${a.name ?? ""} ${a.email}`).join(" ");

function indexPut(m: Message) {
  const meta = shownMeta(m.id);
  if (!meta) return;
  index.put({ id: m.id, date: m.date, subject: meta.subject, preview: meta.preview, from: addrText(m.from), to: addrText(m.to) }, withMeta(m));
}

/** Mail was added, moved or deleted somewhere: the next search re-lists (rate limited). */
export function markIndexDirty(): void {
  dirty = true;
}

/** Lists every mailbox once and indexes the sealed messages' metas. */
function ensureIndex(): Promise<void> {
  if (!getKeyring()) return Promise.resolve();
  if (indexBuild && !(dirty && Date.now() - builtAt > REBUILD_AFTER)) return indexBuild;
  dirty = false;
  const build = (async () => {
    const boxes = await mailApi.mailboxes();
    const seen = new Set<number>();
    let total = 0;
    for (const mb of boxes) {
      let cursor: string | null = null;
      do {
        const p = await mailApi.list(mailboxKey(mb), cursor, 200);
        const sealed = p.items.filter(m => m.sealed);
        for (const m of p.items) seen.add(m.id);
        await requestMetas(sealed);
        // End-to-end rows: their protected subjects, before the search runs.
        await Promise.all(sealed.filter(m => { const meta = metas.get(m.id); return meta && isHidden(meta); }).map(requestE2E));
        for (const m of sealed) indexPut(m);
        cursor = p.nextCursor;
        total += p.items.length;
      } while (cursor && total < INDEX_MAX);
      if (total >= INDEX_MAX) break;
    }
    if (total < INDEX_MAX) index.retain(seen);
    builtAt = Date.now();
  })();
  indexBuild = build;
  build.catch(() => {
    if (indexBuild === build) indexBuild = null;
  });
  return build;
}

/** The filter a search's flags and folder ask for. */
async function searchFilter(p: SearchParams): Promise<((m: Message) => boolean) | null> {
  let mailboxId = 0;
  if (p.mailbox) {
    const mb = findMailbox(await mailApi.mailboxes(), p.mailbox);
    if (!mb) return null;
    mailboxId = mb.id;
  }
  return m => (!mailboxId || m.mailboxId === mailboxId) && (!p.attachment || m.hasAttachments) && (!p.unread || !m.seen) && (!p.flagged || m.flagged);
}

/** Sealed messages whose subject, preview, sender or recipients match (needs a keyring). */
export async function localSearch(p: SearchParams): Promise<Message[]> {
  if (!getKeyring()) return [];
  await ensureIndex();
  const filter = await searchFilter(p);
  if (!filter) return [];
  return index.search({ q: p.q, from: p.from, to: p.to, subject: p.subject }, filter);
}

/** The sealed messages a body search reads, newest first, without those already found. */
export async function bodySearchCandidates(p: SearchParams, found: Set<number>): Promise<Message[]> {
  if (!getKeyring()) return [];
  await ensureIndex();
  const filter = await searchFilter(p);
  if (!filter) return [];
  return index.newest(m => !found.has(m.id) && filter(m));
}

/** Server results plus local ones, newest first, without duplicates. */
export function mergeResults<T extends Message>(local: T[], server: T[]): T[] {
  const byId = new Map<number, T>();
  for (const m of server) byId.set(m.id, m);
  for (const m of local) if (!byId.has(m.id)) byId.set(m.id, m);
  return [...byId.values()].sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : b.id - a.id));
}

// Local search over sealed mail (docs/E2EE.md, stage B): an in-memory index
// of the decrypted subject and preview plus sender and recipients, built once
// per tab and kept current as new mail is decrypted; and an optional body
// search that decrypts messages newest first, within a budget, with progress.
// Nothing here is stored: the index dies with the tab.

/** What a message contributes to the index. */
export type IndexDoc = {
  id: number;
  /** Sort key: newest first. */
  date: string;
  subject: string;
  preview: string;
  from: string;
  /** To and Cc. */
  to: string;
};

/** Lowercase without diacritics, so "Café" and "cafe" match. */
export function fold(s: string): string {
  return s.normalize("NFKD").replace(/\p{M}+/gu, "").toLowerCase();
}

/** Search words: whitespace separated, quotes keep phrases together. */
export function terms(q: string): string[] {
  const out: string[] = [];
  for (const m of q.matchAll(/"([^"]*)"|(\S+)/g)) {
    const t = fold((m[1] ?? m[2] ?? "").trim());
    if (t) out.push(t);
  }
  return out;
}

type Entry<T> = { doc: IndexDoc; item: T; all: string; subject: string; from: string; to: string };

/** The fields a query can name (like the server's from:, to:, subject:). */
export type FieldQuery = { q?: string; from?: string; to?: string; subject?: string };

export class MetaIndex<T> {
  private entries = new Map<number, Entry<T>>();

  get size(): number {
    return this.entries.size;
  }

  has(id: number): boolean {
    return this.entries.has(id);
  }

  put(doc: IndexDoc, item: T): void {
    const subject = fold(doc.subject);
    const from = fold(doc.from);
    const to = fold(doc.to);
    this.entries.set(doc.id, { doc, item, subject, from, to, all: [subject, fold(doc.preview), from, to].join("\n") });
  }

  remove(id: number): void {
    this.entries.delete(id);
  }

  /** Keeps only the given ids (after a re-listing: moved and deleted mail goes). */
  retain(ids: Set<number>): void {
    for (const id of this.entries.keys()) if (!ids.has(id)) this.entries.delete(id);
  }

  clear(): void {
    this.entries.clear();
  }

  /** The items matching every word of every field, newest first. */
  search(fq: FieldQuery, filter?: (item: T) => boolean, limit = 500): T[] {
    const q = terms(fq.q ?? ""), from = terms(fq.from ?? ""), to = terms(fq.to ?? ""), subject = terms(fq.subject ?? "");
    if (!q.length && !from.length && !to.length && !subject.length) return [];
    const hits: Entry<T>[] = [];
    for (const e of this.entries.values()) {
      if (!q.every(t => e.all.includes(t))) continue;
      if (!from.every(t => e.from.includes(t))) continue;
      if (!to.every(t => e.to.includes(t))) continue;
      if (!subject.every(t => e.subject.includes(t))) continue;
      if (filter && !filter(e.item)) continue;
      hits.push(e);
    }
    hits.sort((a, b) => (a.doc.date < b.doc.date ? 1 : a.doc.date > b.doc.date ? -1 : b.doc.id - a.doc.id));
    return hits.slice(0, limit).map(e => e.item);
  }

  /** All items (filtered), newest first: the candidates of a body search. */
  newest(filter?: (item: T) => boolean): T[] {
    const all = [...this.entries.values()].filter(e => !filter || filter(e.item));
    all.sort((a, b) => (a.doc.date < b.doc.date ? 1 : a.doc.date > b.doc.date ? -1 : b.doc.id - a.doc.id));
    return all.map(e => e.item);
  }
}

/** Limits of one body search (like internal/store/sealedsearch.go). */
export const BODY_SEARCH_MAX_MESSAGES = 2000;
export const BODY_SEARCH_MAX_BYTES = 200 << 20;

export type BodyProgress = { done: number; total: number; hits: number };

/**
 * Searches message text: reads each candidate's text (read: fetch, decrypt,
 * parse), newest first, and reports matches as they come. Stops at the
 * budget or when signal aborts.
 */
export async function searchBodies<T>(
  candidates: T[],
  query: string,
  read: (item: T, signal: AbortSignal) => Promise<{ text: string; bytes: number }>,
  onHit: (item: T) => void,
  onProgress: (p: BodyProgress) => void,
  signal: AbortSignal,
): Promise<BodyProgress> {
  const words = terms(query);
  const list = candidates.slice(0, BODY_SEARCH_MAX_MESSAGES);
  const p: BodyProgress = { done: 0, total: list.length, hits: 0 };
  if (!words.length) return p;
  let bytes = 0;
  onProgress({ ...p });
  for (const item of list) {
    if (signal.aborted || bytes > BODY_SEARCH_MAX_BYTES) break;
    try {
      const r = await read(item, signal);
      bytes += r.bytes;
      const text = fold(r.text);
      if (words.every(w => text.includes(w))) {
        p.hits++;
        onHit(item);
      }
    } catch (e) {
      if (signal.aborted || (e instanceof Error && e.name === "LockedError")) break;
    }
    p.done++;
    onProgress({ ...p });
  }
  return p;
}

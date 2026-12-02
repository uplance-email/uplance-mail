import { useCallback, useEffect, useRef, useState } from "react";
import { errorMessage, useServerEvents, type Page } from "@/api";
import { getKeyring } from "@/crypto/keys";
import { mailApi, PAGE_SIZE, type SearchParams } from "./api";
import { localSearch, mergeResults } from "./sealed";
import type { ListItem, Mailbox, ScheduledItem } from "./types";

/** The user's mailboxes with counts. reload() is cheap; call it on any mail event. */
export function useMailboxes() {
  const [list, setList] = useState<Mailbox[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(async (signal?: AbortSignal) => {
    try {
      setList(await mailApi.mailboxes(signal));
      setError(null);
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") return;
      setError(errorMessage(e));
    }
  }, []);
  useEffect(() => {
    const ctl = new AbortController();
    void reload(ctl.signal);
    return () => ctl.abort();
  }, [reload]);
  return { list, error, reload };
}

/**
 * What the message list shows: a mailbox (by message, or by conversation),
 * search results, or nothing (a virtual folder such as Scheduled, which
 * lists itself: no request goes out).
 */
export type ListSource = { kind: "mailbox"; mailbox: string; threads?: boolean } | { kind: "search"; params: SearchParams } | { kind: "none" };

async function fetchPage(src: ListSource, cursor: string | null, limit: number, signal?: AbortSignal): Promise<Page<ListItem>> {
  if (src.kind === "none") return { items: [], nextCursor: null };
  if (src.kind === "search") {
    const server = mailApi.search(src.params, cursor, limit, signal);
    if (cursor !== null || !getKeyring()) return server;
    // Sealed mail: the server matches sender and recipients only; subjects
    // and previews are searched in the tab's local index.
    const [page, local] = await Promise.all([server, localSearch(src.params).catch(() => [])]);
    return { ...page, items: mergeResults<ListItem>(local, page.items) };
  }
  return src.threads ? mailApi.threads(src.mailbox, cursor, limit, signal) : mailApi.list(src.mailbox, cursor, limit, signal);
}

/**
 * A cursor-paged message list. refresh() re-reads everything loaded so far
 * (up to 200 rows) in one request, for live updates; patch/drop update rows
 * locally right after an action.
 */
export function useMessageList(src: ListSource, key: string) {
  const [items, setItems] = useState<ListItem[] | null>(null);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const srcRef = useRef(src);
  srcRef.current = src;
  const gen = useRef(0);
  // Bumped by every refresh and "more": an older refresh that answers late
  // does not overwrite what a newer one (or an appended page) brought.
  const refreshSeq = useRef(0);
  const countRef = useRef(0);
  countRef.current = items?.length ?? 0;

  useEffect(() => {
    const my = ++gen.current;
    const ctl = new AbortController();
    setItems(null);
    setCursor(null);
    setError(null);
    setLoading(true);
    fetchPage(srcRef.current, null, PAGE_SIZE, ctl.signal)
      .then(p => {
        if (gen.current !== my) return;
        setItems(p.items);
        setCursor(p.nextCursor);
      })
      .catch(e => {
        if (gen.current !== my || (e instanceof DOMException && e.name === "AbortError")) return;
        setError(errorMessage(e));
      })
      .finally(() => { if (gen.current === my) setLoading(false); });
    return () => ctl.abort();
  }, [key]);

  const loadMore = useCallback(async () => {
    if (!cursor || loading) return;
    const my = gen.current;
    refreshSeq.current++;
    setLoading(true);
    try {
      const p = await fetchPage(srcRef.current, cursor, PAGE_SIZE);
      if (gen.current !== my) return;
      setItems(xs => {
        const seen = new Set((xs ?? []).map(m => m.id));
        return [...(xs ?? []), ...p.items.filter(m => !seen.has(m.id))];
      });
      setCursor(p.nextCursor);
    } catch (e) {
      if (gen.current === my) setError(errorMessage(e));
    } finally {
      if (gen.current === my) setLoading(false);
    }
  }, [cursor, loading]);

  const refresh = useCallback(async () => {
    const my = gen.current;
    const seq = ++refreshSeq.current;
    try {
      const p = await fetchPage(srcRef.current, null, Math.min(200, Math.max(PAGE_SIZE, countRef.current)));
      if (gen.current !== my || refreshSeq.current !== seq) return;
      setItems(p.items);
      setCursor(p.nextCursor);
      setError(null);
    } catch {
      // Keep what we show; the next event or action tries again.
    }
  }, []);

  const patch = useCallback((ids: number[], change: Partial<ListItem>) => {
    const set = new Set(ids);
    setItems(xs => xs?.map(m => (set.has(m.id) ? { ...m, ...change } : m)) ?? xs);
  }, []);

  const drop = useCallback((ids: number[]) => {
    const set = new Set(ids);
    setItems(xs => xs?.filter(m => !set.has(m.id)) ?? xs);
  }, []);

  /** Adds rows found elsewhere (the body search), newest first. */
  const add = useCallback((more: ListItem[]) => {
    setItems(xs => mergeResults(more, xs ?? []));
  }, []);

  return { items, loading, error, hasMore: cursor !== null, loadMore, refresh, patch, drop, add };
}

export type MessageList = ReturnType<typeof useMessageList>;

/** Calls fn at most once per wait ms (trailing). */
export function useDebounced(fn: () => void, wait: number): () => void {
  const ref = useRef(fn);
  ref.current = fn;
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => { if (timer.current) clearTimeout(timer.current); }, []);
  return useCallback(() => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      timer.current = null;
      ref.current();
    }, wait);
  }, [wait]);
}

/** Parses "from:bob subject:report has:attachment is:unread rest" into search params. */
export function parseSearch(text: string, extra: Partial<SearchParams> = {}): SearchParams {
  const p: SearchParams = { ...extra };
  const free: string[] = [];
  const re = /(\w+):("([^"]*)"|\S+)|("([^"]*)"|\S+)/g;
  for (const m of text.matchAll(re)) {
    if (m[1]) {
      const key = m[1].toLowerCase();
      const val = m[3] ?? m[2];
      if (key === "from" || key === "to" || key === "subject") p[key] = [p[key], val].filter(Boolean).join(" ");
      else if (key === "has" && /^attach/i.test(val)) p.attachment = true;
      else if (key === "is" && val === "unread") p.unread = true;
      else if (key === "is" && (val === "starred" || val === "flagged")) p.flagged = true;
      else if (key === "in") p.mailbox = val.toLowerCase();
      else free.push(m[0]);
    } else {
      free.push(m[5] ?? m[4]);
    }
  }
  p.q = free.join(" ");
  return p;
}

/** Fired on window after something was scheduled, moved or cancelled. */
export const SCHEDULED_CHANGED = "mc:scheduled";

export function scheduledChanged(): void {
  window.dispatchEvent(new Event(SCHEDULED_CHANGED));
}

/**
 * The user's scheduled messages (GET /api/send/scheduled), kept fresh on
 * the outbox events and after changes made in this tab. null while loading.
 */
export function useScheduled() {
  const [items, setItems] = useState<ScheduledItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(async (signal?: AbortSignal) => {
    try {
      setItems(await mailApi.scheduled(signal));
      setError(null);
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") return;
      setError(errorMessage(e));
    }
  }, []);
  useEffect(() => {
    const ctl = new AbortController();
    void reload(ctl.signal);
    const again = () => void reload();
    window.addEventListener(SCHEDULED_CHANGED, again);
    return () => { ctl.abort(); window.removeEventListener(SCHEDULED_CHANGED, again); };
  }, [reload]);
  useServerEvents(() => void reload(), OUTBOX_EVENTS);
  return { items, error, reload };
}

const OUTBOX_EVENTS = ["webmail.sent", "webmail.sendFailed"];

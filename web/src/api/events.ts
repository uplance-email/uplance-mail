// Server push: one Server-Sent Events connection per tab (GET /api/events),
// shared by every component that listens.
//
//   useServerEvents(ev => { if (ev.mailboxId === id) reload(); }, ["message.added", "message.expunged"]);
//
// Events are notifications, not data: on an event, re-fetch what you show.
// "resync" means events were lost (or the connection was re-established):
// reload everything you display.

import { useEffect, useRef } from "react";
import { DesktopEventSource } from "@/desktop/events";
import { withAccount } from "./account";
import { signedOut } from "./client";

/** Event types published by the core. Feature modules add their own as "<module>.<what>". */
export type CoreEventType =
  | "message.added"
  | "message.updated"
  | "message.expunged"
  | "mailbox.created"
  | "mailbox.renamed"
  | "mailbox.deleted";

/** One change notification (internal/events.Event). */
export type ServerEvent = {
  /** A CoreEventType, a module's own type, or the synthetic "resync". */
  type: string;
  mailboxId?: number;
  messageId?: number;
  uid?: number;
  modseq?: number;
  threadId?: number;
  /** Payload of module-defined events. */
  data?: unknown;
};

type Listener = { types: ReadonlySet<string> | null; fn: (ev: ServerEvent) => void };

const listeners = new Set<Listener>();
const namedTypes = new Set<string>();
let source: EventSource | null = null;
let retryTimer: ReturnType<typeof setTimeout> | null = null;
let retryDelay = 1000;
let everConnected = false;
/** The stream was closed when the page went into the back/forward cache (see below). */
let pausedForCache = false;
/** Removes the "come back when visible" listener of a replaced stream (see "replaced"). */
let stopResumeWait: (() => void) | null = null;

function dispatch(ev: ServerEvent): void {
  for (const l of [...listeners]) {
    if (l.types === null || l.types.has(ev.type) || ev.type === "resync") l.fn(ev);
  }
}

function onNamed(e: MessageEvent<string>): void {
  try {
    dispatch({ ...(JSON.parse(e.data) as object), type: e.type });
  } catch {
    dispatch({ type: e.type });
  }
}

/** EventSource only delivers named events to listeners registered for that name. */
function listenFor(type: string): void {
  if (namedTypes.has(type)) return;
  namedTypes.add(type);
  source?.addEventListener(type, onNamed as EventListener);
}

const CORE_TYPES: CoreEventType[] = ["message.added", "message.updated", "message.expunged", "mailbox.created", "mailbox.renamed", "mailbox.deleted"];

function connect(): void {
  if (source || listeners.size === 0) return;
  // The desktop app's pages come from a custom scheme that cannot stream: its
  // Rust side holds the stream and hands each event over (desktop/events.ts).
  const es = import.meta.env.VITE_DESKTOP === "1"
    ? (new DesktopEventSource() as unknown as EventSource)
    : new EventSource(withAccount("/api/events"), { withCredentials: true });
  source = es;
  for (const t of namedTypes) es.addEventListener(t, onNamed as EventListener);
  es.addEventListener("ready", () => {
    retryDelay = 1000;
    // Anything may have changed while we were not connected.
    if (everConnected) dispatch({ type: "resync" });
    everConnected = true;
  });
  es.addEventListener("resync", () => dispatch({ type: "resync" }));
  // The session ended (signed out elsewhere, revoked, expired): the whole app
  // signs out, like on a 401, and the other tabs follow (client.ts signedOut).
  es.addEventListener("unauthorized", () => {
    disconnect();
    signedOut("unauthorized");
  });
  es.addEventListener("replaced", () => {
    // A newer stream of this session took our place (many open tabs). Come
    // back when this tab is in front again, or after a minute, so tabs do not
    // keep pushing each other out; "ready" then triggers a resync.
    disconnect();
    if (listeners.size === 0) return;
    const resume = () => {
      stopResumeWait?.();
      if (retryTimer) clearTimeout(retryTimer);
      retryTimer = null;
      connect();
    };
    const onVisible = () => {
      if (document.visibilityState === "visible") resume();
    };
    document.addEventListener("visibilitychange", onVisible);
    stopResumeWait = () => {
      document.removeEventListener("visibilitychange", onVisible);
      stopResumeWait = null;
    };
    retryTimer = setTimeout(resume, 60_000);
  });
  es.onerror = () => {
    // The browser would retry by itself, but not after an HTTP error (401
    // when signed out); take over with a capped backoff.
    es.close();
    if (source === es) source = null;
    if (listeners.size === 0 || retryTimer) return;
    retryTimer = setTimeout(() => {
      retryTimer = null;
      connect();
    }, retryDelay);
    retryDelay = Math.min(retryDelay * 2, 30000);
  };
}

function disconnect(): void {
  stopResumeWait?.();
  if (retryTimer) clearTimeout(retryTimer);
  retryTimer = null;
  source?.close();
  source = null;
}

/**
 * Subscribes to server events until the returned function is called.
 * types: only these (plus "resync"); omit for every core event.
 * The connection opens with the first subscriber and closes with the last.
 */
export function subscribeEvents(fn: (ev: ServerEvent) => void, types?: readonly string[]): () => void {
  for (const t of types ?? CORE_TYPES) listenFor(t);
  const l: Listener = { types: types ? new Set(types) : null, fn };
  listeners.add(l);
  connect();
  return () => {
    listeners.delete(l);
    if (listeners.size === 0) {
      disconnect();
      everConnected = false;
    }
  };
}

/** Closes the stream (on sign-out). It reopens when a component subscribes while signed in. */
export function closeEvents(): void {
  disconnect();
  pausedForCache = false;
  everConnected = false;
}

// The back/forward cache keeps a page that is left alive, its stream with
// it: a few such pages used up the browser's six connections to this host
// and the app hung. Leaving a page closes the stream; coming back to it from
// the cache opens it again ("ready" then triggers a resync).
if (typeof window !== "undefined") {
  window.addEventListener("pagehide", () => {
    if (!source && !retryTimer) return;
    pausedForCache = true;
    disconnect();
  });
  window.addEventListener("pageshow", (e: PageTransitionEvent) => {
    if (!e.persisted || !pausedForCache) return;
    pausedForCache = false;
    retryDelay = 1000;
    connect();
  });
}

/** Reopens the stream for existing subscribers (after sign-in). */
export function reopenEvents(): void {
  disconnect();
  retryDelay = 1000;
  connect();
}

/** React hook around subscribeEvents. The handler may change between renders; types should be stable. */
export function useServerEvents(handler: (ev: ServerEvent) => void, types?: readonly string[]): void {
  const ref = useRef(handler);
  ref.current = handler;
  const key = types ? types.join(",") : "";
  useEffect(() => {
    return subscribeEvents(ev => ref.current(ev), key ? key.split(",") : undefined);
  }, [key]);
}

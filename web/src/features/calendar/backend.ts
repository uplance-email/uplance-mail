// Where the Calendar page reads and writes: the old plaintext API
// (/api/calendar) for accounts without a key, or the sealed store
// (sealedEvents.ts) when the account's calendars are sealed (davapi.ts
// sealedDavEnabled). Both answer in the page's types; nothing of a sealed
// event goes to the server in plaintext.

import { createContext, useContext } from "react";
import { api, ApiError, query, withAccount } from "@/api";
import { browserDeps, sealedDavEnabled } from "@/crypto/davapi";
import { DavcoreError } from "@/crypto/davsync";
import { getKeyring, onKeyringChange } from "@/crypto/keys";
import { LockedError } from "@/crypto/pgp";
import { downloadUrl, saveFile } from "@/lib/download";
import { t } from "./i18n";
import { ChangedError, SealedCalendars, type LoadProgress } from "./sealedEvents";
import type { CalendarInfo, EventInput, EventsResponse, ImportResult, Occurrence } from "./types";

export type CalendarBackend = {
  sealed: boolean;
  /** Brings the tab's copy up to date (sealed; the plain API has none). */
  refresh(): Promise<void>;
  calendars(): Promise<CalendarInfo[]>;
  events(start: string, end: string, tz: string): Promise<EventsResponse>;
  /** uid: the new event's UID (a booking's, so its cancellation finds it); 409 uid_conflict when taken. */
  createEvent(input: EventInput, uid?: string): Promise<void>;
  updateEvent(occ: Occurrence, input: EventInput): Promise<void>;
  deleteEvent(occ: Occurrence, scope: "this" | "all", tz: string): Promise<void>;
  createCalendar(displayName: string, color: string): Promise<void>;
  /** displayName undefined keeps the name. */
  updateCalendar(cal: CalendarInfo, p: { displayName?: string; color: string }): Promise<void>;
  deleteCalendar(cal: CalendarInfo): Promise<void>;
  importIcs(calendarId: number, data: string): Promise<ImportResult>;
  /** Saves the calendar as .ics; answers how many locked events were left out. */
  exportCalendar(cal: CalendarInfo): Promise<number>;
  exportEvent(occ: Occurrence): Promise<void>;
  /** Events the tab's keys do not open. */
  locked(): number;
  onProgress(fn: (p: LoadProgress | null) => void): () => void;
};

// ---------------------------------------------------------------- plain

export const plainCalendar = (): CalendarBackend => ({
  sealed: false,
  refresh: async () => {},
  calendars: () => api.get<{ items: CalendarInfo[] }>("/api/calendar/calendars").then(r => r.items),
  events: (start, end, tz) => api.get<EventsResponse>("/api/calendar/events" + query({ start, end, tz })),
  createEvent: (input, uid) => api.post("/api/calendar/events", uid ? { ...input, uid } : input),
  updateEvent: (occ, input) => api.put(`/api/calendar/events/${occ.id}`, { ...input, etag: occ.etag }),
  deleteEvent: (occ, scope, tz) => api.delete(`/api/calendar/events/${occ.id}` + (scope === "this" ? query({ scope, recurrenceId: occ.recurrenceId, tz }) : "")),
  createCalendar: (displayName, color) => api.post("/api/calendar/calendars", { displayName, color }),
  updateCalendar: (cal, p) => api.patch(`/api/calendar/calendars/${cal.id}`, { displayName: p.displayName ?? cal.displayName, color: p.color }),
  deleteCalendar: cal => api.delete(`/api/calendar/calendars/${cal.id}`),
  importIcs: (calendarId, data) => api.post<ImportResult>("/api/calendar/import", { calendarId, data }),
  exportCalendar: async cal => { downloadUrl(withAccount(`/api/calendar/calendars/${cal.id}/export`)); return 0; },
  exportEvent: async occ => { downloadUrl(withAccount(`/api/calendar/events/${occ.id}/export`)); },
  locked: () => 0,
  onProgress: () => () => {},
});

// ---------------------------------------------------------------- sealed

let store = new SealedCalendars(browserDeps);
let loading: Promise<void> | null = null;
let progress: LoadProgress | null = null;
const listeners = new Set<(p: LoadProgress | null) => void>();

function setProgress(p: LoadProgress | null) {
  progress = p && p.done < p.total ? p : null;
  for (const fn of [...listeners]) fn(progress);
}

/** Drops everything decrypted when the keyring changes (signed out, locked, or more keys unlocked). */
onKeyringChange(() => {
  store = new SealedCalendars(browserDeps);
  loading = null;
  setProgress(null);
});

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

async function ensure(): Promise<void> {
  if (!getKeyring()?.keys.length) throw new LockedError();
  while (!store.isLoaded) {
    if (!loading) {
      const p = store.load(setProgress).finally(() => {
        if (loading === p) loading = null;
        setProgress(null);
      });
      loading = p;
    }
    await loading;
  }
}

/** The signed-in address (an event organised by someone else is an invitation); set by the page. */
let me = "";
export function setCalendarUser(email: string) { me = email; }

export const sealedCalendar: CalendarBackend = {
  sealed: true,
  refresh: () => wrap(async () => {
    if (!store.isLoaded) return ensure();
    await store.load(setProgress);
    setProgress(null);
  }),
  calendars: () => wrap(async () => {
    await ensure();
    return store.calendars().map(c => (c.locked ? { ...c, displayName: t("sealed.lockedCal") } : c));
  }),
  events: (start, end, tz) => wrap(async () => { await ensure(); return store.events(start, end, tz, me); }),
  createEvent: (input, uid) => wrap(async () => { await store.createEvent(input, uid); }),
  updateEvent: (occ, input) => wrap(async () => { await store.updateEvent(occ, { ...input, etag: occ.etag }, me); }),
  deleteEvent: (occ, scope, tz) => wrap(() => store.deleteEvent(occ, scope, tz)),
  createCalendar: (displayName, color) => wrap(async () => { await store.createCalendar(displayName, color); }),
  updateCalendar: (cal, p) => wrap(() => store.updateCalendar(cal.id, p)),
  deleteCalendar: cal => wrap(() => store.deleteCalendar(cal.id)),
  importIcs: (calendarId, data) => wrap(async () => { await ensure(); return store.importIcs(calendarId, data); }),
  exportCalendar: cal => wrap(async () => {
    await ensure();
    const r = await store.exportCalendar(cal.id);
    saveFile(r.name, r.data, "text/calendar;charset=utf-8");
    return r.locked;
  }),
  exportEvent: occ => wrap(async () => {
    const r = store.exportEvent(occ.calendarId, occ.id, occ.title);
    saveFile(r.name, r.data, "text/calendar;charset=utf-8");
  }),
  locked: () => store.lockedCount(),
  onProgress: fn => {
    listeners.add(fn);
    fn(progress);
    return () => { listeners.delete(fn); };
  },
};

/** The backend for this account (asks the server once per tab). */
export async function calendarBackend(): Promise<CalendarBackend> {
  return (await sealedDavEnabled("calendar")) ? sealedCalendar : plainCalendar();
}

export const CalendarBackendContext = createContext<CalendarBackend>(plainCalendar());
export const useCalendarBackend = () => useContext(CalendarBackendContext);

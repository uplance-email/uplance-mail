// Bookings in the owner's browser: opening the sealed visitor details,
// putting a booking into the owner's calendar (POST .../added) and taking a
// cancelled one out again (POST .../removed). The calendar event carries the
// booking's UID (BookingDTO.uid), so the .ics cancellation and the removal
// here find it, and adding twice never makes a second event.

import { api, ApiError, isApiError } from "@/api";
import { decryptBytes, fromBase64 } from "@/crypto/pgp";
import { calendarBackend, type CalendarBackend } from "@/features/calendar/backend";
import type { Occurrence } from "@/features/calendar/types";
import { scheduleFreeBusySync } from "./freebusy";
import { localZone, wallTime } from "./time";
import type { BookingDTO, Details, PageList } from "./types";

const DAY = 86_400_000;

/** Opens a booking's sealed details. ask: ask to unlock when the tab has no key. */
export async function openDetails(b: BookingDTO, ask = false): Promise<Details> {
  const plain = await decryptBytes(fromBase64(b.details), ask);
  const d = JSON.parse(new TextDecoder().decode(plain)) as Partial<Details>;
  return { name: String(d.name ?? ""), email: String(d.email ?? ""), note: String(d.note ?? "") };
}

/** The calendar event with the booking's UID around its time (a day either side, in case it was moved a little), or null. */
async function findEvent(backend: CalendarBackend, b: BookingDTO): Promise<Occurrence | null> {
  if (!b.uid) return null;
  const from = new Date(Date.parse(b.start) - DAY).toISOString();
  const to = new Date(Date.parse(b.end) + DAY).toISOString();
  const r = await backend.events(from, to, localZone());
  return r.items.find(o => o.uid === b.uid) ?? null;
}

/**
 * Creates calendar events for the bookings (in the first of the page's
 * calendars that still exists, else the first calendar) with the booking's
 * UID, and marks them added. An event with that UID already there counts as
 * added. Answers how many went in; stops at the first failure.
 */
export async function addToCalendar(items: BookingDTO[]): Promise<number> {
  if (items.length === 0) return 0;
  const backend = await calendarBackend();
  const cals = await backend.calendars();
  if (cals.length === 0) throw new ApiError(409, "no_calendar", "");
  const pages = (await api.get<PageList>("/api/booking/pages")).items;
  let n = 0;
  for (const b of items) {
    if (!(await findEvent(backend, b))) {
      const d = await openDetails(b, true);
      const ids = pages.find(p => p.id === b.pageId)?.calendarIds ?? [];
      const calendarId = ids.find(id => cals.some(c => c.id === id)) ?? cals[0].id;
      try {
        await backend.createEvent({
          calendarId,
          title: d.name ? `${b.pageTitle}: ${d.name}` : b.pageTitle,
          location: b.location,
          notes: [d.email, d.note].filter(Boolean).join("\n\n"),
          allDay: false,
          start: wallTime(b.start, b.timeZone),
          end: wallTime(b.end, b.timeZone),
          tz: b.timeZone,
        }, b.uid || undefined);
      } catch (e) {
        // Already in the calendar (another tab, a phone): that is what we wanted.
        const taken = isApiError(e, "uid_conflict") || (isApiError(e, "dav_changed") && !!(await findEvent(backend, b)));
        if (!taken) throw e;
      }
    }
    await api.post(`/api/booking/bookings/${b.id}/added`);
    n++;
  }
  scheduleFreeBusySync();
  return n;
}

/**
 * Adds the bookings the server still lists as not in the calendar. Reads the
 * list again first: a prompt shown earlier may be stale (a booking added from
 * its row or in another tab since).
 */
export async function addPendingToCalendar(): Promise<number> {
  const r = await api.get<{ items: BookingDTO[] }>("/api/booking/bookings?pending=1");
  return addToCalendar(Array.isArray(r?.items) ? r.items : []);
}

/**
 * Takes cancelled bookings out of the calendar (the event with the booking's
 * UID, whole series) and marks them removed; one that is gone already is
 * marked too. Answers how many were handled; stops at the first failure.
 */
export async function removeFromCalendar(items: BookingDTO[]): Promise<number> {
  if (items.length === 0) return 0;
  const backend = await calendarBackend();
  let n = 0;
  for (const b of items) {
    const occ = await findEvent(backend, b);
    if (occ) {
      try {
        await backend.deleteEvent(occ, "all", localZone());
      } catch (e) {
        if (!(isApiError(e) && e.status === 404)) throw e;
      }
    }
    await api.post(`/api/booking/bookings/${b.id}/removed`);
    n++;
  }
  scheduleFreeBusySync();
  return n;
}

/** Removes what the server lists as cancelled but still in the calendar (?removable=1). */
export async function removeCancelledFromCalendar(): Promise<number> {
  const r = await api.get<{ items: BookingDTO[] }>("/api/booking/bookings?removable=1");
  return removeFromCalendar(Array.isArray(r?.items) ? r.items : []);
}

// The value is the user id: a tab that shows several accounts in turn
// (api/account.ts) hides the prompts only for the account that dismissed them.
const DISMISS_KEY = "booking.pendingDismissed";
let dismissedHere: number | null = null;

/** The calendar prompts (add / remove) were dismissed by this account in this tab's session. */
export function pendingDismissed(userId: number): boolean {
  try { return sessionStorage.getItem(DISMISS_KEY) === String(userId); } catch { return dismissedHere === userId; }
}

export function dismissPending(userId: number): void {
  dismissedHere = userId;
  try { sessionStorage.setItem(DISMISS_KEY, String(userId)); } catch { /* private mode */ }
}

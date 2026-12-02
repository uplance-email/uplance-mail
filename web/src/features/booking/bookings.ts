// Bookings in the owner's browser: opening the sealed visitor details and
// putting a booking into the owner's calendar (then POST .../added).

import { api, ApiError } from "@/api";
import { decryptBytes, fromBase64 } from "@/crypto/pgp";
import { calendarBackend } from "@/features/calendar/backend";
import { scheduleFreeBusySync } from "./freebusy";
import { wallTime } from "./time";
import type { BookingDTO, Details, PageList } from "./types";

/** Opens a booking's sealed details. ask: ask to unlock when the tab has no key. */
export async function openDetails(b: BookingDTO, ask = false): Promise<Details> {
  const plain = await decryptBytes(fromBase64(b.details), ask);
  const d = JSON.parse(new TextDecoder().decode(plain)) as Partial<Details>;
  return { name: String(d.name ?? ""), email: String(d.email ?? ""), note: String(d.note ?? "") };
}

/**
 * Creates calendar events for the bookings (in the first of the page's
 * calendars that still exists, else the first calendar) and marks them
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
    const d = await openDetails(b, true);
    const ids = pages.find(p => p.id === b.pageId)?.calendarIds ?? [];
    const calendarId = ids.find(id => cals.some(c => c.id === id)) ?? cals[0].id;
    await backend.createEvent({
      calendarId,
      title: d.name ? `${b.pageTitle}: ${d.name}` : b.pageTitle,
      location: b.location,
      notes: [d.email, d.note].filter(Boolean).join("\n\n"),
      allDay: false,
      start: wallTime(b.start, b.timeZone),
      end: wallTime(b.end, b.timeZone),
      tz: b.timeZone,
    });
    await api.post(`/api/booking/bookings/${b.id}/added`);
    n++;
  }
  scheduleFreeBusySync();
  return n;
}

/**
 * Adds the bookings the server still lists as not in the calendar. Reads the
 * list again first: a prompt shown earlier may be stale (a booking added from
 * its row or in another tab since), and adding that one again would make a
 * second event.
 */
export async function addPendingToCalendar(): Promise<number> {
  const r = await api.get<{ items: BookingDTO[] }>("/api/booking/bookings?pending=1");
  return addToCalendar(Array.isArray(r?.items) ? r.items : []);
}

const DISMISS_KEY = "booking.pendingDismissed";
let dismissedHere = false;

/** The pending-bookings prompt was dismissed in this tab's session. */
export function pendingDismissed(): boolean {
  try { return sessionStorage.getItem(DISMISS_KEY) === "1"; } catch { return dismissedHere; }
}

export function dismissPending(): void {
  dismissedHere = true;
  try { sessionStorage.setItem(DISMISS_KEY, "1"); } catch { /* private mode */ }
}

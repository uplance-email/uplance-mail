// The free/busy upload of booking pages (docs/E2EE.md "Booking pages").
// Calendars are sealed, so the server cannot see when the owner is busy. For
// each page with free/busy switched on, this tab reads the events of the
// page's calendars for the bookable window and sends only start and end of
// the busy times that fall within the page's weekly hours (widened by its
// buffers), merged, no titles or anything else:
// PUT /api/booking/pages/{id}/busy.
//
// Callers: the booking settings page (on load, after saving a page), the
// Calendar page (after loading, after every change, debounced) and
// BookingSync.tsx (after unlocking, only when an upload is older than 30
// minutes; it imports this module on demand so the calendar's WebAssembly
// chunk loads only for those users). Failures stay silent.

import { api, isApiError } from "@/api";
import { getKeyring } from "@/crypto/keys";
import { calendarBackend } from "@/features/calendar/backend";
import { clipIntervals, intersectIntervals, localZone, mergeIntervals, windowSpans, type Span } from "./time";
import { PAGE_LIMITS, type PageDTO, type PageList } from "./types";

const DAY = 86_400_000;
/** Without force, the same intervals are not sent again within this time. */
const RESEND_AFTER = 30 * 60_000;

const last = new Map<number, { sig: string; at: number }>();
let running: Promise<void> | null = null;
let again = false;
let againForce = false;

/**
 * The busy intervals of one page out of the events read for the longest
 * window: merged, and cut to what can affect a slot, i.e. the page's weekly
 * windows (in its zone) widened by both buffers. Busy times outside never
 * leave the browser.
 */
export function busyOf(
  page: Pick<PageDTO, "calendarIds" | "availability" | "timeZone" | "bufferBeforeMin" | "bufferAfterMin">,
  items: Array<{ calendarId: number; allDay: boolean; status?: string; start: string; end: string }>,
  from: number,
  until: number,
): Span[] {
  const ids = new Set(page.calendarIds);
  const spans: Span[] = [];
  for (const o of items) {
    if (!ids.has(o.calendarId) || o.allDay || (o.status ?? "").toUpperCase() === "CANCELLED") continue;
    const s = Date.parse(o.start);
    const e = Date.parse(o.end);
    if (Number.isFinite(s) && Number.isFinite(e)) spans.push({ start: s, end: e });
  }
  const pad = (page.bufferBeforeMin + page.bufferAfterMin) * 60_000;
  const open = windowSpans(page.availability, page.timeZone, from, until, pad);
  return intersectIntervals(mergeIntervals(clipIntervals(spans, from, until)), open).slice(0, PAGE_LIMITS.busyIntervals);
}

async function run(force: boolean, known?: PageDTO[]): Promise<void> {
  const pages = (known ?? (await api.get<PageList>("/api/booking/pages")).items).filter(p => p.freeBusy);
  if (pages.length === 0) return;
  const backend = await calendarBackend();
  // A sealed calendar needs the keys; never ask for them from here.
  if (backend.sealed && !getKeyring()?.keys.length) return;

  const from = Math.floor(Date.now() / 60_000) * 60_000;
  const maxDays = Math.max(...pages.map(p => p.horizonDays));
  const read = pages.some(p => p.calendarIds.length > 0)
    ? (await backend.events(new Date(from).toISOString(), new Date(from + maxDays * DAY).toISOString(), localZone())).items
    : [];

  for (const p of pages) {
    const until = from + p.horizonDays * DAY;
    const busy = busyOf(p, read, from, until);
    const sig = JSON.stringify([p.calendarIds, busy]);
    const prev = last.get(p.id);
    if (!force && prev && prev.sig === sig && Date.now() - prev.at < RESEND_AFTER) continue;
    try {
      await api.put(`/api/booking/pages/${p.id}/busy`, {
        from: new Date(from).toISOString(),
        until: new Date(until).toISOString(),
        intervals: busy.map(b => ({ start: new Date(b.start).toISOString(), end: new Date(b.end).toISOString() })),
      });
      last.set(p.id, { sig, at: Date.now() });
    } catch (e) {
      if (isApiError(e) && e.status === 429) return; // try again on a later trigger
      console.debug("booking: free/busy upload failed", e);
    }
  }
}

/**
 * Uploads the busy times of every page with free/busy on. force sends even
 * when nothing changed. A call while one runs queues one more run after it.
 * Never throws.
 */
export function syncFreeBusy(force = false, known?: PageDTO[]): Promise<void> {
  if (running) {
    again = true;
    againForce ||= force;
    return running;
  }
  const p = run(force, known)
    .catch(e => { console.debug("booking: free/busy sync skipped", e); })
    .finally(() => {
      running = null;
      if (again) {
        const f = againForce;
        again = false;
        againForce = false;
        void syncFreeBusy(f);
      }
    });
  running = p;
  return p;
}

let timer: ReturnType<typeof setTimeout> | null = null;

/** syncFreeBusy after a quiet moment (calendar changes come in bursts). */
export function scheduleFreeBusySync(delay = 2500): void {
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => { timer = null; void syncFreeBusy(); }, delay);
}

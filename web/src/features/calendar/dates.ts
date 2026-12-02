// Date arithmetic in the browser's time zone. Days are local midnights;
// weeks start on Monday.

import type { Occurrence, View } from "./types";

export const TZ = (() => {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch { return "UTC"; }
})();

export const DAY_MS = 86_400_000;

export function startOfDay(d: Date): Date { return new Date(d.getFullYear(), d.getMonth(), d.getDate()); }
export function addDays(d: Date, n: number): Date { return new Date(d.getFullYear(), d.getMonth(), d.getDate() + n, d.getHours(), d.getMinutes()); }
export function addMonths(d: Date, n: number): Date { return new Date(d.getFullYear(), d.getMonth() + n, 1); }
export function sameDay(a: Date, b: Date): boolean { return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate(); }
export function startOfWeek(d: Date): Date { const s = startOfDay(d); return addDays(s, -((s.getDay() + 6) % 7)); }
export function startOfMonth(d: Date): Date { return new Date(d.getFullYear(), d.getMonth(), 1); }

const pad = (n: number) => String(n).padStart(2, "0");
/** "YYYY-MM-DD" of a local date. */
export function ymd(d: Date): string { return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; }
/** "HH:mm" of a local time. */
export function hm(d: Date): string { return `${pad(d.getHours())}:${pad(d.getMinutes())}`; }
/** A local date from "YYYY-MM-DD". */
export function parseYmd(s: string): Date { const [y, m, d] = s.split("-").map(Number); return new Date(y, m - 1, d); }
/** A local date-time from "YYYY-MM-DD" and "HH:mm". */
export function at(day: string, time: string): Date { const d = parseYmd(day); const [h, m] = time.split(":").map(Number); d.setHours(h || 0, m || 0); return d; }

/** The days a view shows: [from, to). */
export function viewRange(view: View, anchor: Date): { from: Date; to: Date } {
  switch (view) {
    case "day": { const f = startOfDay(anchor); return { from: f, to: addDays(f, 1) }; }
    case "week": { const f = startOfWeek(anchor); return { from: f, to: addDays(f, 7) }; }
    case "month": { const f = startOfWeek(startOfMonth(anchor)); return { from: f, to: addDays(f, 42) }; }
    case "agenda": { const f = startOfDay(anchor); return { from: f, to: addDays(f, 30) }; }
  }
}

/** The anchor one step back or forward. */
export function step(view: View, anchor: Date, dir: -1 | 1): Date {
  switch (view) {
    case "day": return addDays(anchor, dir);
    case "week": return addDays(anchor, 7 * dir);
    case "month": return addMonths(anchor, dir);
    case "agenda": return addDays(anchor, 30 * dir);
  }
}

/** An occurrence with local Date bounds (all-day: local midnights, end exclusive). */
export type Placed = Occurrence & { s: Date; e: Date; key: string };

export function place(o: Occurrence): Placed {
  const s = o.allDay ? parseYmd(o.start) : new Date(o.start);
  let e = o.allDay ? parseYmd(o.end) : new Date(o.end);
  if (e <= s) e = o.allDay ? addDays(s, 1) : new Date(s.getTime());
  return { ...o, s, e, key: `${o.id}:${o.recurrenceId ?? ""}` };
}

/** Whether p covers some of the local day d. */
export function onDay(p: Placed, d: Date): boolean {
  const ds = startOfDay(d), de = addDays(ds, 1);
  if (p.e.getTime() === p.s.getTime()) return p.s >= ds && p.s < de;
  return p.s < de && p.e > ds;
}

/** Timed events that cross midnight show in the all-day row too. */
export function spansDays(p: Placed): boolean { return p.allDay || !sameDay(p.s, new Date(p.e.getTime() - 1)); }

/**
 * Where the local time d sits on a day's 24-hour grid, 0..1. The grid shows
 * wall-clock hours, so this goes by the clock and not by the time elapsed
 * since midnight: on a daylight-saving day (23 or 25 hours) 10:00 still sits
 * on the 10:00 line.
 */
export function wallFraction(d: Date): number {
  return (d.getHours() * 3_600_000 + d.getMinutes() * 60_000 + d.getSeconds() * 1000 + d.getMilliseconds()) / DAY_MS;
}

/** Side-by-side columns for overlapping timed events of one day. */
export function layoutDay(items: Placed[], day: Date): Array<{ p: Placed; top: number; height: number; col: number; cols: number }> {
  // The real day: from this local midnight to the next one, 23 to 25 hours.
  const ds = startOfDay(day).getTime(), de = startOfDay(addDays(new Date(ds), 1)).getTime();
  const pos = (ms: number) => ms >= de ? 1 : wallFraction(new Date(ms));
  const minHeight = 15 * 60_000 / DAY_MS;
  const evs = items
    .map(p => ({ p, a: Math.max(p.s.getTime(), ds), b: Math.min(Math.max(p.e.getTime(), p.s.getTime() + 15 * 60_000), de) }))
    .sort((x, y) => x.a - y.a || y.b - x.b);
  const out: Array<{ p: Placed; top: number; height: number; col: number; cols: number }> = [];
  let cluster: typeof out = [];
  let colEnds: number[] = [];
  let clusterEnd = -1;
  const flush = () => { const n = colEnds.length; for (const c of cluster) c.cols = n; cluster = []; colEnds = []; };
  for (const ev of evs) {
    if (ev.a >= clusterEnd) flush();
    let col = colEnds.findIndex(end => end <= ev.a);
    if (col < 0) { col = colEnds.length; colEnds.push(ev.b); } else colEnds[col] = ev.b;
    clusterEnd = Math.max(clusterEnd, ev.b);
    // In the hour a clock turned back repeats, the end can sit above the start.
    const top = pos(ev.a), height = Math.max(pos(ev.b) - top, Math.min(minHeight, 1 - top));
    const item = { p: ev.p, top, height, col, cols: 1 };
    cluster.push(item);
    out.push(item);
  }
  flush();
  return out;
}

/** A CSS colour from a calendar colour ("#RRGGBBAA" → "#RRGGBB"). */
export function cssColor(c: string | undefined): string {
  return c && /^#[0-9a-f]{6}/i.test(c) ? c.slice(0, 7) : "#3b82f6";
}

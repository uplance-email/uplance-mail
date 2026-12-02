// Pure time helpers of the booking feature (no calendar or crypto imports,
// so tests and the free/busy upload can use them cheaply).

export type Span = { start: number; end: number };

/** Sorts and merges overlapping or touching intervals (ms). Empty ones are dropped. */
export function mergeIntervals(list: Span[]): Span[] {
  const sorted = list.filter(s => s.end > s.start).sort((a, b) => a.start - b.start || a.end - b.end);
  const out: Span[] = [];
  for (const s of sorted) {
    const last = out[out.length - 1];
    if (last && s.start <= last.end) last.end = Math.max(last.end, s.end);
    else out.push({ start: s.start, end: s.end });
  }
  return out;
}

/** Cuts intervals to [from, until); those outside are dropped. */
export function clipIntervals(list: Span[], from: number, until: number): Span[] {
  return list
    .map(s => ({ start: Math.max(s.start, from), end: Math.min(s.end, until) }))
    .filter(s => s.end > s.start);
}

const pad = (n: number) => String(n).padStart(2, "0");

/** 540 → "09:00"; 1440 → "24:00". */
export function minutesToHm(m: number): string {
  return `${pad(Math.floor(m / 60))}:${pad(m % 60)}`;
}

/**
 * "09:30" → 570. For an end time, "00:00" (and "24:00") is midnight at the
 * day's end (1440). NaN for anything else.
 */
export function hmToMinutes(s: string, end = false): number {
  const m = /^(\d{1,2}):(\d{2})$/.exec(s.trim());
  if (!m) return NaN;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (min > 59 || h > 24 || (h === 24 && min !== 0)) return NaN;
  const v = h * 60 + min;
  if (end && v === 0) return 1440;
  return v;
}

const formats = new Map<string, Intl.DateTimeFormat>();

function parts(d: Date, tz: string): Record<string, string> {
  let f = formats.get(tz);
  if (!f) {
    f = new Intl.DateTimeFormat("en-US", {
      timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
    });
    formats.set(tz, f);
  }
  const out: Record<string, string> = {};
  for (const p of f.formatToParts(d)) out[p.type] = p.value;
  if (out.hour === "24") out.hour = "00";
  return out;
}

/** The wall-clock time of an instant in a zone, as the calendar's EventInput wants it: "YYYY-MM-DDTHH:mm". */
export function wallTime(v: string | number | Date, tz: string): string {
  const p = parts(new Date(v), tz);
  return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`;
}

/** "YYYY-MM-DD" of an instant in a zone (the day a slot belongs to). */
export function dayKey(v: string | number | Date, tz: string): string {
  const p = parts(new Date(v), tz);
  return `${p.year}-${p.month}-${p.day}`;
}

/** The browser's IANA time zone (UTC when unknown). */
export function localZone(): string {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch { return "UTC"; }
}

/** Every IANA zone the browser knows, or null on old browsers. */
export function allZones(): string[] | null {
  try {
    const f = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf;
    return f ? f("timeZone") : null;
  } catch {
    return null;
  }
}

/** A slug from a title: lower case, a-z 0-9 and single hyphens, at most 40 characters. */
export function slugify(s: string): string {
  return s
    .toLowerCase()
    .replace(/ä/g, "ae").replace(/ö/g, "oe").replace(/ü/g, "ue").replace(/ß/g, "ss")
    .normalize("NFKD").replace(/[̀-ͯ]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40)
    .replace(/-+$/g, "");
}

/** As the server's ValidSlug, without the reserved words. */
export function slugShapeOk(s: string): boolean {
  return s.length >= 3 && s.length <= 40 && /^[a-z0-9]+(-[a-z0-9]+)*$/.test(s);
}

/** Minutes the zone is ahead of UTC at an instant (Europe/Berlin in summer: 120). */
export function zoneOffset(ms: number, tz: string): number {
  const p = parts(new Date(ms), tz);
  const wall = Date.UTC(Number(p.year), Number(p.month) - 1, Number(p.day), Number(p.hour), Number(p.minute));
  return Math.round((wall - Math.floor(ms / 60_000) * 60_000) / 60_000);
}

/**
 * The instant of a wall-clock time in a zone: the day (y, m 1-12, d) plus
 * minutes after its midnight (1440 = the next midnight). DST-correct; a time
 * in the spring gap moves forward by the gap.
 */
export function zonedTime(y: number, m: number, d: number, minutes: number, tz: string): number {
  const guess = Date.UTC(y, m - 1, d) + minutes * 60_000;
  const first = guess - zoneOffset(guess, tz) * 60_000;
  return guess - zoneOffset(first, tz) * 60_000;
}

/**
 * The weekly windows (day 0 = Sunday, minutes in tz) as instants within
 * [from, until), each widened by pad ms on both sides, merged.
 */
export function windowSpans(windows: Array<{ day: number; start: number; end: number }>, tz: string, from: number, until: number, pad = 0): Span[] {
  const out: Span[] = [];
  if (windows.length === 0 || until <= from) return out;
  const [y0, m0, d0] = dayKey(from - 86_400_000, tz).split("-").map(Number);
  for (let i = 0; ; i++) {
    const day = new Date(Date.UTC(y0, m0 - 1, d0 + i, 12));
    const y = day.getUTCFullYear();
    const m = day.getUTCMonth() + 1;
    const d = day.getUTCDate();
    if (zonedTime(y, m, d, 0, tz) - pad > until) break;
    const wd = day.getUTCDay();
    for (const w of windows) {
      if (w.day === wd) out.push({ start: zonedTime(y, m, d, w.start, tz) - pad, end: zonedTime(y, m, d, w.end, tz) + pad });
    }
  }
  return mergeIntervals(clipIntervals(out, from, until));
}

/** The parts of a that lie inside b (both sorted and merged). */
export function intersectIntervals(a: Span[], b: Span[]): Span[] {
  const out: Span[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const s = Math.max(a[i].start, b[j].start);
    const e = Math.min(a[i].end, b[j].end);
    if (e > s) out.push({ start: s, end: e });
    if (a[i].end < b[j].end) i++;
    else j++;
  }
  return out;
}

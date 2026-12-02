// Times for "Später erinnern" (snooze) and "Später senden" (scheduled send):
// the presets in the user's local time, and the <input type="datetime-local">
// value of a time. Pure functions (scripts/mail-check.mjs runs them in Node).

export type LaterKind = "snooze" | "send";
export type LaterPreset = { id: "laterToday" | "tomorrow" | "tomorrowAfternoon" | "weekend" | "nextWeek" | "monday"; at: Date };

/** The server's bounds: at least this far ahead, at most a year. */
export const MIN_AHEAD_MS = 60_000;
export const MAX_AHEAD_MS = 365 * 24 * 3600_000;

const MORNING = 8;
const AFTERNOON = 13;

function atHour(base: Date, addDays: number, hour: number): Date {
  return new Date(base.getFullYear(), base.getMonth(), base.getDate() + addDays, hour, 0, 0, 0);
}

/** Days from now until the next weekday wd (0 = Sunday), 1..7. */
function daysUntil(now: Date, wd: number): number {
  return ((wd - now.getDay() + 7) % 7) || 7;
}

/**
 * The presets for now: later today (three hours on, on the hour, while it
 * is still today), tomorrow morning, this weekend (Saturday morning, on
 * weekdays only) and next week (Monday morning) for a snooze; tomorrow
 * morning, tomorrow afternoon and Monday morning for a scheduled send.
 */
export function laterPresets(kind: LaterKind, now = new Date()): LaterPreset[] {
  const out: LaterPreset[] = [];
  if (kind === "snooze") {
    const today = new Date(now.getTime() + 3 * 3600_000);
    today.setMinutes(0, 0, 0);
    if (today.getDate() === now.getDate() && today.getHours() <= 21) out.push({ id: "laterToday", at: today });
    out.push({ id: "tomorrow", at: atHour(now, 1, MORNING) });
    const wd = now.getDay();
    if (wd >= 1 && wd <= 4) out.push({ id: "weekend", at: atHour(now, daysUntil(now, 6), MORNING) });
    out.push({ id: "nextWeek", at: atHour(now, daysUntil(now, 1), MORNING) });
    return out;
  }
  out.push({ id: "tomorrow", at: atHour(now, 1, MORNING) });
  out.push({ id: "tomorrowAfternoon", at: atHour(now, 1, AFTERNOON) });
  const monday = atHour(now, daysUntil(now, 1), MORNING);
  if (daysUntil(now, 1) > 1) out.push({ id: "monday", at: monday });
  return out;
}

const pad = (n: number) => String(n).padStart(2, "0");

/** The datetime-local value of d in local time ("2026-11-26T08:00"). */
export function toLocalInput(d: Date): string {
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Reads a datetime-local value as local time; null when it is not one. */
export function fromLocalInput(v: string): Date | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(v.trim());
  if (!m) return null;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]));
  return Number.isNaN(d.getTime()) || d.getMonth() !== Number(m[2]) - 1 ? null : d;
}

/** Why a chosen time cannot be used, or null. */
export function laterProblem(d: Date | null, now = new Date()): "invalid" | "past" | "tooFar" | null {
  if (!d) return "invalid";
  if (d.getTime() < now.getTime() + MIN_AHEAD_MS) return "past";
  if (d.getTime() > now.getTime() + MAX_AHEAD_MS) return "tooFar";
  return null;
}

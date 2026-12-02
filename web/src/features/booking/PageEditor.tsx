// The create/edit form of a booking page (POST/PUT /api/booking/pages).

import { useEffect, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { Alert, Button, Checkbox, Field, Input, Section, Select, Switch, Textarea } from "@/components/ui";
import { getKeyring, onKeyringChange, requestUnlock } from "@/crypto/keys";
import { calendarBackend } from "@/features/calendar/backend";
import type { CalendarInfo } from "@/features/calendar/types";
import { useT } from "./i18n";
import { allZones, hmToMinutes, localZone, minutesToHm, slugify } from "./time";
import { DURATIONS, PAGE_LIMITS, type PageDTO, type PageInput, type Window } from "./types";

type Win = { start: string; end: string };
/** Monday first; the server counts Sunday as 0. */
const DAYS = [1, 2, 3, 4, 5, 6, 0];
type NumKey = "bufferBeforeMin" | "bufferAfterMin" | "minNoticeHours" | "horizonDays" | "maxPerDay";

function toWeek(ws: Window[]): Record<number, Win[]> {
  const out: Record<number, Win[]> = { 0: [], 1: [], 2: [], 3: [], 4: [], 5: [], 6: [] };
  for (const w of [...ws].sort((a, b) => a.start - b.start)) out[w.day]?.push({ start: minutesToHm(w.start), end: minutesToHm(w.end % 1440) });
  return out;
}

const DEFAULT_WEEK: Window[] = [1, 2, 3, 4, 5].map(day => ({ day, start: 540, end: 1020 }));

type CalState = { state: "loading" } | { state: "locked" } | { state: "error" } | { state: "ok"; items: CalendarInfo[] };

export function PageEditor({ page, origin, onClose, onSaved, onLimit }: {
  page: PageDTO | null;
  origin: string;
  onClose: () => void;
  onSaved: (p: PageDTO, created: boolean) => void;
  onLimit: () => void;
}) {
  const t = useT();
  const [title, setTitle] = useState(page?.title ?? "");
  const [slug, setSlug] = useState(page?.slug ?? "");
  const [slugTouched, setSlugTouched] = useState(!!page);
  const [description, setDescription] = useState(page?.description ?? "");
  const [duration, setDuration] = useState(page?.durationMin ?? 30);
  const [timeZone, setTimeZone] = useState(page?.timeZone ?? localZone());
  const [week, setWeek] = useState(() => toWeek(page?.availability ?? DEFAULT_WEEK));
  const [nums, setNums] = useState<Record<NumKey, string>>(() => ({
    bufferBeforeMin: String(page?.bufferBeforeMin ?? 0),
    bufferAfterMin: String(page?.bufferAfterMin ?? 0),
    minNoticeHours: String(page?.minNoticeHours ?? 4),
    horizonDays: String(page?.horizonDays ?? 60),
    maxPerDay: String(page?.maxPerDay ?? 0),
  }));
  const [location, setLocation] = useState(page?.location ?? "");
  const [calendarIds, setCalendarIds] = useState<number[]>(page?.calendarIds ?? []);
  const [freeBusy, setFreeBusy] = useState(page?.freeBusy ?? false);
  const [paused, setPaused] = useState(page?.paused ?? false);
  const [cals, setCals] = useState<CalState>({ state: "loading" });
  const [calTick, setCalTick] = useState(0);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [badDays, setBadDays] = useState<number[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => onKeyringChange(() => setCalTick(n => n + 1)), []);
  useEffect(() => {
    let gone = false;
    setCals({ state: "loading" });
    calendarBackend()
      .then(b => (b.sealed && !getKeyring()?.keys.length ? null : b.calendars()))
      .then(items => { if (!gone) setCals(items ? { state: "ok", items } : { state: "locked" }); })
      .catch(e => { if (!gone) setCals(isApiError(e, "mailbox_locked") ? { state: "locked" } : { state: "error" }); });
    return () => { gone = true; };
  }, [calTick]);

  const zones = (() => {
    const z = allZones() ?? [];
    return z.includes(timeZone) ? z : [timeZone, ...z];
  })();

  const msg = (field: string) => {
    const code = fields[field];
    if (!code) return undefined;
    if (code === "taken") return t("err.slugTaken");
    const known = ["required", "too_long", "invalid", "reserved", "too_many", "overlap"] as const;
    const k = known.find(x => x === code);
    return k ? t(`err.${k}`) : t("err.invalid");
  };
  const hint = (field: string, fallback?: string) => {
    const m = msg(field);
    return m ? <span className="bk-err">{m}</span> : fallback;
  };
  const bad = (field: string) => (fields[field] ? true : undefined);

  const setDay = (day: number, f: (ws: Win[]) => Win[]) => setWeek(w => ({ ...w, [day]: f(w[day] ?? []) }));
  // An empty day starts with the first time of the nearest earlier day that has one (else 09:00–17:00);
  // a further time on a day follows its last one.
  const addWindow = (day: number) => setDay(day, ws => {
    if (ws.length === 0) {
      const before = DAYS.slice(0, DAYS.indexOf(day)).reverse().find(d => (week[d] ?? []).length > 0);
      const first = before !== undefined ? week[before][0] : null;
      return [first ? { ...first } : { start: "09:00", end: "17:00" }];
    }
    const lastEnd = hmToMinutes(ws[ws.length - 1].end, true);
    const start = Number.isFinite(lastEnd) && lastEnd <= 1380 ? lastEnd : 540;
    return [...ws, { start: minutesToHm(start), end: minutesToHm(Math.min(start + 60, 1440) % 1440) }];
  });

  const dayName = (day: number) => t.date(new Date(2026, 0, 4 + day), { weekday: "long" }); // 2026-01-04 is a Sunday

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setFields({});
    // The weekly windows, checked here first: start before end, whole 5 minutes.
    const availability: Window[] = [];
    const wrong: number[] = [];
    for (const day of DAYS) {
      for (const w of week[day] ?? []) {
        const s = hmToMinutes(w.start);
        const en = hmToMinutes(w.end, true);
        if (!Number.isFinite(s) || !Number.isFinite(en) || s >= en || s % 5 || en % 5) { wrong.push(day); continue; }
        availability.push({ day, start: s, end: en });
      }
    }
    setBadDays(wrong);
    if (wrong.length) { setError(t("err.window")); return; }
    const input: PageInput = {
      slug: slug.trim().toLowerCase(),
      title: title.trim(),
      description,
      durationMin: duration,
      timeZone,
      availability,
      bufferBeforeMin: Number(nums.bufferBeforeMin) || 0,
      bufferAfterMin: Number(nums.bufferAfterMin) || 0,
      minNoticeHours: Number(nums.minNoticeHours) || 0,
      horizonDays: Number(nums.horizonDays) || 0,
      maxPerDay: Number(nums.maxPerDay) || 0,
      location,
      calendarIds,
      freeBusy,
      paused,
    };
    setBusy(true);
    try {
      const saved = page
        ? await api.put<PageDTO>(`/api/booking/pages/${page.id}`, input)
        : await api.post<PageDTO>("/api/booking/pages", input);
      onSaved(saved, !page);
    } catch (err) {
      if (isApiError(err, "validation_failed") || isApiError(err, "invalid")) {
        setFields(err.fields ?? {});
        setError(t("err.fields"));
      } else if (isApiError(err, "slug_taken")) {
        setFields({ slug: "taken" });
        setError(t("err.fields"));
      } else if (isApiError(err, "page_limit")) {
        onLimit();
      } else if (isApiError(err, "no_key")) {
        setError(t("err.noKey"));
      } else {
        setError(errorMessage(err));
      }
    } finally {
      setBusy(false);
    }
  }

  const toggleCal = (id: number, on: boolean) =>
    setCalendarIds(ids => (on ? (ids.includes(id) ? ids : [...ids, id].slice(0, PAGE_LIMITS.calendars)) : ids.filter(x => x !== id)));

  return (
    <Section title={page ? t("form.edit", { title: page.title }) : t("form.new")} icon={page ? "edit" : "plus"}>
      <form className="stack bk-form" onSubmit={e => void submit(e)} noValidate>
        <div className="two">
          <Field label={t("f.title")} hint={hint("title")}>
            <Input value={title} maxLength={PAGE_LIMITS.title} required autoFocus placeholder={t("f.titlePh")} aria-invalid={bad("title")}
              onChange={e => { setTitle(e.target.value); if (!slugTouched) setSlug(slugify(e.target.value)); }} />
          </Field>
          <Field label={t("f.slug")} hint={hint("slug", t("f.slugHint"))}>
            <span className="bk-slug">
              <span className="bk-slug-prefix" title={`${origin}/book/`}>{`${origin.replace(/^https?:\/\//, "")}/book/`}</span>
              <Input value={slug} maxLength={PAGE_LIMITS.slugMax} required spellCheck={false} autoCapitalize="none" autoComplete="off" aria-invalid={bad("slug")}
                onChange={e => { setSlugTouched(true); setSlug(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, "")); }} />
            </span>
          </Field>
        </div>
        <Field label={t("f.description")} hint={hint("description", t("f.descriptionHint"))}>
          <Textarea autoGrow rows={3} value={description} maxLength={PAGE_LIMITS.description} aria-invalid={bad("description")}
            onChange={e => setDescription(e.target.value)} />
        </Field>
        <div className="two">
          <Field label={t("f.duration")} hint={hint("durationMin")}>
            <Select value={String(duration)} onChange={e => setDuration(Number(e.target.value))}
              options={DURATIONS.map(d => ({ value: String(d), label: t("f.minutes", { count: d }) }))} />
          </Field>
          <Field label={t("f.timeZone")} hint={hint("timeZone", t("f.timeZoneHint"))}>
            {zones.length > 1
              ? <Select value={timeZone} onChange={e => setTimeZone(e.target.value)} options={zones.map(z => ({ value: z, label: z.replace(/_/g, " ") }))} />
              : <Input value={timeZone} onChange={e => setTimeZone(e.target.value)} spellCheck={false} />}
          </Field>
        </div>

        <fieldset className="bk-week">
          <legend>{t("f.availability")}</legend>
          <small className="hint">{msg("availability") ? <span className="bk-err">{msg("availability")}</span> : t("f.availabilityHint")}</small>
          {DAYS.map(day => {
            const ws = week[day] ?? [];
            return (
              <div key={day} className={"bk-day" + (badDays.includes(day) ? " is-bad" : "")}>
                <span className="bk-day-name">{dayName(day)}</span>
                <div className="bk-day-wins">
                  {ws.length === 0 && <span className="bk-day-off">{t("f.unavailable")}</span>}
                  {ws.map((w, i) => (
                    <div key={i} className="bk-win">
                      <Input type="time" step={300} value={w.start} aria-label={`${dayName(day)} ${t("f.from")}`}
                        onChange={e => setDay(day, l => l.map((x, j) => (j === i ? { ...x, start: e.target.value } : x)))} />
                      <span aria-hidden="true">–</span>
                      <Input type="time" step={300} value={w.end} aria-label={`${dayName(day)} ${t("f.to")}`}
                        onChange={e => setDay(day, l => l.map((x, j) => (j === i ? { ...x, end: e.target.value } : x)))} />
                      <Button square size="sm" icon="x" aria-label={t("f.removeWindow", { from: w.start, to: w.end })}
                        onClick={() => setDay(day, l => l.filter((_, j) => j !== i))} />
                    </div>
                  ))}
                </div>
                {ws.length < PAGE_LIMITS.windowsPerDay && (
                  <Button square size="sm" icon="plus" className="bk-day-add" aria-label={t("f.addWindowDay", { day: dayName(day) })}
                    tooltip={t("f.addWindow")} onClick={() => addWindow(day)} />
                )}
              </div>
            );
          })}
        </fieldset>

        <fieldset className="bk-rules">
          <legend>{t("f.rules")}</legend>
          <div className="two">
            <Field label={t("f.bufferBefore")} hint={hint("bufferBeforeMin", t("f.bufferHint"))}>
              <Input type="number" inputMode="numeric" min={0} max={PAGE_LIMITS.buffer} step={5} value={nums.bufferBeforeMin} aria-invalid={bad("bufferBeforeMin")}
                onChange={e => setNums({ ...nums, bufferBeforeMin: e.target.value })} />
            </Field>
            <Field label={t("f.bufferAfter")} hint={hint("bufferAfterMin", t("f.bufferHint"))}>
              <Input type="number" inputMode="numeric" min={0} max={PAGE_LIMITS.buffer} step={5} value={nums.bufferAfterMin} aria-invalid={bad("bufferAfterMin")}
                onChange={e => setNums({ ...nums, bufferAfterMin: e.target.value })} />
            </Field>
            <Field label={t("f.notice")} hint={hint("minNoticeHours", t("f.noticeHint"))}>
              <Input type="number" inputMode="numeric" min={0} max={PAGE_LIMITS.noticeHours} step={1} value={nums.minNoticeHours} aria-invalid={bad("minNoticeHours")}
                onChange={e => setNums({ ...nums, minNoticeHours: e.target.value })} />
            </Field>
            <Field label={t("f.horizon")} hint={hint("horizonDays", t("f.horizonHint"))}>
              <Input type="number" inputMode="numeric" min={1} max={PAGE_LIMITS.horizonDays} step={1} value={nums.horizonDays} aria-invalid={bad("horizonDays")}
                onChange={e => setNums({ ...nums, horizonDays: e.target.value })} />
            </Field>
            <Field label={t("f.maxPerDay")} hint={hint("maxPerDay", t("f.maxPerDayHint"))}>
              <Input type="number" inputMode="numeric" min={0} max={PAGE_LIMITS.maxPerDay} step={1} value={nums.maxPerDay} aria-invalid={bad("maxPerDay")}
                onChange={e => setNums({ ...nums, maxPerDay: e.target.value })} />
            </Field>
            <Field label={t("f.location")} hint={hint("location", t("f.locationHint"))}>
              <Input value={location} maxLength={PAGE_LIMITS.location} aria-invalid={bad("location")} onChange={e => setLocation(e.target.value)} />
            </Field>
          </div>
        </fieldset>

        <fieldset className="bk-cals">
          <legend>{t("f.calendars")}</legend>
          <small className="hint">{msg("calendarIds") ? <span className="bk-err">{msg("calendarIds")}</span> : t("f.calendarsHint")}</small>
          {cals.state === "loading" ? <span className="muted">…</span>
            : cals.state === "locked" ? (
              <div className="bk-inline">
                <span className="muted">{t("f.calendarsLocked")}</span>
                <Button size="sm" icon="key" onClick={() => void requestUnlock()}>{t("b.unlock")}</Button>
              </div>
            )
              : cals.state === "error" ? <span className="muted">{t("f.calendarsError")}</span>
                : cals.items.length === 0 ? <span className="muted">{t("f.calendarsNone")}</span>
                  : (
                    <div className="bk-cal-list">
                      {cals.items.map(c => (
                        <Checkbox key={c.id} label={c.displayName || c.name} checked={calendarIds.includes(c.id)}
                          onChange={e => toggleCal(c.id, e.target.checked)} />
                      ))}
                    </div>
                  )}
        </fieldset>

        <div className="bk-switches">
          <Switch label={t("f.freeBusy")} description={t("f.freeBusyText")} checked={freeBusy} onChange={e => setFreeBusy(e.target.checked)} />
          <Switch label={t("f.paused")} description={t("f.pausedText")} checked={paused} onChange={e => setPaused(e.target.checked)} />
        </div>

        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row">
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button type="submit" variant="primary" icon="check" loading={busy}>{page ? t("action.save") : t("f.create")}</Button>
        </div>
      </form>
    </Section>
  );
}

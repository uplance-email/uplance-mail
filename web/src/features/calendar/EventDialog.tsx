// Create, edit and delete one event. A repeating event asks whether the
// change is for this occurrence or the whole series; invitations from others
// are shown read-only (they can only be removed).

import { useMemo, useState, type CSSProperties, type FormEvent } from "react";
import { ApiError, errorMessage } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, Dialog, Field, Input, Select, Switch, Textarea } from "@/components/ui";
import { useCalendarBackend } from "./backend";
import { addDays, at, hm, parseYmd, TZ, ymd, cssColor, type Placed } from "./dates";
import { calendarName, useT, type Key } from "./i18n";
import type { CalendarInfo, EventInput } from "./types";

export type DialogState =
  | { mode: "new"; start: Date; end: Date; allDay: boolean; calendarId?: number }
  | { mode: "edit"; occ: Placed };

const REPEATS: Array<{ key: string; rule: string; label: Key }> = [
  { key: "none", rule: "", label: "ev.repeat.none" },
  { key: "daily", rule: "FREQ=DAILY", label: "ev.repeat.daily" },
  { key: "weekdays", rule: "FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR", label: "ev.repeat.weekdays" },
  { key: "weekly", rule: "FREQ=WEEKLY", label: "ev.repeat.weekly" },
  { key: "monthly", rule: "FREQ=MONTHLY", label: "ev.repeat.monthly" },
  { key: "yearly", rule: "FREQ=YEARLY", label: "ev.repeat.yearly" },
];

const REMINDERS = [0, 5, 10, 15, 30, 60, 120, 1440, 2880, 10080];

/** Server field errors shown under their own field (the others go on top). */
const SHOWN_AT_FIELD = ["title", "location", "notes", "rrule", "calendarId", "start", "end"];

function repeatKey(rule: string): string {
  const r = rule.toUpperCase().replace(/^RRULE:/, "");
  return REPEATS.find(x => x.rule === r)?.key ?? (r ? "custom" : "none");
}

type Form = {
  title: string; allDay: boolean; startDate: string; startTime: string; endDate: string; endTime: string;
  repeat: string; location: string; notes: string; calendarId: number; reminder: string;
};

function initial(s: DialogState, fallbackCal: number): Form {
  if (s.mode === "new") {
    const endIncl = s.allDay ? addDays(s.end, -1) : s.end;
    return { title: "", allDay: s.allDay, startDate: ymd(s.start), startTime: hm(s.start), endDate: ymd(endIncl < s.start ? s.start : endIncl),
      endTime: hm(s.end), repeat: "none", location: "", notes: "", calendarId: s.calendarId ?? fallbackCal, reminder: "none" };
  }
  const o = s.occ;
  const endIncl = o.allDay ? addDays(o.e, -1) : o.e;
  const startT = o.allDay ? new Date(o.s.getTime() + 9 * 3_600_000) : o.s;
  const endT = o.allDay ? new Date(o.s.getTime() + 10 * 3_600_000) : o.e;
  return { title: o.title, allDay: o.allDay, startDate: ymd(o.s), startTime: hm(startT), endDate: ymd(endIncl < o.s ? o.s : endIncl), endTime: hm(endT),
    repeat: repeatKey(o.rrule), location: o.location, notes: o.notes, calendarId: o.calendarId,
    reminder: o.reminders.length === 0 ? "none" : o.reminders.length === 1 ? String(o.reminders[0]) : "keep" };
}

export function EventDialog({ state, calendars, onClose, onSaved }: {
  state: DialogState; calendars: CalendarInfo[]; onClose: () => void; onSaved: () => void;
}) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const backend = useCalendarBackend();
  const occ = state.mode === "edit" ? state.occ : null;
  const start0 = useMemo(() => initial(state, calendars[0]?.id ?? 0), [state, calendars]);
  const [f, setF] = useState<Form>(start0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  // Field errors of the last save (422 validation_failed), shown at their fields.
  const [fieldErrs, setFieldErrs] = useState<Record<string, string>>({});
  const [ask, setAsk] = useState<null | { del: boolean; resolve: (v: "this" | "all" | null) => void }>(null);
  const up = (v: Partial<Form>) => setF(p => ({ ...p, ...v }));

  const startAt = (x: Form) => (x.allDay ? parseYmd(x.startDate) : at(x.startDate, x.startTime));
  const endAt = (x: Form) => (x.allDay ? addDays(parseYmd(x.endDate), 1) : at(x.endDate, x.endTime));
  // Moving the start moves the end with it (same length).
  const setStart = (v: Partial<Form>) => setF(p => {
    const next = { ...p, ...v };
    const len = endAt(p).getTime() - startAt(p).getTime();
    if (!next.startDate || Number.isNaN(len) || len < 0) return next;
    const e = p.allDay ? addDays(startAt(next), Math.round(len / 86_400_000) - 1) : new Date(startAt(next).getTime() + len);
    return { ...next, endDate: ymd(e), endTime: p.allDay ? p.endTime : hm(e) };
  });

  const chooseScope = (del: boolean) => new Promise<"this" | "all" | null>(resolve => setAsk({ del, resolve }));
  const answer = (v: "this" | "all" | null) => { ask?.resolve(v); setAsk(null); };

  async function save(e: FormEvent) {
    e.preventDefault();
    if (endAt(f) < startAt(f)) { setErr(t("ev.endBeforeStart")); setFieldErrs({}); return; }
    const body: EventInput = {
      calendarId: f.calendarId, title: f.title.trim(), location: f.location.trim(), notes: f.notes, allDay: f.allDay, tz: TZ,
      start: f.allDay ? f.startDate : `${f.startDate}T${f.startTime}`,
      end: f.allDay ? ymd(addDays(parseYmd(f.endDate), 1)) : `${f.endDate}T${f.endTime}`,
    };
    if (f.repeat !== start0.repeat && f.repeat !== "custom") body.rrule = REPEATS.find(r => r.key === f.repeat)?.rule ?? "";
    if (f.reminder !== start0.reminder && f.reminder !== "keep") body.reminders = f.reminder === "none" ? [] : [Number(f.reminder)];
    if (occ?.recurring) {
      const scope = await chooseScope(false);
      if (!scope) return;
      Object.assign(body, { scope, recurrenceId: occ.recurrenceId });
    }
    setBusy(true);
    setErr(null);
    setFieldErrs({});
    try {
      if (occ) await backend.updateEvent(occ, body);
      else await backend.createEvent(body);
      toast(occ ? t("ev.saved") : t("ev.created"));
      onSaved();
    } catch (e2) {
      const fields = e2 instanceof ApiError ? e2.fields : {};
      setFieldErrs(fields);
      // Errors of fields shown in place need no message on top.
      if (!Object.keys(fields).length || Object.keys(fields).some(k => !SHOWN_AT_FIELD.includes(k))) setErr(errorMessage(e2));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!occ) return;
    let scope: "this" | "all" = "all";
    if (occ.recurring) {
      const s = await chooseScope(true);
      if (!s) return;
      scope = s;
    } else if (!(await confirm({ title: t("ev.deleteTitle", { name: occ.title || t("cal.noTitle") }), body: t("ev.deleteBody"), ok: t("action.delete") }))) {
      return;
    }
    setBusy(true);
    try {
      await backend.deleteEvent(occ, scope, TZ);
      toast(t("ev.deleted"));
      onSaved();
    } catch (e2) { toast.error(e2); } finally { setBusy(false); }
  }

  const reminderLabel = (m: number) => m === 0 ? t("ev.reminder.at")
    : m % 1440 === 0 ? t("ev.reminder.day", { count: m / 1440 })
      : m % 60 === 0 ? t("ev.reminder.hour", { count: m / 60 })
        : t("ev.reminder.min", { count: m });
  const reminderOpts = [
    { value: "none", label: t("ev.reminder.none") },
    ...[...new Set([...REMINDERS, ...(start0.reminder !== "none" && start0.reminder !== "keep" ? [Number(start0.reminder)] : [])])]
      .sort((a, b) => a - b).map(m => ({ value: String(m), label: reminderLabel(m) })),
    ...(start0.reminder === "keep" ? [{ value: "keep", label: t("ev.reminder.several") }] : []),
  ];
  const repeatOpts = [
    ...REPEATS.map(r => ({ value: r.key, label: t(r.label) })),
    ...(start0.repeat === "custom" && occ ? [{ value: "custom", label: t("ev.repeat.custom", { rule: occ.rrule }) }] : []),
  ];
  const color = cssColor(calendars.find(c => c.id === f.calendarId)?.color);
  // A series lives in one calendar: changing it is for all its events.
  const movesSeries = !!occ?.recurring && f.calendarId !== occ.calendarId;
  const fe = (k: string) => fieldErrs[k] ? <span className="cal-field-err" role="alert">{fieldErrs[k]}</span> : undefined;
  const exportLink = occ && (
    <Button size="sm" variant="plain" icon="download" className="cal-export" onClick={() => void backend.exportEvent(occ).catch(e2 => toast.error(e2))}>{t("ev.export")}</Button>
  );

  if (occ?.invitation) {
    const org = occ.organizer;
    return (
      <Dialog open onClose={onClose} title={occ.title || t("cal.noTitle")} className="cal-dialog"
        actions={<><Button onClick={onClose}>{t("action.close")}</Button><Button variant="danger" icon="trash" loading={busy} onClick={() => void remove()}>{t("action.delete")}</Button></>}>
        <div className="stack">
          <Alert icon="mail">{t("ev.invitationText", { name: org?.name || org?.email || "?" })}</Alert>
          <p className="cal-when">{occ.allDay ? t.date(occ.s, "longDate") : `${t.date(occ.s, "long")} – ${t.date(occ.e, "time")}`}</p>
          {occ.location && <p><span className="muted">{t("ev.location")}:</span> {occ.location}</p>}
          {org && <p><span className="muted">{t("ev.organizer")}:</span> {org.name ? `${org.name} <${org.email}>` : org.email}</p>}
          {occ.attendees.length > 0 && (
            <div><p className="muted">{t("ev.attendees")}</p>
              <ul className="cal-people">{occ.attendees.map(a => (
                <li key={a.email}>{a.name || a.email}{a.status && <small className="muted"> · {statusLabel(t, a.status)}</small>}</li>
              ))}</ul>
            </div>
          )}
          {occ.notes && <p className="cal-notes">{occ.notes}</p>}
          <div>{exportLink}</div>
        </div>
      </Dialog>
    );
  }

  return (
    <>
      <Dialog open onClose={onClose} title={occ ? t("ev.edit") : t("ev.new")} className="cal-dialog"
        actions={<>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          {occ && <Button variant="danger" icon="trash" onClick={() => void remove()} disabled={busy}>{t("action.delete")}</Button>}
          <Button type="submit" form="cal-form" variant="primary" loading={busy}>{t("action.save")}</Button>
        </>}>
        <form id="cal-form" className="stack" tabIndex={-1} onSubmit={e => void save(e)} style={{ "--c": color } as CSSProperties}>
          {err && <Alert tone="error">{err}</Alert>}
          <Field label={t("ev.title")} hint={fe("title")}>
            <Input value={f.title} aria-invalid={!!fieldErrs.title || undefined} onChange={e => up({ title: e.target.value })} placeholder={t("ev.titlePlaceholder")} data-autofocus maxLength={500} />
          </Field>
          <Switch label={t("ev.allDay")} checked={f.allDay} onChange={e => up({ allDay: e.target.checked })} />
          <div className="cal-when-grid">
            <Field label={t("ev.start")} hint={fe("start")}>
              <div className="cal-dt">
                <Input type="date" value={f.startDate} required onChange={e => setStart({ startDate: e.target.value })} aria-label={`${t("ev.start")} ${t("ev.date")}`} />
                {!f.allDay && <Input type="time" value={f.startTime} required step={300} onChange={e => setStart({ startTime: e.target.value })} aria-label={`${t("ev.start")} ${t("ev.time")}`} />}
              </div>
            </Field>
            <Field label={t("ev.end")} hint={fe("end")}>
              <div className="cal-dt">
                <Input type="date" value={f.endDate} required min={f.startDate} onChange={e => up({ endDate: e.target.value })} aria-label={`${t("ev.end")} ${t("ev.date")}`} />
                {!f.allDay && <Input type="time" value={f.endTime} required step={300} onChange={e => up({ endTime: e.target.value })} aria-label={`${t("ev.end")} ${t("ev.time")}`} />}
              </div>
            </Field>
          </div>
          <div className="cal-pair">
            <Field label={t("ev.repeat")} hint={fe("rrule")}>
              <Select value={f.repeat} aria-invalid={!!fieldErrs.rrule || undefined} onChange={e => up({ repeat: e.target.value })} options={repeatOpts} />
            </Field>
            <Field label={t("ev.reminder")}>
              <Select value={f.reminder} onChange={e => up({ reminder: e.target.value })} options={reminderOpts} />
            </Field>
          </div>
          <Field label={t("ev.location")} hint={fe("location")}><Input value={f.location} onChange={e => up({ location: e.target.value })} maxLength={1000} /></Field>
          <Field label={t("ev.notes")} hint={fe("notes")}><Textarea rows={3} value={f.notes} onChange={e => up({ notes: e.target.value })} maxLength={20000} /></Field>
          {calendars.length > 1 && (
            <Field label={t("ev.calendar")} hint={fe("calendarId") ?? (movesSeries ? t("ev.seriesCalendar") : undefined)}>
              <Select value={String(f.calendarId)} aria-invalid={!!fieldErrs.calendarId || undefined} onChange={e => up({ calendarId: Number(e.target.value) })}
                options={calendars.map(c => ({ value: String(c.id), label: calendarName(c, t) }))} />
            </Field>
          )}
          {f.reminder !== "none" && <p className="muted cal-hint">{t("ev.reminderNote")}</p>}
          <p className="muted cal-hint">{t("cal.tz", { tz: TZ })}</p>
          {exportLink && <div>{exportLink}</div>}
        </form>
      </Dialog>
      {ask && (
        <Dialog open onClose={() => answer(null)} title={ask.del ? t("ev.scopeDeleteTitle") : t("ev.scopeTitle")}
          actions={<>
            <Button onClick={() => answer(null)}>{t("action.cancel")}</Button>
            <Button onClick={() => answer("all")} variant={ask.del ? "danger" : undefined}>{t("ev.scopeAll")}</Button>
            <Button variant={ask.del ? "danger" : "primary"} onClick={() => answer("this")} autoFocus={!(movesSeries && !ask.del)}
              disabled={movesSeries && !ask.del}>{t("ev.scopeThis")}</Button>
          </>}>
          {movesSeries && !ask.del ? t("ev.scopeMoveText") : t("ev.scopeText")}
        </Dialog>
      )}
    </>
  );
}

function statusLabel(t: ReturnType<typeof useT>, s: string): string {
  const k = `ev.status.${s.toUpperCase()}` as Key;
  return ["ACCEPTED", "DECLINED", "TENTATIVE", "NEEDS-ACTION"].includes(s.toUpperCase()) ? t(k) : s.toLowerCase();
}

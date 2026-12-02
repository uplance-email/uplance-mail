import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent } from "react";
import { api, errorMessage, isApiError, useServerEvents, useUser } from "@/api";
import { AppPage } from "@/app/AppPage";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonLink, Dialog, Field, Input, Panel, PanelHead, Spinner } from "@/components/ui";
import { onKeyringChange, requestUnlock } from "@/crypto/keys";
import { cx } from "@/lib/cx";
import { wasmAvailable } from "@/lib/env";
import { scheduleFreeBusySync } from "@/features/booking/freebusy";
import { PendingBookings } from "@/features/booking/PendingBookings";
import { addDays, cssColor, place, startOfWeek, step, TZ, viewRange, type Placed } from "./dates";
import { EventDialog, type DialogState } from "./EventDialog";
import { CalendarBackendContext, calendarBackend, setCalendarUser, useCalendarBackend, type CalendarBackend } from "./backend";
import { calendarName, useT, type Key } from "./i18n";
import { ImportDialog } from "./IcsImport";
import type { LoadProgress } from "./sealedEvents";
import type { CalendarInfo, DavInfo, Occurrence, View } from "./types";
import { AgendaView, MonthView, TimeGrid } from "./views";
import "./calendar.css";

const PHONE = "(max-width: 700px)";
const isPhone = () => typeof window !== "undefined" && window.matchMedia?.(PHONE).matches;
const VIEWS: Array<{ id: View; label: Key; key: string }> = [
  { id: "month", label: "cal.view.month", key: "m" },
  { id: "week", label: "cal.view.week", key: "w" },
  { id: "day", label: "cal.view.day", key: "d" },
  { id: "agenda", label: "cal.view.agenda", key: "a" },
];
const HIDDEN_KEY = "calendar.hidden";
const VIEW_KEY = "calendar.view";

function load<T>(k: string, def: T): T {
  try { const v = localStorage.getItem(k); return v ? (JSON.parse(v) as T) : def; } catch { return def; }
}
function keep(k: string, v: unknown) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* private mode */ } }

/** ISO week number (for the week view's title). */
function isoWeek(d: Date): number {
  const t = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
  const day = t.getUTCDay() || 7;
  t.setUTCDate(t.getUTCDate() + 4 - day);
  return Math.ceil(((t.getTime() - Date.UTC(t.getUTCFullYear(), 0, 1)) / 86_400_000 + 1) / 7);
}

/** The agenda's range in one format: "26. Nov. – 25. Dez. 2026" (the year
    on both ends only when they differ). */
function agendaTitle(a: Date, b: Date, t: ReturnType<typeof useT>): string {
  const sameYear = a.getFullYear() === b.getFullYear();
  const end = t.date(b, { day: "numeric", month: "short", year: "numeric" });
  return `${t.date(a, sameYear ? { day: "numeric", month: "short" } : { day: "numeric", month: "short", year: "numeric" })} – ${end}`;
}

/** The calendar: month, week and day views, an agenda list (default on phones), CalDAV-synced.
    Sealed accounts read and write through the sealed store (backend.ts): decrypted in this tab, encrypted before they leave it. */
export function CalendarPage() {
  const user = useUser();
  const [backend, setBackend] = useState<CalendarBackend | null>(null);
  const [modeError, setModeError] = useState<string | null>(null);
  const [keys, setKeys] = useState(0);
  useEffect(() => onKeyringChange(() => setKeys(n => n + 1)), []);
  useEffect(() => { setCalendarUser(user.email); }, [user.email]);
  useEffect(() => { calendarBackend().then(setBackend, e => setModeError(errorMessage(e))); }, []);
  const t = useT();
  if (!backend) {
    return (
      <AppPage title={t("nav.calendar")}>
        <div className="cal">
          {modeError ? <Alert tone="error">{modeError}</Alert> : <div className="btn-row cal-loading"><Spinner /><span className="muted">{t("cal.loading")}</span></div>}
        </div>
      </AppPage>
    );
  }
  return (
    <CalendarBackendContext.Provider value={backend}>
      <Calendar key={keys} />
    </CalendarBackendContext.Provider>
  );
}

function useProgress(b: CalendarBackend): LoadProgress | null {
  const [p, setP] = useState<LoadProgress | null>(null);
  useEffect(() => b.onProgress(setP), [b]);
  return p;
}

function Calendar() {
  const backend = useCalendarBackend();
  // Sealed calendars are read and written with davcore.wasm; without WebAssembly only a notice explains why.
  const noWasm = backend.sealed && !wasmAvailable();
  const progress = useProgress(backend);
  const t = useT();
  const toast = useToast();
  const [view, setViewState] = useState<View>(() => (isPhone() ? "agenda" : load<View>(VIEW_KEY, "week")));
  const [anchor, setAnchor] = useState(() => new Date());
  const [cals, setCals] = useState<CalendarInfo[] | null>(null);
  const [hidden, setHidden] = useState<number[]>(() => load<number[]>(HIDDEN_KEY, []));
  const [items, setItems] = useState<Occurrence[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<DialogState | null>(null);
  const [calDialog, setCalDialog] = useState<CalendarInfo | "new" | null>(null);
  const [importing, setImporting] = useState<{ calendarId?: number } | null>(null);
  // Events whose repeats the server stopped expanding (its budget ran out).
  const [incomplete, setIncomplete] = useState<number[]>([]);
  // Sealed: the tab has no key yet; and events it cannot open.
  const [locked, setLocked] = useState(false);
  const [lockedCount, setLockedCount] = useState(0);
  const seq = useRef(0);

  const setView = (v: View) => { setViewState(v); if (!isPhone()) keep(VIEW_KEY, v); };
  const { from, to } = useMemo(() => viewRange(view, anchor), [view, anchor]);

  const fail = useCallback((e: unknown) => {
    if (isApiError(e, "mailbox_locked")) setLocked(true);
    else setError(errorMessage(e));
  }, []);
  const loadCals = useCallback(() => backend.calendars().then(r => { setCals(r); setLockedCount(backend.locked()); }, fail), [backend, fail]);
  const loadEvents = useCallback(async () => {
    const n = ++seq.current;
    try {
      const r = await backend.events(from.toISOString(), to.toISOString(), TZ);
      if (n === seq.current) { setItems(r.items); setIncomplete(r.truncated ? r.incomplete ?? [] : []); setError(null); setLocked(false); }
    } catch (e) { if (n === seq.current) fail(e); }
  }, [backend, from, to, fail]);

  useEffect(() => { void loadCals(); }, [loadCals]);
  useEffect(() => { void loadEvents(); }, [loadEvents]);
  // Booking pages with busy times (features/booking/freebusy.ts): sent once the calendar has loaded, and again after every change below.
  const synced = useRef(false);
  useEffect(() => { if (items && !synced.current) { synced.current = true; scheduleFreeBusySync(); } }, [items]);
  // Changes from phones and other CalDAV clients show up without a reload (sealed: only what changed is fetched and decrypted).
  useServerEvents(() => { void backend.refresh().then(() => { void loadEvents(); void loadCals(); scheduleFreeBusySync(); }, fail); }, ["dav.changed"]);
  const unlock = () => void requestUnlock().then(ok => { if (ok) { setLocked(false); setError(null); } });

  const colors = useMemo(() => new Map((cals ?? []).map(c => [c.id, cssColor(c.color)])), [cals]);
  const colorOf = useCallback((id: number) => colors.get(id) ?? "#3b82f6", [colors]);
  const placed = useMemo(() => (items ?? []).filter(o => !hidden.includes(o.calendarId)).map(place), [items, hidden]);
  const visibleCals = (cals ?? []).filter(c => !hidden.includes(c.id));
  const defaultCal = visibleCals[0]?.id ?? cals?.[0]?.id;

  const toggle = (id: number) => setHidden(h => { const n = h.includes(id) ? h.filter(x => x !== id) : [...h, id]; keep(HIDDEN_KEY, n); return n; });
  const create = useCallback((start: Date, end: Date, allDay: boolean) => setDialog({ mode: "new", start, end, allDay, calendarId: defaultCal }), [defaultCal]);
  const createNow = useCallback(() => {
    const base = view === "day" || view === "week" ? anchor : new Date();
    const s = new Date(base.getFullYear(), base.getMonth(), base.getDate(), new Date().getHours() + 1);
    create(s, new Date(s.getTime() + 3_600_000), false);
  }, [anchor, view, create]);
  const open = (p: Placed) => setDialog({ mode: "edit", occ: p });
  const pickDay = (d: Date) => { setAnchor(d); setView("day"); };

  // Keyboard, as in mail: n (or c) new, t today, ← → back/forward, m w d a views.
  const keys = useRef<(e: KeyboardEvent) => void>(() => {});
  keys.current = (e: KeyboardEvent) => {
    const el = e.target as HTMLElement | null;
    if (e.ctrlKey || e.metaKey || e.altKey || dialog || calDialog || importing) return;
    if (el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))) return;
    if (document.querySelector("dialog[open]")) return;
    const v = VIEWS.find(x => x.key === e.key);
    switch (e.key) {
      case "n": case "c": createNow(); break;
      case "t": setAnchor(new Date()); break;
      case "ArrowLeft": case "j": setAnchor(a => step(view, a, -1)); break;
      case "ArrowRight": case "k": setAnchor(a => step(view, a, 1)); break;
      default: if (v) { setView(v.id); break; } return;
    }
    e.preventDefault();
  };
  useEffect(() => {
    const h = (e: KeyboardEvent) => keys.current(e);
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);

  const title = view === "month" ? t.date(anchor, { month: "long", year: "numeric" })
    : view === "week" ? `${t.date(from, { month: "long", year: "numeric" })} · ${t("cal.weekNo", { n: isoWeek(from) })}`
      : view === "day" ? t.date(anchor, { weekday: "long", day: "numeric", month: "long", year: "numeric" })
        : agendaTitle(from, addDays(to, -1), t);

  const weekDays = useMemo(() => Array.from({ length: 7 }, (_, i) => addDays(startOfWeek(anchor), i)), [anchor]);
  const dayOnly = useMemo(() => [new Date(anchor.getFullYear(), anchor.getMonth(), anchor.getDate())], [anchor]);
  const common = { items: placed, colorOf, onOpen: open };

  return (
    <AppPage title={t("nav.calendar")}>
      <div className="cal">
        <div className="cal-bar">
          <h1 className="cal-title" title={title}>{title}</h1>
          <div className="cal-nav">
            <Button square size="sm" icon="chevron-left" aria-label={t("cal.prev")} tooltip={t("cal.prev")} onClick={() => setAnchor(a => step(view, a, -1))} />
            <Button size="sm" onClick={() => setAnchor(new Date())}>{t("cal.today")}</Button>
            <Button square size="sm" icon="chevron-right" aria-label={t("cal.next")} tooltip={t("cal.next")} onClick={() => setAnchor(a => step(view, a, 1))} />
          </div>
          <div className="segmented cal-views" role="radiogroup" aria-label={t("cal.view")}>
            {VIEWS.map(v => (
              <label key={v.id} className={cx(v.id === "week" && "cal-hide-phone")}>
                <input type="radio" name="cal-view" value={v.id} checked={view === v.id} onChange={() => setView(v.id)} />
                <span>{t(v.label)}</span>
              </label>
            ))}
          </div>
          <Button variant="primary" icon="plus" size="sm" className="cal-new" disabled={noWasm} onClick={createNow}>{t("cal.new")}</Button>
        </div>

        <div className="cal-cals" role="group" aria-label={t("cals.label")}>
          {(cals ?? []).map(c => (
            <span key={c.id} className="cal-cal" style={{ "--c": cssColor(c.color) } as CSSProperties}>
              <label>
                <input type="checkbox" checked={!hidden.includes(c.id)} onChange={() => toggle(c.id)} aria-label={t("cals.show", { name: calendarName(c, t) })} />
                <i aria-hidden="true" />
                <span title={calendarName(c, t)}>{calendarName(c, t)}</span>
              </label>
              <button type="button" className="cal-cal-edit" aria-label={t("cals.edit")} title={t("cals.edit")} onClick={() => setCalDialog(c)}>⋯</button>
            </span>
          ))}
          <Button size="sm" variant="plain" icon="plus" onClick={() => setCalDialog("new")}>{t("cals.new")}</Button>
          {cals && cals.length > 0 && <Button size="sm" variant="plain" icon="upload" disabled={noWasm} onClick={() => setImporting({})}>{t("cals.import")}</Button>}
          <ButtonLink size="sm" variant="plain" icon="clock" to="/settings/booking">{t("nav.booking")}</ButtonLink>
        </div>

        {noWasm && <Alert tone="warn" icon="lock">{t("wasm.needed")}</Alert>}
        {error && <Alert tone="error">{error}</Alert>}
        {locked && (
          <Alert icon="lock" stack>
            <div className="cal-locked">
              <span>{t("sealed.unlockText")}</span>
              <Button size="sm" variant="primary" icon="key" onClick={unlock}>{t("sealed.unlock")}</Button>
            </div>
          </Alert>
        )}
        {lockedCount > 0 && <Alert icon="lock">{t("sealed.locked", { count: lockedCount })}</Alert>}
        {!noWasm && <PendingBookings onChanged={() => { void loadEvents(); void loadCals(); }} />}
        <div className={cx("cal-view", `cal-view-${view}`)} aria-busy={!items}>
          {!items && !error ? !locked && (
            <div className="btn-row cal-loading" role="status">
              <Spinner />
              <span className="muted">{progress ? t("sealed.decrypting", { done: progress.done, total: progress.total }) : t("cal.loading")}</span>
            </div>
          )
            : view === "month" ? <MonthView {...common} anchor={anchor} onPickDay={pickDay}
              onCreate={d => (isPhone() ? pickDay(d) : create(new Date(d.getFullYear(), d.getMonth(), d.getDate(), 9), new Date(d.getFullYear(), d.getMonth(), d.getDate(), 10), false))} />
              : view === "week" ? <TimeGrid {...common} days={weekDays} onCreate={create} onPickDay={pickDay} />
                : view === "day" ? <TimeGrid {...common} days={dayOnly} onCreate={create} onPickDay={() => {}} />
                  : <AgendaView {...common} from={from} />}
        </div>
        {items && <IncompleteNote ids={incomplete} items={items} hidden={hidden} />}
        <KeyHints />
        <SyncPanel />
      </div>
      {dialog && cals && (
        <EventDialog state={dialog} calendars={cals} onClose={() => setDialog(null)} onSaved={() => { setDialog(null); void loadEvents(); void loadCals(); scheduleFreeBusySync(); }} />
      )}
      {calDialog && (
        <CalendarDialog cal={calDialog === "new" ? null : calDialog} onClose={() => setCalDialog(null)}
          onSaved={() => { setCalDialog(null); void loadCals(); void loadEvents(); scheduleFreeBusySync(); toast(t("cals.saved")); }}
          onImport={c => { setCalDialog(null); setImporting({ calendarId: c.id }); }} />
      )}
      {importing && cals && (
        <ImportDialog calendars={cals} calendarId={importing.calendarId} onClose={() => setImporting(null)} onDone={() => { void loadEvents(); void loadCals(); scheduleFreeBusySync(); }} />
      )}
    </AppPage>
  );
}

/** A quiet line under the view when the server left out some repeats of
    very busy series (GET /api/calendar/events: truncated, incomplete). */
function IncompleteNote({ ids, items, hidden }: { ids: number[]; items: Occurrence[]; hidden: number[] }) {
  const t = useT();
  const shown = ids.filter(id => !items.some(o => o.id === id && hidden.includes(o.calendarId)));
  if (shown.length === 0) return null;
  const names = [...new Set(shown.map(id => items.find(o => o.id === id)?.title || t("cal.noTitle")))];
  const list = names.slice(0, 3).map(name => t("cal.quoted", { name })).join(", ") + (names.length > 3 ? " …" : "");
  return <p className="cal-note" role="status">{t("cal.incomplete", { count: shown.length, names: list })}</p>;
}

function KeyHints() {
  const t = useT();
  const keys: Array<[string, string]> = [["n", t("keys.new")], ["t", t("keys.today")], ["← →", t("keys.move")], ["m w d a", t("keys.views")]];
  return (
    <dl className="cal-keys cal-hide-phone" aria-label={t("keys.label")}>
      {keys.map(([k, v]) => <div key={k}><dt><kbd>{k}</kbd></dt><dd>{v}</dd></div>)}
    </dl>
  );
}

// ---------------------------------------------------------------- calendars

const SWATCHES = ["#3B82F6", "#10B981", "#F59E0B", "#EF4444", "#8B5CF6", "#EC4899", "#14B8A6", "#A3A3A3"];

function CalendarDialog({ cal, onClose, onSaved, onImport }: {
  cal: CalendarInfo | null; onClose: () => void; onSaved: () => void; onImport: (c: CalendarInfo) => void;
}) {
  const backend = useCalendarBackend();
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const shown = cal ? calendarName(cal, t) : "";
  const [name, setName] = useState(shown);
  const [color, setColor] = useState(cssColor(cal?.color ?? SWATCHES[1]).toUpperCase());
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      // The default calendar keeps its stored name unless the user typed a new one.
      if (cal) await backend.updateCalendar(cal, { displayName: name.trim() === shown ? undefined : name.trim(), color });
      else await backend.createCalendar(name.trim(), color);
      onSaved();
    } catch (e2) { toast.error(e2); } finally { setBusy(false); }
  }
  async function exportIcs() {
    if (!cal) return;
    setExporting(true);
    try {
      const skipped = await backend.exportCalendar(cal);
      if (skipped) toast(t("sealed.exportSkipped", { count: skipped }));
    } catch (e2) { toast.error(e2); } finally { setExporting(false); }
  }
  async function remove() {
    if (!cal) return;
    if (!(await confirm({ title: t("cals.deleteTitle", { name: shown }), body: t("cals.deleteBody", { count: cal.count }), ok: t("action.delete") }))) return;
    try {
      await backend.deleteCalendar(cal);
      toast(t("cals.deleted"));
      onSaved();
    } catch (e2) { toast.error(e2); }
  }
  return (
    <Dialog open onClose={onClose} title={cal ? t("cals.edit") : t("cals.new")}
      actions={<>
        <Button onClick={onClose}>{t("action.cancel")}</Button>
        {cal && <Button variant="danger" icon="trash" onClick={() => void remove()}>{t("action.delete")}</Button>}
        <Button type="submit" form="cal-cal-form" variant="primary" loading={busy} disabled={!name.trim()}>{t("action.save")}</Button>
      </>}>
      <form id="cal-cal-form" className="stack" onSubmit={e => void save(e)}>
        <Field label={t("cals.name")}><Input value={name} onChange={e => setName(e.target.value)} data-autofocus maxLength={200} /></Field>
        <Field label={t("cals.color")}>
          <div className="cal-swatches" role="radiogroup" aria-label={t("cals.color")}>
            {SWATCHES.map(s => (
              <button key={s} type="button" role="radio" aria-checked={color === s} aria-label={s} className={cx("cal-swatch", color === s && "is-on")}
                style={{ background: s }} onClick={() => setColor(s)} />
            ))}
            <input type="color" value={color.toLowerCase()} onChange={e => setColor(e.target.value.toUpperCase())} aria-label={t("cals.color")} />
          </div>
        </Field>
        {cal && (
          // Not a <Field> (a label): a click on its text would press the first button.
          <div className="field" role="group" aria-labelledby="cal-file-label">
            <span className="label" id="cal-file-label">{t("cals.file")}</span>
            <div className="cal-file-row">
              <Button size="sm" icon="download" loading={exporting} onClick={() => void exportIcs()}>{t("cals.export")}</Button>
              <Button size="sm" icon="upload" onClick={() => onImport(cal)}>{t("cals.import")}</Button>
            </div>
          </div>
        )}
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- sync

function SyncPanel() {
  const t = useT();
  const toast = useToast();
  const [info, setInfo] = useState<DavInfo | null>(null);
  useEffect(() => { api.get<DavInfo>("/api/contacts/dav").then(setInfo, () => setInfo(null)); }, []);
  if (!info) return null;
  const copy = (s: string) => { void navigator.clipboard?.writeText(s).then(() => toast(t("sync.copied"))); };
  const row = (label: string, v: string) => (
    <div className="cal-sync-row">
      <span className="muted">{label}</span>
      <code>{v}</code>
      <Button square size="sm" variant="plain" icon="copy" aria-label={`${label}: ${t("action.copy")}`} tooltip={t("action.copy")} onClick={() => copy(v)} />
    </div>
  );
  return (
    <Panel className="cal-sync">
      <PanelHead title={t("sync.title")} icon="phone" />
      <p className="muted">{t("sync.text")}</p>
      {row(t("sync.server"), info.server)}
      {row(t("sync.home"), info.caldavUrl)}
      {row(t("sync.username"), info.username)}
      <p><ButtonLink size="sm" icon="key" to="/settings/security">{t("sync.appPasswords")}</ButtonLink></p>
    </Panel>
  );
}

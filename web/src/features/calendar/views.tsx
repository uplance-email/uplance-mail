// The calendar's views: month grid, week/day time grid (click or drag to
// create), and the agenda list (the default on phones).

import { useEffect, useMemo, useRef, useState, type CSSProperties, type PointerEvent as RPointerEvent } from "react";
import { EmptyState } from "@/components/ui";
import { cx } from "@/lib/cx";
import { addDays, hm, layoutDay, onDay, sameDay, spansDays, startOfMonth, startOfWeek, wallFraction, type Placed } from "./dates";
import { useT } from "./i18n";

const HOUR = 48; // px per hour in the time grid
const SLOT = 30; // minutes a click or drag snaps to

type Common = {
  items: Placed[];
  colorOf: (calendarId: number) => string;
  onOpen: (p: Placed) => void;
};

function chipStyle(color: string): CSSProperties { return { "--c": color } as CSSProperties; }

/** The full title, time and place, for the tooltip of a cut-off event. */
function evTip(p: Placed, t: ReturnType<typeof useT>, time = false): string {
  return [p.title || t("cal.noTitle"), time && !p.allDay ? `${t.date(p.s, "time")}–${t.date(p.e, "time")}` : "", p.location].filter(Boolean).join("\n");
}

function EventChip({ p, color, onOpen, showTime }: { p: Placed; color: string; onOpen: (p: Placed) => void; showTime?: boolean }) {
  const t = useT();
  return (
    <button type="button" className={cx("cal-chip-ev", p.allDay && "is-allday", p.invitation && "is-invite")} style={chipStyle(color)}
      onClick={e => { e.stopPropagation(); onOpen(p); }} title={p.title || t("cal.noTitle")}>
      {showTime && !p.allDay && <span className="cal-chip-time">{t.date(p.s, "time")}</span>}
      <span className="cal-chip-title">{p.title || t("cal.noTitle")}</span>
    </button>
  );
}

// ---------------------------------------------------------------- month

export function MonthView({ anchor, items, colorOf, onOpen, onCreate, onPickDay }: Common & {
  anchor: Date; onCreate: (day: Date) => void; onPickDay: (day: Date) => void;
}) {
  const t = useT();
  const first = startOfWeek(startOfMonth(anchor));
  const days = Array.from({ length: 42 }, (_, i) => addDays(first, i));
  const today = new Date();
  const month = anchor.getMonth();
  const MAX = 3;
  return (
    <div className="cal-month" role="grid" aria-label={t.date(anchor, { month: "long", year: "numeric" })}>
      <div className="cal-month-head" role="row">
        {days.slice(0, 7).map(d => <div key={d.getDay()} role="columnheader">{t.date(d, { weekday: "short" })}</div>)}
      </div>
      <div className="cal-month-grid">
        {days.map(d => {
          const evs = items.filter(p => onDay(p, d)).sort((a, b) => Number(b.allDay) - Number(a.allDay) || a.s.getTime() - b.s.getTime());
          return (
            <div key={d.getTime()} role="gridcell" className={cx("cal-cell", d.getMonth() !== month && "is-other", sameDay(d, today) && "is-today")}
              onClick={() => onCreate(d)}>
              <button type="button" className="cal-cell-day" onClick={e => { e.stopPropagation(); onPickDay(d); }} aria-label={t.date(d, "longDate")}>
                <span>{d.getDate()}</span>
              </button>
              <div className="cal-cell-evs">
                {evs.slice(0, MAX).map(p => <EventChip key={p.key} p={p} color={colorOf(p.calendarId)} onOpen={onOpen} showTime />)}
                {evs.length > MAX && (
                  <button type="button" className="cal-more" onClick={e => { e.stopPropagation(); onPickDay(d); }}>
                    {t("cal.more", { count: evs.length - MAX })}
                  </button>
                )}
              </div>
              {evs.length > 0 && <span className="cal-dots" aria-hidden="true">{evs.slice(0, 4).map(p => <i key={p.key} style={{ background: colorOf(p.calendarId) }} />)}</span>}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- week / day

type Drag = { day: Date; a: number; b: number; moved: boolean };

export function TimeGrid({ days, items, colorOf, onOpen, onCreate, onPickDay }: Common & {
  days: Date[]; onCreate: (start: Date, end: Date, allDay: boolean) => void; onPickDay: (day: Date) => void;
}) {
  const t = useT();
  const scroller = useRef<HTMLDivElement>(null);
  const [drag, setDrag] = useState<Drag | null>(null);
  const [now, setNow] = useState(() => new Date());
  useEffect(() => { const id = setInterval(() => setNow(new Date()), 60_000); return () => clearInterval(id); }, []);
  // Open at about 07:00 (half an hour above, so its label is not cut off):
  // inside the grid's own scroller on large screens, else by scrolling the
  // page (one scroller) until 07:00 is just under the sticky day names.
  const morning = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const sc = scroller.current;
    if (!sc) return;
    if (sc.scrollHeight > sc.clientHeight + 1 && getComputedStyle(sc).overflowY !== "visible") { sc.scrollTop = 7 * HOUR - HOUR / 2; return; }
    morning.current?.scrollIntoView({ block: "start" });
  }, []);

  const allDay = items.filter(spansDays);
  const timed = items.filter(p => !spansDays(p));
  const layouts = useMemo(() => days.map(d => layoutDay(timed.filter(p => onDay(p, d)), d)), [days, timed]);

  const minutesAt = (e: RPointerEvent<HTMLDivElement>, round: (x: number) => number) => {
    const r = e.currentTarget.getBoundingClientRect();
    const m = ((e.clientY - r.top) / HOUR) * 60;
    return Math.max(0, Math.min(24 * 60, round(m / SLOT) * SLOT));
  };
  const down = (day: Date) => (e: RPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || (e.target as HTMLElement).closest(".cal-ev")) return;
    const a = Math.min(minutesAt(e, Math.floor), 24 * 60 - SLOT);
    e.currentTarget.setPointerCapture(e.pointerId);
    setDrag({ day, a, b: a + SLOT, moved: false });
  };
  const move = (e: RPointerEvent<HTMLDivElement>) => {
    if (!drag) return;
    const b = Math.max(drag.a + SLOT, minutesAt(e, Math.ceil));
    if (b !== drag.b) setDrag({ ...drag, b, moved: true });
  };
  const up = () => {
    if (!drag) return;
    const s = new Date(drag.day.getTime()); s.setHours(0, drag.a);
    const e = new Date(drag.day.getTime()); e.setHours(0, drag.moved ? drag.b : Math.min(drag.a + 60, 24 * 60));
    setDrag(null);
    onCreate(s, e, false);
  };

  return (
    <div className={cx("tg", days.length === 1 && "tg-one")} style={{ "--days": days.length } as CSSProperties}>
      <div className="tg-head">
        <div className="tg-gutter" />
        {days.map(d => (
          <button type="button" key={d.getTime()} className={cx("tg-dayname", sameDay(d, now) && "is-today")} onClick={() => onPickDay(d)}>
            <span>{t.date(d, { weekday: "short" })}</span> <b>{d.getDate()}</b>
          </button>
        ))}
      </div>
      <div className="tg-allday">
        <div className="tg-gutter">{t("cal.allDay")}</div>
        {days.map(d => (
          <div key={d.getTime()} className="tg-allday-col" onClick={() => onCreate(d, addDays(d, 1), true)}>
            {allDay.filter(p => onDay(p, d)).map(p => <EventChip key={p.key} p={p} color={colorOf(p.calendarId)} onOpen={onOpen} />)}
          </div>
        ))}
      </div>
      <div className="tg-scroll" ref={scroller}>
        <div className="tg-body" style={{ height: 24 * HOUR }}>
          <div ref={morning} className="tg-morning" style={{ top: 7 * HOUR - HOUR / 2 }} aria-hidden="true" />
          <div className="tg-gutter tg-hours" aria-hidden="true">
            {Array.from({ length: 24 }, (_, h) => <span key={h} style={{ top: h * HOUR }}>{h ? t.date(new Date(2000, 0, 1, h), "time") : ""}</span>)}
          </div>
          {days.map((d, i) => (
            <div key={d.getTime()} className="tg-col" onPointerDown={down(d)} onPointerMove={move} onPointerUp={up} onPointerCancel={() => setDrag(null)}>
              {layouts[i].map(({ p, top, height, col, cols }) => {
                // Up to about 40 minutes: one line, the title first (cut with
                // an ellipsis), then only the start time, smaller.
                const short = height * 24 * HOUR < 34;
                return (
                  <button type="button" key={p.key} className={cx("cal-ev", p.invitation && "is-invite", short && "is-short")} onClick={() => onOpen(p)}
                    title={evTip(p, t, true)}
                    style={{ ...chipStyle(colorOf(p.calendarId)), top: `${top * 100}%`, height: `${height * 100}%`, "--col": col, "--cols": cols } as CSSProperties}>
                    <span className="cal-ev-title">{p.title || t("cal.noTitle")}</span>
                    <span className="cal-ev-time">{short ? t.date(p.s, "time") : <>{t.date(p.s, "time")}–{t.date(p.e, "time")}{p.location ? ` · ${p.location}` : ""}</>}</span>
                  </button>
                );
              })}
              {drag && sameDay(drag.day, d) && (
                <div className="tg-drag" style={{ top: (drag.a / 60) * HOUR, height: ((drag.b - drag.a) / 60) * HOUR }}>
                  {hm(new Date(2000, 0, 1, 0, drag.a))}–{hm(new Date(2000, 0, 1, 0, drag.b))}
                </div>
              )}
              {sameDay(d, now) && <div className="tg-now" style={{ top: wallFraction(now) * 24 * HOUR }} />}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- agenda

export function AgendaView({ from, items, colorOf, onOpen }: Common & { from: Date }) {
  const t = useT();
  const days = Array.from({ length: 30 }, (_, i) => addDays(from, i));
  const groups = days.map(d => ({ d, evs: items.filter(p => onDay(p, d)).sort((a, b) => Number(b.allDay) - Number(a.allDay) || a.s.getTime() - b.s.getTime()) }))
    .filter(g => g.evs.length > 0);
  if (!groups.length) return <EmptyState icon="clock" title={t("cal.agendaEmptyTitle")}>{t("cal.agendaEmpty")}</EmptyState>;
  const today = new Date();
  return (
    <ol className="cal-agenda">
      {groups.map(({ d, evs }) => (
        <li key={d.getTime()} className={cx("cal-agenda-day", sameDay(d, today) && "is-today")}>
          <h3><b>{d.getDate()}</b><span>{t.date(d, { weekday: "long" })}<small>{t.date(d, { month: "long", year: "numeric" })}</small></span></h3>
          <ul>
            {evs.map(p => (
              <li key={p.key}>
                <button type="button" className="cal-agenda-ev" onClick={() => onOpen(p)} style={chipStyle(colorOf(p.calendarId))} title={evTip(p, t)}>
                  <span className="cal-agenda-time">
                    {p.allDay || spansDays(p) ? t("cal.allDay") : <>{t.date(p.s, "time")}<small>{t.date(p.e, "time")}</small></>}
                  </span>
                  <span className="cal-agenda-main">
                    <b>{p.title || t("cal.noTitle")}</b>
                    {(p.location || p.recurring || p.invitation) && (
                      <small>{[p.location, p.recurring ? t("cal.repeats") : "", p.invitation ? t("cal.invite") : ""].filter(Boolean).join(" · ")}</small>
                    )}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ol>
  );
}

// Bookkeeping (route /admin/books, the owner only): the whole Stripe
// account's bookings for a month or a year, the summary, the
// Kleinunternehmer status and the CSV downloads. Mirrors internal/books;
// every download is audited there ("books.export").

import { Fragment, useMemo, useState } from "react";
import { api, withAccount } from "@/api";
import { Alert, Chip, Meter, Panel, PanelHead, Segmented, Select, Spinner } from "@/components/ui";
import { useLocale, type Locale } from "@/i18n";
import { useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import type { BooksCheck, BooksReport, BooksState, BooksSummary } from "./types";
import "../mail.css";
import "./books.css";
import { useT } from "./i18n";

type Mode = "month" | "year";

function euro(locale: Locale, cents: number): string {
  return new Intl.NumberFormat(locale, { style: "currency", currency: "EUR" }).format(cents / 100);
}

/** A month key "YYYY-MM" (a year report has "YYYY"). */
function isMonthKey(key: string): boolean {
  return /^\d{4}-(0[1-9]|1[0-2])$/.test(key);
}

function monthLabel(locale: Locale, key: string): string {
  if (!isMonthKey(key)) return key; // a year, or something unexpected: never throw while rendering
  const [y, m] = key.split("-").map(Number);
  return new Intl.DateTimeFormat(locale, { month: "long", year: "numeric", timeZone: "UTC" }).format(new Date(Date.UTC(y, m - 1, 1)));
}

/** The last 24 months, newest first, from the server's current month (Berlin). */
function monthsUpTo(current: string): string[] {
  const [y, m] = current.split("-").map(Number);
  const out: string[] = [];
  for (let i = 0; i < 24; i++) {
    const d = new Date(Date.UTC(y, m - 1 - i, 1));
    out.push(`${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`);
  }
  return out;
}

function previousMonth(current: string): string {
  return monthsUpTo(current)[1];
}

export function BooksPage() {
  const t = useT();
  const st = useLoad(signal => api.get<BooksState>("/api/admin/books", { signal }), []);
  const s = st.data;
  return (
    <AdminFrame title={t("page.title")} text={t("page.text")}>
      {st.error && <Alert tone="error">{st.error}</Alert>}
      {!s ? (st.loading && <Panel><div className="btn-row"><Spinner /><span className="muted">{t("word.loading")}</span></div></Panel>)
        : s.configured ? <Configured s={s} /> : <NotConfigured s={s} />}
    </AdminFrame>
  );
}

function NotConfigured({ s }: { s: BooksState }) {
  const t = useT();
  return (
    <Panel>
      <PanelHead title={t("setup.title")} icon="alert" />
      <div className="stack">
        <p className="muted">{t("setup.text")}</p>
        <p className="mono bk-key">{s.env}=rk_live_…</p>
        {s.problems.length > 0 && (
          <Alert tone="error" stack>
            <b>{t("setup.problems")}</b>
            {s.problems.map((p, i) => <Fragment key={i}><br />{p}</Fragment>)}
          </Alert>
        )}
      </div>
    </Panel>
  );
}

function Configured({ s }: { s: BooksState }) {
  const t = useT();
  const locale = useLocale();
  const [mode, setMode] = useState<Mode>("month");
  const [month, setMonth] = useState(() => previousMonth(s.current));
  const year0 = Number(s.current.slice(0, 4));
  const [year, setYear] = useState(String(year0));
  const current = s.current;
  const months = useMemo(() => monthsUpTo(current), [current]);
  const years = useMemo(() => Array.from({ length: 11 }, (_, i) => String(year0 - i)), [year0]);
  const stored = useMemo(() => new Set(s.months), [s.months]);
  const period = mode === "month" ? month : year;
  const rep = useLoad(signal => api.get<BooksReport>(`/api/admin/books/report?period=${encodeURIComponent(period)}`, { signal }), [period]);
  const q = `period=${encodeURIComponent(period)}`;

  return (
    <>
      <Panel>
        <PanelHead title={t("pick.label")} icon="calendar"
          aside={s.mode && <Chip tone={s.mode === "live" ? "ok" : "pending"}>{s.mode === "live" ? t("state.live") : t("state.test")}</Chip>} />
        <div className="stack">
          <div className="bk-pick">
            <Segmented<Mode> name="books-mode" value={mode} onChange={setMode} label={t("pick.label")}
              options={[{ value: "month", label: t("pick.month") }, { value: "year", label: t("pick.year") }]} />
            {mode === "month" ? (
              <Select aria-label={t("pick.month")} value={month} onChange={e => setMonth(e.target.value)}
                options={months.map(m => ({ value: m, label: monthLabel(locale, m) + (stored.has(m) ? ` · ${t("pick.stored")}` : "") }))} />
            ) : (
              <Select aria-label={t("pick.year")} value={year} onChange={e => setYear(e.target.value)} options={years.map(y => ({ value: y, label: y }))} />
            )}
          </div>
          <div className="btn-row">
            <a className="btn" href={withAccount(`/api/admin/books/journal.csv?${q}`)} download>{t("dl.journal")}</a>
            <a className="btn btn-ghost" href={withAccount(`/api/admin/books/summary.csv?${q}`)} download>{t("dl.summary")}</a>
          </div>
          {s.problems.length > 0 && (
            <Alert tone="warn" stack>
              <b>{t("state.problems")}</b>
              {s.problems.map((p, i) => <Fragment key={i}><br />{p}</Fragment>)}
            </Alert>
          )}
          {!s.reportsStored && <Alert tone="warn">{t("state.notLive")}</Alert>}
          {s.otherModeRows > 0 && <Alert tone="info">{t("state.otherMode", { count: s.otherModeRows })}</Alert>}
          {s.reportsStored && <p className="muted">{s.lastRun ? t("state.lastRun", { month: monthLabel(locale, s.lastRun) }) : t("state.noRun")}</p>}
        </div>
      </Panel>
      {rep.error && <Alert tone="error">{rep.error}</Alert>}
      {!rep.data ? (rep.loading && <Panel><div className="btn-row"><Spinner /><span className="muted">{t("word.loading")}</span></div></Panel>)
        : <Report r={rep.data} month={isMonthKey(rep.data.period)} />}
    </>
  );
}

function Report({ r, month }: { r: BooksReport; month: boolean }) {
  const t = useT();
  const locale = useLocale();
  const rows = (x: BooksSummary): Array<[string, number, boolean?]> => [
    [t("sum.revenue"), x.revenue],
    [t("sum.refunds"), x.revenueRefunds, true],
    [t("sum.disputes"), x.revenueDisputes, true],
    [t("sum.netRevenue"), x.netRevenue],
    [t("sum.support"), x.netSupport],
    [t("sum.other"), x.other],
    [t("sum.paymentFees"), x.paymentFees],
    [t("sum.stripeFees"), x.stripeFees],
    [t("sum.balance"), x.balance],
    [t("sum.payouts"), x.payouts],
  ];
  const a = rows(r.summary);
  const showYtd = month && !!r.ytd;
  const b = r.ytd ? rows(r.ytd) : a;
  const head = month ? monthLabel(locale, r.period) : r.period;
  return (
    <>
      <Panel>
        <PanelHead title={t("sum.title")} icon="chart" />
        <div className="stack">
          {!r.complete && <Alert tone="info">{t("state.running")}</Alert>}
          {r.stored && <p className="muted">{t("state.stored")}</p>}
          <table className="bk-sum">
            <thead>
              <tr><th></th><th>{head}</th>{showYtd && <th>{t("sum.ytd")}</th>}</tr>
            </thead>
            <tbody>
              {a.map(([label, v, sub], i) => (
                <tr key={i} className={sub ? "bk-sub" : undefined}>
                  <td>{label}</td>
                  <td data-label={head}>{euro(locale, v)}</td>
                  {showYtd && <td data-label={t("sum.ytd")}>{euro(locale, b[i][1])}</td>}
                </tr>
              ))}
              <tr>
                <td>{t("sum.count")}</td>
                <td data-label={head}>{t.number(r.summary.count)}</td>
                {showYtd && r.ytd && <td data-label={t("sum.ytd")}>{t.number(r.ytd.count)}</td>}
              </tr>
            </tbody>
          </table>
          {r.summary.otherCurrencies > 0 && <Alert tone="warn">{t("sum.otherCurrencies", { count: r.summary.otherCurrencies })}</Alert>}
        </div>
      </Panel>
      <Panel>
        <PanelHead title={t("ku.title")} icon="shield" />
        <div className="stack">
          <p className="muted">{t("ku.text")}</p>
          {r.status.checks.map(c => <CheckRow key={c.name} c={c} />)}
          <p className="muted">{t("ku.advice")}</p>
        </div>
      </Panel>
      <Panel>
        <PanelHead title={t("note.title")} icon="file" />
        <ul className="bk-notes">
          <li>{t("note.cash")}</li>
          <li>{t("note.fees")}</li>
          <li>{t("note.scope")}</li>
        </ul>
      </Panel>
    </>
  );
}

function CheckRow({ c }: { c: BooksCheck }) {
  const t = useT();
  const locale = useLocale();
  const tone = c.state === "exceeded" ? "denied" : c.state === "approaching" ? "pending" : "ok";
  return (
    <div className="bk-check">
      <div className="bk-check-head">
        <b>{t(`ku.${c.name}`, { year: c.year })}</b>
        <Chip tone={tone}>{t("ku.of", { amount: euro(locale, c.amount), limit: euro(locale, c.limit), percent: t.number(c.percent) })}</Chip>
      </div>
      <Meter value={Math.min(c.percent, 100)} warnAt={80} fullAt={100} />
      <p className="muted">{t(`ku.${c.name}.${c.state}`)}</p>
    </div>
  );
}

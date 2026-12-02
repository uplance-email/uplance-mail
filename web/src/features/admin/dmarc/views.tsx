// Shared DMARC report views: the admin pages (this folder) and the domain
// owners' pages (features/domains/dmarc) render the same blocks; only the
// frame and the link base differ.

import { useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { api, query, type Page } from "@/api";
import {
  Alert, Button, EmptyState, Facts, Panel, PanelHead, Segmented, Select, Spinner, Stat, Stats, Status, Tabs, type StatusTone,
} from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { DayBars } from "../charts";
import { TlsBody } from "./tls";
import type { DmarcDomain, DmarcOverview, DmarcRecord, DmarcReport, DmarcReportDetail, DmarcSource, SourceKind } from "./types";
import "../mail.css";
import "./dmarc.css";
import { t as liveT, useT, type Key } from "./i18n";

export const pct = (part: number, total: number) =>
  (total > 0 ? liveT.number(Math.round((1000 * part) / total) / 1000, { style: "percent", maximumFractionDigits: 1 }) : "–");

const KIND: Record<SourceKind, { tone: StatusTone; word: Key }> = {
  pass: { tone: "ok", word: "kind.pass" },
  own: { tone: "danger", word: "kind.own" },
  forwarder: { tone: "warn", word: "kind.forwarder" },
  unknown: { tone: "danger", word: "kind.unknown" },
};

/** ✓ when every message was aligned, ✗ when none was, otherwise the share. */
function Aligned({ n, of }: { n: number; of: number }) {
  const t = useT();
  if (of > 0 && n >= of) return <span className="dmarc-yes" title={t("aligned.title", { n: t.number(n), of: t.number(of) })}>✓</span>;
  if (n <= 0) return <span className="dmarc-no" title={t("aligned.title", { n: t.number(0), of: t.number(of) })}>✗</span>;
  return <span className="dmarc-part" title={t("aligned.title", { n: t.number(n), of: t.number(of) })}>{pct(n, of)}</span>;
}

function PassFail({ v }: { v: string }) {
  if (v === "pass") return <span className="dmarc-yes">✓</span>;
  if (v === "fail") return <span className="dmarc-no">✗</span>;
  return <span className="faint">{v || "–"}</span>;
}

/** The domain picker plus 7/30 days, kept in the URL (?domain=&days=). */
export function useDmarcScope() {
  const [params, setParams] = useSearchParams();
  const domains = useLoad(signal => api.get<{ items: DmarcDomain[] }>("/api/dmarc/domains", { signal }).then(r => r.items), []);
  const list = domains.data ?? [];
  const wanted = params.get("domain") ?? "";
  const domain = list.some(d => d.domain === wanted) ? wanted
    : ([...list].sort((a, b) => b.reports + b.tlsReports - a.reports - a.tlsReports)[0]?.domain ?? "");
  const days = params.get("days") === "7" ? "7" : "30";
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    next.set(k, v);
    setParams(next, { replace: true });
  };
  return { domains, domain, days, setDomain: (d: string) => set("domain", d), setDays: (d: string) => set("days", d) };
}

function domainCounts(d: DmarcDomain) {
  const parts = [];
  if (d.reports) parts.push(liveT("count.reports", { count: d.reports }));
  if (d.tlsReports) parts.push(liveT("scope.tls", { count: liveT.number(d.tlsReports) }));
  return parts.length ? parts.join(", ") : liveT("scope.noReports");
}

export function ScopeBar({ scope, actions }: { scope: ReturnType<typeof useDmarcScope>; actions?: ReactNode }) {
  const t = useT();
  const list = scope.domains.data ?? [];
  return (
    <div className="dmarc-head">
      <Select value={scope.domain} onChange={e => scope.setDomain(e.target.value)} aria-label={t("word.domain")}
        options={list.map(d => ({ value: d.domain, label: `${d.domain} (${domainCounts(d)})` }))} />
      <Segmented<string> name="dmarc-days" label={t("word.period")} value={scope.days} onChange={scope.setDays}
        options={[{ value: "7", label: t("count.days", { count: 7 }) }, { value: "30", label: t("count.days", { count: 30 }) }]} />
      {actions}
    </div>
  );
}

/** Volume, pass rate, per day, reporters, top failing sources. */
export function OverviewBlock({ domain, days, reportBase }: { domain: string; days: string; reportBase: string }) {
  const t = useT();
  const ov = useLoad(signal => api.get<DmarcOverview>("/api/dmarc/overview" + query({ domain, days }), { signal }), [domain, days]);
  if (ov.error) return <Alert tone="error">{ov.error}</Alert>;
  const o = ov.data;
  if (!o) return <Spinner />;
  if (o.reports === 0) {
    return (
      <Panel>
        <EmptyState icon="chart" title={t("overview.emptyTitle", { domain, days })}>
          {t("overview.emptyText")}
        </EmptyState>
      </Panel>
    );
  }
  return (
    <>
      <Stats>
        <Stat label={t("word.messages")} icon="mail" value={t.number(o.messages)}
          hint={`${t("count.reports", { count: o.reports })}, ${t("count.sources", { count: o.sources })}`} />
        <Stat label={t("overview.pass")} icon="circle-check" value={<span className="dmarc-rate">{pct(o.pass, o.messages)}</span>}
          hint={t("overview.passHint", { pass: t.number(o.pass), fail: t.number(o.fail) })} />
        <Stat label={t("overview.dkimAligned")} icon="key" value={pct(o.dkimAligned, o.messages)} hint={t("overview.spfAligned", { pct: pct(o.spfAligned, o.messages) })} />
        <Stat label={t("overview.blocked")} icon="shield" value={t.number(o.quarantined + o.rejected)}
          hint={o.policy ? t("overview.policy", { value: `p=${o.policy.p || "?"}${o.policy.pct !== 100 ? `, pct=${o.policy.pct}` : ""}` }) : undefined} />
      </Stats>
      <Panel>
        <PanelHead title={t("overview.perDay")} icon="chart" aside={t("word.byReportStart")} />
        <DayBars rows={o.daily} series={[
          { key: "pass", label: t("overview.pass"), color: "var(--success)" },
          { key: "fail", label: t("overview.fail"), color: "var(--danger)" },
        ]} />
      </Panel>
      <Panel>
        <PanelHead title={t("overview.topFailing")} icon="alert" aside={t("word.lastDays", { days })} />
        {o.topFailing.length === 0
          ? <EmptyState icon="circle-check" title={t("overview.nothingFailed")}>{t("overview.nothingFailedText")}</EmptyState>
          : <SourcesTable items={o.topFailing} failing />}
      </Panel>
      <Panel>
        <PanelHead title={t("word.reporters")} icon="users" />
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("word.organization")}</th><th className="num">{t("word.reports")}</th><th className="num">{t("word.messages")}</th></tr></thead>
            <tbody>
              {o.reporters.map(r => (
                <tr key={r.org}>
                  <td><Link to={`${reportBase}?${new URLSearchParams({ domain, org: r.org })}`}>{r.org}</Link></td>
                  <td className="num">{t.number(r.reports)}</td><td className="num">{t.number(r.messages)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

export function SourcesTable({ items, failing }: { items: DmarcSource[]; failing?: boolean }) {
  const t = useT();
  return (
    <div className="mq-scroll">
      <table className="mq-table">
        <thead>
          <tr><th>{t("sources.ip")}</th><th>{t("sources.rdns")}</th><th>{t("sources.reportedBy")}</th><th className="num">{t("word.messages")}</th><th className="num">{failing ? t("sources.failed") : t("sources.pass")}</th>
            <th className="num">SPF</th><th className="num">DKIM</th><th>{t("sources.verdict")}</th></tr>
        </thead>
        <tbody>
          {items.map(s => (
            <tr key={s.ip}>
              <td className="dmarc-ip">{s.ip}</td>
              <td>{s.rdns || <span className="faint">–</span>}{s.headerFrom.length > 0 && <div className="mq-sub">From: {s.headerFrom.join(", ")}</div>}</td>
              <td>{s.reporters.join(", ")}</td>
              <td className="num">{t.number(s.count)}</td>
              <td className="num">{failing ? t.number(s.fail) : pct(s.pass, s.count)}</td>
              <td className="num"><Aligned n={s.spfAligned} of={s.count} /></td>
              <td className="num"><Aligned n={s.dkimAligned} of={s.count} /></td>
              <td><Status tone={KIND[s.kind].tone}>{t(KIND[s.kind].word)}</Status></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** All sources of the period, with a filter for the failing ones. */
export function SourcesBlock({ domain, days }: { domain: string; days: string }) {
  const t = useT();
  const [onlyFailing, setOnlyFailing] = useState(false);
  const src = useLoad(signal => api.get<{ items: DmarcSource[] }>("/api/dmarc/sources" + query({ domain, days, failing: onlyFailing ? 1 : null }), { signal }).then(r => r.items),
    [domain, days, onlyFailing]);
  return (
    <Panel>
      <PanelHead title={t("word.sources")} icon="server" aside={<Button variant="ghost" size="sm" onClick={() => setOnlyFailing(f => !f)}>{onlyFailing ? t("sources.showAll") : t("sources.onlyFailing")}</Button>} />
      {src.error && <Alert tone="error">{src.error}</Alert>}
      {!src.data ? !src.error && <Spinner /> : src.data.length === 0
        ? <EmptyState icon="server" title={t("sources.empty")}>{t("sources.emptyText")}</EmptyState>
        : <SourcesTable items={src.data} />}
      <p className="faint mt">{t("sources.legend")}</p>
    </Panel>
  );
}

/** What failing sources usually are. */
export function Explainer() {
  const t = useT();
  return (
    <Panel>
      <PanelHead title={t("explain.title")} icon="sparkles" />
      <div className="dmarc-explain">
        <div><b>{t("explain.forwardersTitle")}</b><p>{t("explain.forwarders")}</p></div>
        <div><b>{t("explain.ownTitle")}</b><p>{t("explain.own")}</p></div>
        <div><b>{t("explain.spoofTitle")}</b><p>{t("explain.spoof")}</p></div>
      </div>
    </Panel>
  );
}

/** The report list (newest first), each linking to its detail page. */
export function ReportsBlock({ domain, linkTo }: { domain: string; linkTo: (id: number) => string }) {
  const t = useT();
  const [params] = useSearchParams();
  const org = params.get("org") ?? "";
  const [extra, setExtra] = useState<{ items: DmarcReport[]; cursor: string | null }>({ items: [], cursor: null });
  const first = useLoad(async signal => {
    const p = await api.get<Page<DmarcReport>>("/api/dmarc/reports" + query({ domain, org: org || null, limit: 50 }), { signal });
    setExtra({ items: [], cursor: p.nextCursor });
    return p.items;
  }, [domain, org]);
  const [busy, setBusy] = useState(false);
  const more = async () => {
    if (!extra.cursor) return;
    setBusy(true);
    try {
      const p = await api.get<Page<DmarcReport>>("/api/dmarc/reports" + query({ domain, org: org || null, limit: 50, cursor: extra.cursor }));
      setExtra(x => ({ items: [...x.items, ...p.items], cursor: p.nextCursor }));
    } finally { setBusy(false); }
  };
  const items = [...(first.data ?? []), ...extra.items];
  return (
    <Panel>
      <PanelHead title={org ? t("reports.from", { org }) : t("word.reports")} icon="list" />
      {first.error && <Alert tone="error">{first.error}</Alert>}
      {!first.data ? !first.error && <Spinner /> : items.length === 0 ? <EmptyState icon="inbox" title={t("reports.empty")} /> : (
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("word.reporter")}</th><th>{t("word.period")}</th><th>{t("word.domain")}</th><th className="num">{t("word.messages")}</th><th className="num">{t("overview.pass")}</th><th>{t("word.policy")}</th></tr></thead>
            <tbody>
              {items.map(r => (
                <tr key={r.id}>
                  <td><Link to={linkTo(r.id)}>{r.orgName}</Link><div className="mq-sub mono">{r.reportId}</div></td>
                  <td>{formatDate(r.begin)}<div className="mq-sub">{t("word.to", { date: formatDate(r.end) })}</div></td>
                  <td>{r.domain}</td>
                  <td className="num">{t.number(r.messages)}</td>
                  <td className="num"><Status tone={r.pass === r.messages ? "ok" : r.pass === 0 ? "danger" : "warn"}>{pct(r.pass, r.messages)}</Status></td>
                  <td className="mono">p={r.policy.p || "?"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {extra.cursor && <div className="btn-row mt"><Button loading={busy} onClick={() => void more()}>{t("action.loadMore")}</Button></div>}
    </Panel>
  );
}

function authList<T extends { domain: string; result: string }>(xs: T[], extra: (x: T) => string) {
  if (xs.length === 0) return <span className="faint">{liveT("word.lowerNone")}</span>;
  return xs.map((x, i) => (
    <div key={i}><span className={x.result === "pass" ? "dmarc-yes" : "dmarc-no"}>{x.result}</span> {x.domain}{extra(x) && <span className="faint"> {extra(x)}</span>}</div>
  ));
}

/** One report: metadata, the published policy, every record. */
export function ReportDetailBlock({ id }: { id: string }) {
  const t = useT();
  const d = useLoad(signal => api.get<DmarcReportDetail>(`/api/dmarc/reports/${encodeURIComponent(id)}`, { signal }), [id]);
  if (d.error) return <Alert tone="error">{d.error}</Alert>;
  if (!d.data) return <Spinner />;
  const { report: r, records } = d.data;
  const p = r.policy;
  return (
    <>
      <Panel>
        <PanelHead title={`${r.orgName} · ${r.domain}`} icon="file" aside={<Status tone={r.pass === r.messages ? "ok" : "warn"}>{t("report.pass", { pct: pct(r.pass, r.messages) })}</Status>} />
        <Facts items={[
          { label: t("word.reportId"), value: r.reportId, mono: true },
          { label: t("word.period"), value: `${formatDate(r.begin)} – ${formatDate(r.end)}` },
          { label: t("word.messages"), value: t("report.messages", { messages: t.number(r.messages), pass: t.number(r.pass) }) },
          { label: t("word.reporterContact"), value: r.orgEmail || "–", mono: true },
          { label: t("report.publishedPolicy"), value: `p=${p.p || "?"}${p.sp ? `; sp=${p.sp}` : ""}; pct=${p.pct}; adkim=${p.adkim || "r"}; aspf=${p.aspf || "r"}${p.fo ? `; fo=${p.fo}` : ""}`, mono: true },
          { label: t("word.received"), value: r.mailbox ? t("word.dateIn", { date: formatDate(r.receivedAt), mailbox: r.mailbox }) : formatDate(r.receivedAt) },
        ]} />
        {r.errors.length > 0 && <Alert tone="warn" className="mt">{r.errors.join(" · ")}</Alert>}
      </Panel>
      <Panel>
        <PanelHead title={t("report.records")} icon="list" aside={t("count.sources", { count: records.length })} />
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("report.source")}</th><th className="num">{t("word.messages")}</th><th>{t("report.disposition")}</th><th className="num">SPF</th><th className="num">DKIM</th><th>{t("report.identifiers")}</th><th>{t("report.spfResults")}</th><th>{t("report.dkimResults")}</th></tr></thead>
            <tbody>
              {records.map((x: DmarcRecord, i) => (
                <tr key={i}>
                  <td><span className="dmarc-ip">{x.ip}</span><div className="mq-sub">{x.rdns || "–"}</div></td>
                  <td className="num">{t.number(x.count)}</td>
                  <td><Status tone={x.disposition === "none" || !x.disposition ? (x.pass ? "ok" : "warn") : "danger"}>{x.disposition || "none"}</Status>
                    {x.reasons.map((rs, j) => <div key={j} className="mq-sub">{rs.type}{rs.comment ? `: ${rs.comment}` : ""}</div>)}</td>
                  <td className="num"><PassFail v={x.spfAligned} /></td>
                  <td className="num"><PassFail v={x.dkimAligned} /></td>
                  <td className="mq-sub">From: {x.headerFrom || "–"}{x.envelopeFrom && <div>MAIL FROM: {x.envelopeFrom}</div>}{x.envelopeTo && <div>To: {x.envelopeTo}</div>}</td>
                  <td className="mq-sub">{authList(x.spf, s => s.scope ?? "")}</td>
                  <td className="mq-sub">{authList(x.dkim, k => (k.selector ? `s=${k.selector}` : ""))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

/** Tabs of the main DMARC page ("tls" = the TLS-RPT tab, when enabled). */
export type DmarcView = "overview" | "sources" | "reports" | "tls";

/**
 * The DMARC page body. With `tls`, a second tab shows the TLS-RPT reports
 * (?view=tls, one report at ?view=tls&report=ID).
 */
export function DmarcBody({ scope, reportLink, reportBase, tls }: {
  scope: ReturnType<typeof useDmarcScope>; reportLink: (id: number) => string; reportBase: string; tls?: boolean;
}) {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const raw = (params.get("view") as DmarcView) || "overview";
  const view: DmarcView = raw === "tls" && !tls ? "overview" : raw;
  const setView = (v: DmarcView) => {
    const next = new URLSearchParams(params);
    if (v === "overview") next.delete("view"); else next.set("view", v);
    if (v !== "reports") next.delete("org");
    next.delete("report");
    setParams(next, { replace: true });
  };
  const kind = view === "tls" ? "tls" : "dmarc";
  if (scope.domains.error) return <Alert tone="error">{scope.domains.error}</Alert>;
  if (!scope.domains.data) return <Spinner />;
  if (!scope.domain) {
    return <Panel><EmptyState icon="shield" title={t("scope.noDomains")}>{t("scope.noDomainsText")}</EmptyState></Panel>;
  }
  return (
    <>
      {tls && (
        <Tabs<"dmarc" | "tls"> label={t("scope.reportType")} value={kind} onChange={k => setView(k === "tls" ? "tls" : "overview")}
          items={[{ id: "dmarc", label: "DMARC", icon: "mail" }, { id: "tls", label: t("scope.tlsReports"), icon: "lock" }]} />
      )}
      <ScopeBar scope={scope} actions={kind === "dmarc" && (
        <Segmented<DmarcView> name="dmarc-view" label={t("scope.view")} value={view} onChange={setView}
          options={[{ value: "overview", label: t("scope.overview"), icon: "chart" }, { value: "sources", label: t("word.sources"), icon: "server" }, { value: "reports", label: t("word.reports"), icon: "list" }]} />
      )} />
      {view === "tls" && <TlsBody domain={scope.domain} days={scope.days} />}
      {view === "overview" && <><OverviewBlock domain={scope.domain} days={scope.days} reportBase={reportBase} /><Explainer /></>}
      {view === "sources" && <><SourcesBlock domain={scope.domain} days={scope.days} /><Explainer /></>}
      {view === "reports" && <ReportsBlock domain={scope.domain} linkTo={reportLink} />}
    </>
  );
}

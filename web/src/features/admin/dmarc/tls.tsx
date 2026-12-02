// TLS-RPT (RFC 8460) views: what sending servers report about TLS when
// they deliver to our MX hosts. Rendered by DmarcBody as the "TLS reports"
// tab (?view=tls, one report at ?view=tls&report=ID). No IP addresses: the
// server drops them while parsing.

import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { api, query, type Page } from "@/api";
import { Alert, Button, EmptyState, Facts, Panel, PanelHead, Spinner, Stat, Stats, Status, type StatusTone } from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { DayBars } from "../charts";
import type { TlsOverview, TlsPolicy, TlsReport, TlsReportDetail } from "./types";
import "../mail.css";
import "./dmarc.css";
import { t as liveT, useT, type Key } from "./i18n";

/** RFC 8460 section 4.3 result types, in words. */
const RESULT_TYPES: Record<string, Key> = {
  "starttls-not-supported": "tls.result.starttls-not-supported",
  "certificate-host-mismatch": "tls.result.certificate-host-mismatch",
  "certificate-expired": "tls.result.certificate-expired",
  "certificate-not-trusted": "tls.result.certificate-not-trusted",
  "validation-failure": "tls.result.validation-failure",
  "tlsa-invalid": "tls.result.tlsa-invalid",
  "dnssec-invalid": "tls.result.dnssec-invalid",
  "dane-required": "tls.result.dane-required",
  "sts-policy-fetch-error": "tls.result.sts-policy-fetch-error",
  "sts-policy-invalid": "tls.result.sts-policy-invalid",
  "sts-webpki-invalid": "tls.result.sts-webpki-invalid",
};

/** The meaning of a result type, or fallback for one not in RFC 8460. */
const resultMeaning = (type: string, fallback: string) => (RESULT_TYPES[type] ? liveT(RESULT_TYPES[type]) : fallback);

/** A policy type in words. */
const policyName = (type: string) =>
  type === "sts" ? "MTA-STS" : type === "tlsa" ? "DANE (TLSA)" : type === "no-policy-found" ? liveT("tls.noPolicy") : type;

const pct = (part: number, total: number) =>
  (total > 0 ? liveT.number(Math.round((1000 * part) / total) / 1000, { style: "percent", maximumFractionDigits: 1 }) : "–");

const rateTone = (ok: number, bad: number): StatusTone => (bad === 0 ? "ok" : ok === 0 ? "danger" : "warn");

/** Link to one TLS report, keeping domain/days. */
function useReportLink() {
  const [params] = useSearchParams();
  return (id: number | null) => {
    const next = new URLSearchParams(params);
    next.set("view", "tls");
    if (id == null) next.delete("report"); else next.set("report", String(id));
    return `?${next}`;
  };
}

/** Sessions, success rate, per day, failures by result type and MX host. */
function TlsOverviewBlock({ domain, days }: { domain: string; days: string }) {
  const t = useT();
  const ov = useLoad(signal => api.get<TlsOverview>("/api/dmarc/tls/overview" + query({ domain, days }), { signal }), [domain, days]);
  if (ov.error) return <Alert tone="error">{ov.error}</Alert>;
  const o = ov.data;
  if (!o) return <Spinner />;
  if (o.reports === 0) {
    return (
      <Panel>
        <EmptyState icon="lock" title={t("tls.emptyTitle", { domain, days })}>
          {t("tls.emptyText")}
        </EmptyState>
      </Panel>
    );
  }
  return (
    <>
      <Stats>
        <Stat label={t("tls.sessions")} icon="lock" value={t.number(o.sessions)} hint={t("count.reports", { count: o.reports })} />
        <Stat label={t("tls.successRate")} icon="circle-check" value={<span className="dmarc-rate">{pct(o.success, o.sessions)}</span>}
          hint={t("tls.succeeded", { count: t.number(o.success) })} />
        <Stat label={t("tls.failedSessions")} icon="alert" value={t.number(o.failure)}
          hint={o.resultTypes[0] ? t("tls.mostly", { type: o.resultTypes[0].resultType }) : undefined} />
        <Stat label={t("tls.policies")} icon="shield" value={o.policyTypes.map(p => policyName(p.type)).join(", ") || "–"} />
      </Stats>
      <Panel>
        <PanelHead title={t("tls.perDay")} icon="chart" aside={t("word.byReportStart")} />
        <DayBars rows={o.daily} series={[
          { key: "success", label: t("tls.success"), color: "var(--success)" },
          { key: "failure", label: t("tls.failure"), color: "var(--danger)" },
        ]} />
      </Panel>
      <Panel>
        <PanelHead title={t("tls.byResult")} icon="alert" aside={t("word.lastDays", { days })} />
        {o.resultTypes.length === 0
          ? <EmptyState icon="circle-check" title={t("tls.noFailures")}>{t("tls.noFailuresText")}</EmptyState>
          : (
            <div className="mq-scroll">
              <table className="mq-table">
                <thead><tr><th>{t("tls.resultType")}</th><th>{t("tls.meaning")}</th><th className="num">{t("word.sessions")}</th><th className="num">{t("word.reports")}</th></tr></thead>
                <tbody>
                  {o.resultTypes.map(r => (
                    <tr key={r.resultType}>
                      <td className="mono">{r.resultType}</td>
                      <td className="mq-sub">{resultMeaning(r.resultType, t("tls.result.other"))}</td>
                      <td className="num">{t.number(r.sessions)}</td>
                      <td className="num">{t.number(r.reports)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </Panel>
      {o.failingMx.length > 0 && (
        <Panel>
          <PanelHead title={t("tls.failingMx")} icon="server" />
          <div className="mq-scroll">
            <table className="mq-table">
              <thead><tr><th>{t("tls.receivingMx")}</th><th>{t("tls.resultTypes")}</th><th className="num">{t("tls.failedSessions")}</th></tr></thead>
              <tbody>
                {o.failingMx.map(h => (
                  <tr key={h.host}><td className="mono">{h.host}</td><td className="mono mq-sub">{h.resultTypes.join(", ")}</td><td className="num">{t.number(h.sessions)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
      <Panel>
        <PanelHead title={t("tls.policiesApplied")} icon="shield" />
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("word.policy")}</th><th className="num">{t("tls.reported")}</th><th className="num">{t("word.success")}</th><th className="num">{t("word.failure")}</th><th className="num">{t("tls.rate")}</th></tr></thead>
            <tbody>
              {o.policyTypes.map(p => (
                <tr key={p.type}>
                  <td>{policyName(p.type)}<div className="mq-sub mono">{p.type}</div></td>
                  <td className="num">{t.number(p.policies)}</td>
                  <td className="num">{t.number(p.success)}</td>
                  <td className="num">{t.number(p.failure)}</td>
                  <td className="num"><Status tone={rateTone(p.success, p.failure)}>{pct(p.success, p.success + p.failure)}</Status></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
      <Panel>
        <PanelHead title={t("word.reporters")} icon="users" />
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("word.organization")}</th><th className="num">{t("word.reports")}</th><th className="num">{t("word.sessions")}</th></tr></thead>
            <tbody>
              {o.reporters.map(r => <tr key={r.org}><td>{r.org}</td><td className="num">{t.number(r.reports)}</td><td className="num">{t.number(r.sessions)}</td></tr>)}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

/** The TLS report list (newest first). */
function TlsReportsBlock({ domain }: { domain: string }) {
  const t = useT();
  const link = useReportLink();
  const [extra, setExtra] = useState<{ items: TlsReport[]; cursor: string | null }>({ items: [], cursor: null });
  const first = useLoad(async signal => {
    const p = await api.get<Page<TlsReport>>("/api/dmarc/tls/reports" + query({ domain, limit: 50 }), { signal });
    setExtra({ items: [], cursor: p.nextCursor });
    return p.items;
  }, [domain]);
  const [busy, setBusy] = useState(false);
  const more = async () => {
    if (!extra.cursor) return;
    setBusy(true);
    try {
      const p = await api.get<Page<TlsReport>>("/api/dmarc/tls/reports" + query({ domain, limit: 50, cursor: extra.cursor }));
      setExtra(x => ({ items: [...x.items, ...p.items], cursor: p.nextCursor }));
    } finally { setBusy(false); }
  };
  const items = [...(first.data ?? []), ...extra.items];
  return (
    <Panel>
      <PanelHead title={t("tls.reports")} icon="list" />
      {first.error && <Alert tone="error">{first.error}</Alert>}
      {!first.data ? !first.error && <Spinner /> : items.length === 0 ? <EmptyState icon="inbox" title={t("tls.noReports")} /> : (
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("word.reporter")}</th><th>{t("word.period")}</th><th>{t("word.domain")}</th><th>{t("word.policy")}</th><th className="num">{t("word.sessions")}</th><th className="num">{t("word.success")}</th></tr></thead>
            <tbody>
              {items.map(r => (
                <tr key={r.id}>
                  <td><Link to={link(r.id)}>{r.orgName}</Link><div className="mq-sub mono">{r.reportId}</div></td>
                  <td>{formatDate(r.begin)}<div className="mq-sub">{t("word.to", { date: formatDate(r.end) })}</div></td>
                  <td>{r.domain}</td>
                  <td className="mono">{r.policyTypes.join(", ") || "–"}</td>
                  <td className="num">{t.number(r.success + r.failure)}</td>
                  <td className="num"><Status tone={rateTone(r.success, r.failure)}>{pct(r.success, r.success + r.failure)}</Status></td>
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

function PolicyPanel({ p }: { p: TlsPolicy }) {
  const t = useT();
  return (
    <Panel>
      <PanelHead title={`${policyName(p.type)} · ${p.domain}`} icon="shield"
        aside={<Status tone={rateTone(p.success, p.failure)}>{t("tls.successShare", { pct: pct(p.success, p.success + p.failure) })}</Status>} />
      <Facts items={[
        { label: t("word.sessions"), value: t("tls.sessionsValue", { ok: t.number(p.success), failed: t.number(p.failure) }) },
        { label: t("tls.mxHosts"), value: p.mxHosts.join(", ") || "–", mono: true },
      ]} />
      {p.policyStrings.length > 0 && <pre className="dmarc-code mt"><code>{p.policyStrings.join("\n")}</code></pre>}
      {p.failures.length > 0 && (
        <div className="mq-scroll mt">
          <table className="mq-table">
            <thead><tr><th>{t("tls.resultType")}</th><th>{t("tls.receivingMx")}</th><th className="num">{t("word.sessions")}</th><th>{t("tls.details")}</th></tr></thead>
            <tbody>
              {p.failures.map((f, i) => (
                <tr key={i}>
                  <td><Status tone="danger">{f.resultType}</Status><div className="mq-sub">{resultMeaning(f.resultType, "")}</div></td>
                  <td className="mono">{f.receivingMxHostname || "–"}{f.receivingMxHelo && f.receivingMxHelo !== f.receivingMxHostname && <div className="mq-sub">HELO {f.receivingMxHelo}</div>}</td>
                  <td className="num">{t.number(f.failedSessions)}</td>
                  <td className="mq-sub dmarc-ip">{f.failureReasonCode}{f.additionalInformation && <div>{f.additionalInformation}</div>}{!f.failureReasonCode && !f.additionalInformation && "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

/** One TLS report: metadata and every policy with its failure details. */
function TlsReportDetailBlock({ id }: { id: string }) {
  const t = useT();
  const link = useReportLink();
  const d = useLoad(signal => api.get<TlsReportDetail>(`/api/dmarc/tls/reports/${encodeURIComponent(id)}`, { signal }), [id]);
  const back = <Link to={link(null)} className="faint">{t("tls.allReports")}</Link>;
  if (d.error) return <>{back}<Alert tone="error">{d.error}</Alert></>;
  if (!d.data) return <Spinner />;
  const { report: r, policies } = d.data;
  return (
    <>
      {back}
      <Panel>
        <PanelHead title={`${r.orgName} · ${r.domain}`} icon="file"
          aside={<Status tone={rateTone(r.success, r.failure)}>{t("tls.successShare", { pct: pct(r.success, r.success + r.failure) })}</Status>} />
        <Facts items={[
          { label: t("word.reportId"), value: r.reportId, mono: true },
          { label: t("word.period"), value: `${formatDate(r.begin)} – ${formatDate(r.end)}` },
          { label: t("word.sessions"), value: t("tls.sessionsTotal", { total: t.number(r.success + r.failure), failed: t.number(r.failure) }) },
          { label: t("word.reporterContact"), value: r.contactInfo || "–", mono: true },
          { label: t("word.received"), value: r.mailbox ? t("word.dateIn", { date: formatDate(r.receivedAt), mailbox: r.mailbox }) : formatDate(r.receivedAt) },
        ]} />
      </Panel>
      {policies.map((p, i) => <PolicyPanel key={i} p={p} />)}
    </>
  );
}

/** The TLS tab: one report (?report=ID) or the overview plus the list. */
export function TlsBody({ domain, days }: { domain: string; days: string }) {
  const [params] = useSearchParams();
  const report = params.get("report");
  if (report) return <TlsReportDetailBlock id={report} />;
  return (
    <>
      <TlsOverviewBlock domain={domain} days={days} />
      <TlsReportsBlock domain={domain} />
    </>
  );
}

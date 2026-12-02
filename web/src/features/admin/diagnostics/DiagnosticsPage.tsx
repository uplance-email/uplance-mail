import { useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { api, isApiError, useServerEvents } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, EmptyState, Field, Panel, PanelHead, Segmented, Spinner, Stat, Stats, Textarea } from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import type { BlocklistRun, BlocklistSettings, BlocklistState, DiagDomain, ListResult, Report, RunSummary, ServerState } from "./types";
import { AnyDomainCheck, DomainDiagnostics, ReportView, StatusDot } from "./views";
import "./diagnostics.css";
import { useT } from "./i18n";

type View = "server" | "domains" | "blocklists";

/** /admin/diagnostics — Server, Domains and Blocklists (?view=). */
export function DiagnosticsPage() {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const view = (params.get("view") as View) || "server";
  return (
    <AdminFrame title={t("page.title")} text={t("page.text")}>
      <div>
        <Segmented<View> name="dg-view" label={t("page.section")} value={view} onChange={v => setParams(v === "server" ? {} : { view: v })}
          options={[{ value: "server", label: t("page.server"), icon: "server" }, { value: "domains", label: t("page.domains"), icon: "globe" }, { value: "blocklists", label: t("page.blocklists"), icon: "shield" }]} />
      </div>
      {view === "server" ? <ServerView /> : view === "domains" ? <DomainsView /> : <BlocklistsView />}
    </AdminFrame>
  );
}

function ServerView() {
  const t = useT();
  const toast = useToast();
  const st = useLoad(signal => api.get<ServerState>("/api/admin/diagnostics/server", { signal }), []);
  const [running, setRunning] = useState(false);
  const run = async () => {
    setRunning(true);
    try {
      const report = await api.post<Report>("/api/admin/diagnostics/server/run");
      st.setData({ report, running: false });
    } catch (e) {
      if (isApiError(e, "running")) toast(t("server.alreadyRunning"));
      else toast.error(e);
    } finally {
      setRunning(false);
    }
  };
  const report = st.data?.report ?? null;
  const busy = running || !!st.data?.running;
  return (
    <Panel>
      <PanelHead title={t("server.title")} icon="server"
        aside={<Button size="sm" variant={report ? "ghost" : "primary"} icon="refresh" loading={busy} onClick={() => void run()}>{report ? t("run.again") : t("run.checks")}</Button>} />
      {st.error && <Alert tone="error">{st.error}</Alert>}
      {busy && <p className="dg-muted">{t("server.busy")}</p>}
      {st.loading && !st.data ? <Spinner /> : report ? <ReportView report={report} /> : (
        <EmptyState icon="server" title={t("server.empty")}>
          {t("server.emptyText")}
        </EmptyState>
      )}
    </Panel>
  );
}

function DomainsView() {
  const t = useT();
  const list = useLoad(signal => api.get<DiagDomain[]>("/api/admin/diagnostics/domains", { signal }), []);
  const [picked, setPicked] = useState<string | null>(null);
  return (
    <>
      <Panel>
        <PanelHead title={t("page.domains")} icon="globe" aside={<AnyDomainCheck onPick={setPicked} />} />
        {list.error && <Alert tone="error">{list.error}</Alert>}
        {list.loading && !list.data ? <Spinner /> : (list.data ?? []).length === 0 ? (
          <EmptyState icon="globe" title={t("domains.empty")}>{t("domains.emptyText")}</EmptyState>
        ) : (
          <div className="mq-scroll">
            <table className="mq-table">
              <thead><tr><th>{t("col.status")}</th><th>{t("domains.domain")}</th><th>{t("domains.kind")}</th><th>{t("domains.lastCheck")}</th><th /></tr></thead>
              <tbody>
                {(list.data ?? []).map(d => (
                  <tr key={d.id} className={`mq-click${picked === d.name ? " dg-picked" : ""}`} tabIndex={0}
                    onClick={() => setPicked(d.name)} onKeyDown={e => { if (e.key === "Enter") setPicked(d.name); }}>
                    <td><StatusDot status={d.status} /></td>
                    <td className="dg-mono">{d.name}</td>
                    <td>{d.kind === "platform" ? t("domains.platform") : t("domains.user")}{!d.verified && <span className="mq-sub">{t("domains.unverified")}</span>}</td>
                    <td>{formatDate(d.checkedAt)}</td>
                    <td className="num"><Button size="sm" variant="plain" icon="chevron-right" aria-label={t("domains.show", { name: d.name })} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {picked && <DomainDiagnostics key={picked} name={picked} />}
      {picked && <div><Button variant="plain" icon="refresh" onClick={() => void list.reload()}>{t("domains.refresh")}</Button></div>}
    </>
  );
}

function groupByTarget(results: ListResult[]): Array<[string, ListResult[]]> {
  const m = new Map<string, ListResult[]>();
  for (const r of results) m.set(r.target, [...(m.get(r.target) ?? []), r]);
  return [...m.entries()];
}

function BlocklistsView() {
  const t = useT();
  const toast = useToast();
  const st = useLoad(signal => api.get<BlocklistState>("/api/admin/diagnostics/blocklists", { signal }), []);
  const hist = useLoad(signal => api.get<RunSummary[]>("/api/admin/diagnostics/blocklists/history?limit=48", { signal }), []);
  const [running, setRunning] = useState(false);
  useServerEvents(() => { void st.reload(); void hist.reload(); }, ["diagnostics.blocklisted"]);

  const run = async () => {
    setRunning(true);
    try {
      const latest = await api.post<BlocklistRun>("/api/admin/diagnostics/blocklists/run");
      st.setData(d => (d ? { ...d, latest } : d));
      void st.reload();
      void hist.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setRunning(false);
    }
  };

  const d = st.data;
  const latest = d?.latest ?? null;
  const active = (d?.listings ?? []).filter(l => !l.clearedAt);
  const past = (d?.listings ?? []).filter(l => l.clearedAt);
  return (
    <>
      <Panel>
        <PanelHead title={t("page.blocklists")} icon="shield"
          aside={<Button size="sm" variant={latest ? "ghost" : "primary"} icon="refresh" loading={running || !!d?.running} onClick={() => void run()}>{latest ? t("run.again") : t("run.check")}</Button>} />
        {st.error && <Alert tone="error">{st.error}</Alert>}
        {st.loading && !d ? <Spinner /> : !latest ? (
          <EmptyState icon="shield" title={t("run.notYet")}>
            {d?.interval ? t("bl.emptyEvery", { interval: d.interval }) : t("bl.emptyDemand")}
          </EmptyState>
        ) : (
          <>
            <Stats>
              <Stat label={t("bl.listed")} icon="alert-octagon" value={t.number(latest.listed)} />
              <Stat label={t("bl.unknown")} icon="alert" value={t.number(latest.unknown)} hint={t("bl.unknownHint")} />
              <Stat label={t("bl.clean")} icon="circle-check" value={t.number(latest.clean)} />
            </Stats>
            <p className="dg-muted mt">
              {d?.interval
                ? t("bl.checkedEvery", { date: formatDate(latest.checkedAt), targets: latest.targets.join(", "), interval: d.interval })
                : t("bl.checked", { date: formatDate(latest.checkedAt), targets: latest.targets.join(", ") })}
            </p>
            {latest.unknown > 0 && (
              <Alert tone="info" className="mt">
                {t("bl.unknownInfo")}
              </Alert>
            )}
          </>
        )}
      </Panel>

      {active.length > 0 && (
        <Panel>
          <PanelHead title={t("bl.active")} icon="alert-octagon" />
          <div className="dg-listings">
            {active.map(l => (
              <div key={l.id} className="dg-listing">
                <div>{t.rich("bl.on", { b: s => <b>{s}</b>, target: <span className="dg-mono">{l.target}</span>, zone: l.zone })}</div>
                <div className="mq-sub">{l.reason}</div>
                <div className="mq-sub">{t("bl.since", { first: formatDate(l.firstSeen), last: formatDate(l.lastSeen) })}</div>
                <a className="dg-link" href={l.delistUrl} target="_blank" rel="noreferrer noopener">{t("bl.lookup")}</a>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {latest && groupByTarget(latest.results).map(([target, rs]) => (
        <Panel key={target}>
          <PanelHead title={<span className="dg-mono">{target}</span>} icon={rs[0].kind === "ip" ? "network" : "globe"}
            aside={<span className="hint">{t("bl.ofLists", { listed: t.number(rs.filter(r => r.status === "listed").length), total: t.number(rs.length) })}</span>} />
          <div className="mq-scroll">
            <table className="mq-table">
              <thead><tr><th>{t("col.status")}</th><th>{t("bl.list")}</th><th>{t("bl.answer")}</th><th /></tr></thead>
              <tbody>
                {rs.map(r => (
                  <tr key={r.zone}>
                    <td><StatusDot status={r.status} /></td>
                    <td className="dg-mono">{r.zone}</td>
                    <td>{r.answer.join(", ") || "—"}{r.reason && <div className="mq-sub">{r.reason}</div>}</td>
                    <td className="num">{r.status === "listed" && <a className="dg-link" href={r.delistUrl} target="_blank" rel="noreferrer noopener">{t("bl.delist")}</a>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      ))}

      <Panel>
        <PanelHead title={t("bl.history")} icon="chart" aside={t("bl.lastRuns")} />
        {hist.data && hist.data.length > 0 ? (
          <>
            <div className="dg-hist" role="img" aria-label={t("bl.perRun")}>
              {[...hist.data].reverse().map(h => (
                <i key={h.id} className={h.listed > 0 ? "dg-hist-bad" : h.unknown > 0 ? "dg-hist-unk" : "dg-hist-ok"}
                  title={t("bl.runTitle", { date: formatDate(h.checkedAt), listed: t.number(h.listed), unknown: t.number(h.unknown), clean: t.number(h.clean) })} />
              ))}
            </div>
            <div className="mq-legend"><span><i className="dg-hist-ok" />{t("bl.legendClean")}</span><span><i className="dg-hist-unk" />{t("bl.legendUnknown")}</span><span><i className="dg-hist-bad" />{t("bl.legendListed")}</span></div>
          </>
        ) : <p className="dg-muted">{t("bl.noRuns")}</p>}
        {past.length > 0 && (
          <div className="mt">
            <span className="dg-label">{t("bl.past")}</span>
            <ul className="dg-found">
              {past.map(l => <li key={l.id}>{t("bl.pastItem", { target: l.target, zone: l.zone, from: formatDate(l.firstSeen), to: formatDate(l.clearedAt) })}</li>)}
            </ul>
          </div>
        )}
      </Panel>

      {d && <ListSettings state={d} onSaved={settings => st.setData(x => (x ? { ...x, settings } : x))} />}
    </>
  );
}

function ListSettings({ state, onSaved }: { state: BlocklistState; onSaved: (s: BlocklistSettings) => void }) {
  const t = useT();
  const toast = useToast();
  const [ip, setIP] = useState("");
  const [dom, setDom] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setIP(state.settings.ipLists.join("\n"));
    setDom(state.settings.domainLists.join("\n"));
  }, [state.settings]);
  const split = (v: string) => v.split(/[\s,]+/).filter(Boolean);
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFields({});
    try {
      const s = await api.put<BlocklistSettings>("/api/admin/diagnostics/blocklists/settings", { ipLists: split(ip), domainLists: split(dom) });
      onSaved(s);
      toast(t("bl.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Panel>
      <PanelHead title={t("bl.lists")} icon="settings" />
      <form onSubmit={e => void save(e)} className="dg-settings">
        <Field label={t("bl.ipLists")} hint={fields.ipLists ?? t("bl.ipHint")}>
          <Textarea rows={8} value={ip} onChange={e => setIP(e.target.value)} aria-invalid={!!fields.ipLists} className="dg-mono" />
        </Field>
        <Field label={t("bl.domainLists")} hint={fields.domainLists ?? t("bl.domainHint")}>
          <Textarea rows={8} value={dom} onChange={e => setDom(e.target.value)} aria-invalid={!!fields.domainLists} className="dg-mono" />
        </Field>
        <div className="btn-row">
          <Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button>
          <Button variant="ghost" onClick={() => { setIP(state.defaults.ipLists.join("\n")); setDom(state.defaults.domainLists.join("\n")); }}>{t("bl.defaults")}</Button>
        </div>
      </form>
    </Panel>
  );
}

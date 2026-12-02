// Backups (route /admin/backup): status and configuration, "Back up now",
// the run history and the archives in the bucket. Mirrors internal/backup.

import { useState } from "react";
import { api, useServerEvents } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, EmptyState, Facts, Panel, PanelHead, Spinner, Status, type StatusTone } from "@/components/ui";
import { formatBytes, formatDate, useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import type { BackupRun, BackupStatus, RemoteList } from "./types";
import "../mail.css";
import "./backup.css";
import { envHelpKey, t as liveT, useT } from "./i18n";

const LIVE = ["backup.succeeded", "backup.failed"];

export function BackupPage() {
  const t = useT();
  const toast = useToast();
  const st = useLoad(signal => api.get<BackupStatus>("/api/admin/backup", { signal }), []);
  const [busy, setBusy] = useState(false);
  useServerEvents(() => { void st.reload(); }, LIVE);

  const runNow = async () => {
    setBusy(true);
    try {
      await api.post<BackupRun>("/api/admin/backup/run");
      toast(t("page.started"));
      await st.reload();
    } catch (e) { toast.error(e); }
    finally { setBusy(false); }
  };

  const s = st.data;
  const running = !!s?.running;
  return (
    <AdminFrame title={t("page.title")} text={t("page.text")}
      actions={s?.configured && !s.unavailable && (
        <Button variant="primary" icon="upload" disabled={busy || running} onClick={() => void runNow()}>
          {running ? t("page.running") : t("page.now")}
        </Button>
      )}>
      {st.error && <Alert tone="error">{st.error}</Alert>}
      {!s ? (st.loading && <Panel><div className="btn-row"><Spinner /><span className="muted">{t("word.loading")}</span></div></Panel>) : (
        <>
          {s.configured ? <StatusPanel s={s} /> : <NotConfigured s={s} />}
          <History runs={s.runs} />
          {s.configured && !s.unavailable && <RemotePanel refreshKey={s.runs[0]?.id ?? 0} />}
        </>
      )}
    </AdminFrame>
  );
}

function StatusPanel({ s }: { s: BackupStatus }) {
  const t = useT();
  const c = s.config;
  const last = s.runs.find(r => r.status !== "running");
  return (
    <Panel>
      <PanelHead title={t("status.title")} icon="archive" aside={s.running
        ? <span className="btn-row"><Spinner /><span className="muted">{t("status.runningSince", { date: formatDate(s.running.startedAt) })}</span></span>
        : undefined} />
      {s.unavailable && <Alert tone="error">{s.unavailable}</Alert>}
      {last?.status === "failed" && <Alert tone="error">{t("status.lastFailed", { error: last.error })}</Alert>}
      <Facts items={[
        { label: t("status.lastSuccess"), value: s.lastSuccess ? formatDate(s.lastSuccess) : t("word.never") },
        { label: t("status.next"), value: s.nextRun ? formatDate(s.nextRun) : c.schedule === "off" ? t("status.scheduleOff") : "—" },
        { label: t("status.schedule"), value: c.schedule === "off" ? t("status.off") : t("status.daily", { time: c.schedule, zone: c.timeZone }) },
        { label: t("status.bucket"), value: `${c.endpoint} · ${c.bucket}${c.region ? ` · ${c.region}` : ""}${c.pathStyle ? " · path-style" : ""}`, mono: true },
        { label: t("status.prefix"), value: c.prefix || t("status.none"), mono: true },
        { label: t("status.encryption"), value: c.encryption === "age" ? t("status.age", { count: c.recipients.length }) : t("status.passphrase") },
        ...c.recipients.map(k => ({ label: t("status.recipient"), value: k, mono: true })),
        { label: t("status.retention"), value: t("status.keep", { daily: t.number(c.keepDaily), weekly: t.number(c.keepWeekly), monthly: t.number(c.keepMonthly) }) },
      ]} />
    </Panel>
  );
}

function NotConfigured({ s }: { s: BackupStatus }) {
  const t = useT();
  const help = (name: string, fallback: string) => { const k = envHelpKey(name); return k ? t(k) : fallback; };
  return (
    <Panel>
      <PanelHead title={t("setup.title")} icon="alert" />
      <Alert tone="warn">
        {t("setup.warn")}
      </Alert>
      {s.problems.length > 0 && <Alert tone="error">{s.problems.join(" · ")}</Alert>}
      <p className="muted">{t("setup.envText")}</p>
      <div className="mq-scroll">
        <table className="bk-env">
          <tbody>
            {s.envVars.map(v => (
              <tr key={v.name}>
                <td className="mono">{v.name}</td>
                <td>{v.set ? <Status tone="ok">{t("setup.set")}</Status> : v.required ? <Status tone="warn">{t("setup.missing")}</Status> : <span className="faint">{v.default ? t("setup.default", { value: v.default }) : t("word.optional")}</span>}</td>
                <td className="muted">{help(v.name, v.help)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function runTone(r: BackupRun): { tone: StatusTone; word: string } {
  if (r.status === "ok") return r.warning ? { tone: "warn", word: liveT("run.okWarning") } : { tone: "ok", word: liveT("status.ok") };
  if (r.status === "failed") return { tone: "danger", word: liveT("run.failed") };
  return { tone: "neutral", word: liveT("run.running") };
}

function duration(r: BackupRun): string {
  if (!r.finishedAt) return "—";
  const s = Math.round((new Date(r.finishedAt).getTime() - new Date(r.startedAt).getTime()) / 1000);
  return s < 60 ? liveT("run.seconds", { s: liveT.number(s) }) : liveT("run.minutes", { m: liveT.number(Math.floor(s / 60)), s: s % 60 });
}

const triggerWord = (tr: string) => (tr === "schedule" ? liveT("trigger.schedule") : tr === "admin" ? liveT("trigger.admin") : tr === "cli" ? "CLI" : tr);

function History({ runs }: { runs: BackupRun[] }) {
  const t = useT();
  return (
    <Panel>
      <PanelHead title={t("history.title")} icon="clock" />
      {runs.length === 0 ? <EmptyState icon="archive" title={t("history.empty")}>{t("history.emptyText")}</EmptyState> : (
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("history.status")}</th><th>{t("history.started")}</th><th>{t("history.trigger")}</th><th className="num">{t("history.size")}</th><th className="num">{t("history.files")}</th><th className="num">{t("history.took")}</th></tr></thead>
            <tbody>
              {runs.map(r => {
                const rt = runTone(r);
                return (
                  <tr key={r.id}>
                    <td><Status tone={rt.tone}>{rt.word}</Status>
                      {r.error && <div className="mq-sub bk-err">{r.error}</div>}
                      {r.warning && <div className="mq-sub">{r.warning}</div>}
                      {r.key && <div className="mq-sub mono bk-key">{r.key}</div>}
                      {r.archiveSha256 && <div className="mq-sub mono bk-key" title={t("history.sha256Hint")}>sha256 {r.archiveSha256}</div>}
                    </td>
                    <td>{formatDate(r.startedAt)}</td>
                    <td>{triggerWord(r.trigger)}{r.actor && r.trigger === "admin" && <div className="mq-sub">{r.actor}</div>}</td>
                    <td className="num">{r.status === "ok" ? formatBytes(r.bytes) : "—"}</td>
                    <td className="num">{r.status === "ok" ? <>{t.number(r.objects)}<div className="mq-sub">{r.pruned > 0 ? t("history.messagesPruned", { count: r.blobs, pruned: t.number(r.pruned) }) : t("history.messages", { count: r.blobs })}</div></> : "—"}</td>
                    <td className="num">{duration(r)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function RemotePanel({ refreshKey }: { refreshKey: number }) {
  const t = useT();
  const l = useLoad(signal => api.get<RemoteList>("/api/admin/backup/remote", { signal }), [refreshKey]);
  return (
    <Panel>
      <PanelHead title={t("remote.title")} icon="cloud" aside={<div className="btn-row">
        {l.data && <span className="hint">{t("remote.count", { count: l.data.items.length, size: formatBytes(l.data.totalBytes) })}</span>}
        <Button variant="ghost" icon="refresh" onClick={() => void l.reload()}>{t("action.refresh")}</Button>
      </div>} />
      {l.error && <Alert tone="error">{l.error}</Alert>}
      {l.loading && !l.data && <div className="btn-row"><Spinner /><span className="muted">{t("remote.listing")}</span></div>}
      {l.data && (l.data.items.length === 0 ? <EmptyState icon="cloud" title={t("remote.empty")}>{t("remote.emptyText")}</EmptyState> : (
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("remote.archive")}</th><th>{t("remote.made")}</th><th>{t("remote.host")}</th><th className="num">{t("history.size")}</th></tr></thead>
            <tbody>
              {l.data.items.map(a => (
                <tr key={a.key}>
                  <td className="mono bk-key">{a.key}{!a.hasManifest && <div className="mq-sub"><Status tone="warn">{t("remote.incomplete")}</Status></div>}</td>
                  <td>{formatDate(a.createdAt)}</td>
                  <td>{a.host}</td>
                  <td className="num">{formatBytes(a.size)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
      <p className="muted mt">{t.rich("remote.restore", { command: <span className="mono">uplancemail backup restore -from &lt;archive&gt; -to &lt;empty dir&gt; -identity &lt;key file&gt;</span> })}</p>
    </Panel>
  );
}

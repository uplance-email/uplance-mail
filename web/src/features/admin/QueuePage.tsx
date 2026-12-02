import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { api, errorMessage, query, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, Dialog, EmptyState, Facts, Input, Panel, PanelHead, Segmented, Select, Spinner, Stat, Stats, Status, type StatusTone,
} from "@/components/ui";
import { formatBytes, formatDate, useLoad } from "@/features/domains/util";
import { AdminFrame } from "./AdminFrame";
import { DayBars } from "./charts";
import { t as liveT, useT } from "./i18n";
import type { Flag, OutboundDay, QueueDetail, QueueMessage } from "./mailTypes";
import "./mail.css";

const TONE: Record<string, StatusTone> = { queued: "warn", delivered: "ok", failed: "danger", partial: "warn", held: "danger", scanning: "warn" };
const WORD = {
  queued: "queue.status.queued", delivered: "queue.status.delivered", failed: "queue.status.failed", partial: "queue.status.partial",
  held: "queue.status.held", scanning: "queue.status.scanning", deferred: "queue.status.deferred",
} as const;
/** A message or recipient status in words; unknown ones as they come. */
const word = (s: string) => (s in WORD ? liveT(WORD[s as keyof typeof WORD]) : s);

type View = "queue" | "flagged" | "stats";

export function QueuePage() {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const view = (params.get("view") as View) || "queue";
  return (
    <AdminFrame title={t("nav.admin.queue")} text={t("queue.text")}>
      <div>
        <Segmented<View> name="mq-view" label={t("queue.view")} value={view} onChange={v => setParams(v === "queue" ? {} : { view: v })}
          options={[{ value: "queue", label: t("queue.queue"), icon: "send" }, { value: "flagged", label: t("queue.flagged"), icon: "alert" }, { value: "stats", label: t("queue.stats"), icon: "chart" }]} />
      </div>
      {view === "queue" ? <QueueList /> : view === "flagged" ? <Flagged /> : <OutStats />}
    </AdminFrame>
  );
}

function QueueList() {
  const t = useT();
  const [f, setF] = useState({ status: "", domain: "", sender: "", userId: "" });
  const [items, setItems] = useState<QueueMessage[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<number | null>(null);

  const load = async (more: boolean, signal?: AbortSignal) => {
    setLoading(true);
    try {
      const p = await api.get<Page<QueueMessage>>("/api/admin/outbound/queue" + query({ ...f, limit: 50, cursor: more ? cursor : null }), { signal });
      setItems(xs => (more ? [...xs, ...p.items] : p.items));
      setCursor(p.nextCursor);
      setError(null);
    } catch (e) {
      if (!signal?.aborted) setError(errorMessage(e));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  };
  useEffect(() => {
    const c = new AbortController();
    const timer = setTimeout(() => void load(false, c.signal), 250);
    return () => { clearTimeout(timer); c.abort(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [f.status, f.domain, f.sender, f.userId]);

  return (
    <Panel>
      <div className="dm-filters">
        <Select value={f.status} onChange={e => setF({ ...f, status: e.target.value })} aria-label={t("admin.statusLabel")} style={{ width: "auto" }}
          options={[{ value: "", label: t("queue.anyStatus") }, { value: "queued", label: t("queue.waiting") }, { value: "deferred", label: t("queue.retrying") }, { value: "failed", label: t("queue.withFailures") }, { value: "held", label: t("queue.status.held") }, { value: "done", label: t("queue.finished") }]} />
        <Input type="search" placeholder={t("queue.rcptDomain")} value={f.domain} onChange={e => setF({ ...f, domain: e.target.value })} aria-label={t("queue.rcptDomain")} />
        <Input type="search" placeholder={t("queue.senderAddress")} value={f.sender} onChange={e => setF({ ...f, sender: e.target.value })} aria-label={t("queue.sender")} />
        <Input type="number" min={1} placeholder={t("queue.userId")} value={f.userId} onChange={e => setF({ ...f, userId: e.target.value })} aria-label={t("queue.userId")} style={{ maxWidth: "8rem" }} />
        <Button variant="ghost" icon="refresh" onClick={() => void load(false)}>{t("action.refresh")}</Button>
      </div>
      {error && <Alert tone="error" className="mt">{error}</Alert>}
      {!loading && items.length === 0 ? <div className="mt"><EmptyState icon="send" title={t("queue.empty")}>{t("queue.emptyText")}</EmptyState></div> : (
        <div className="mq-scroll mt">
          <table className="mq-table">
            <thead><tr><th>{t("admin.statusLabel")}</th><th>{t("queue.from")}</th><th>{t("queue.recipients")}</th><th className="num">{t("queue.size")}</th><th>{t("queue.queued")}</th><th>{t("queue.nextTry")}</th></tr></thead>
            <tbody>
              {items.map(m => (
                <tr key={m.id} className="mq-click" tabIndex={0} onClick={() => setOpen(m.id)} onKeyDown={e => { if (e.key === "Enter") setOpen(m.id); }}>
                  <td><Status tone={TONE[m.status]}>{word(m.status)}</Status></td>
                  <td>{m.mailFrom || m.headerFrom || t("queue.bounce")}{m.lastError && <div className="mq-sub">{m.lastError}</div>}</td>
                  <td>{m.rcptDomains || m.rcpts}{m.failed > 0 && <div className="mq-sub">{t("queue.failedCount", { count: m.failed })}</div>}</td>
                  <td className="num">{formatBytes(m.size)}</td>
                  <td>{formatDate(m.createdAt)}</td>
                  <td>{m.nextAttemptAt ? formatDate(m.nextAttemptAt) : <span className="faint">-</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {loading && <div className="btn-row mt"><Spinner /><span className="muted">{t("word.loading")}</span></div>}
      {cursor && !loading && <div className="btn-row mt"><Button onClick={() => void load(true)}>{t("action.loadMore")}</Button></div>}
      {open !== null && <QueueDrawer id={open} onClose={() => setOpen(null)} onChanged={() => void load(false)} />}
    </Panel>
  );
}

function QueueDrawer({ id, onClose, onChanged }: { id: number; onClose: () => void; onChanged: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const d = useLoad(signal => api.get<QueueDetail>(`/api/admin/outbound/queue/${id}`, { signal }), [id]);
  const [busy, setBusy] = useState(false);
  const m = d.data?.message;

  const retry = async () => {
    setBusy(true);
    try {
      await api.post(`/api/admin/outbound/queue/${id}/retry`);
      toast(t("queue.retried"));
      onChanged();
      void d.reload();
    } catch (e) { toast.error(e); } finally { setBusy(false); }
  };
  const remove = async () => {
    if (!(await confirm({ title: t("queue.deleteTitle"), body: t("queue.deleteBody"), ok: t("action.delete") }))) return;
    setBusy(true);
    try {
      await api.delete(`/api/admin/outbound/queue/${id}`);
      toast(t("queue.removed"));
      onChanged();
      onClose();
    } catch (e) { toast.error(e); setBusy(false); }
  };

  return (
    <Dialog open onClose={onClose} title={t("queue.message")} className="mq-dialog"
      actions={<>
        <Button variant="ghost" onClick={onClose}>{t("action.close")}</Button>
        {m && m.pending > 0 && <Button icon="refresh" loading={busy} onClick={() => void retry()}>{t("queue.retryNow")}</Button>}
        {m && <Button variant="danger" icon="trash" disabled={busy} onClick={() => void remove()}>{t("action.delete")}</Button>}
      </>}>
      {d.error && <Alert tone="error">{d.error}</Alert>}
      {!d.data ? !d.error && <Spinner /> : (
        <div className="stack">
          <Facts items={[
            { label: t("admin.statusLabel"), value: word(d.data.message.status) },
            { label: t("queue.size"), value: formatBytes(d.data.message.size) },
            { label: t("queue.envelopeSender"), value: d.data.message.mailFrom || t("queue.none"), mono: true },
            { label: t("queue.headerSender"), value: d.data.message.headerFrom || "-", mono: true },
            { label: t("queue.userId"), value: d.data.message.userId || "-" },
            { label: t("queue.source"), value: d.data.message.source || "-" },
            { label: t("queue.queued"), value: formatDate(d.data.message.createdAt) },
          ]} />
          {d.data.forwardedFor && <p className="faint">{t("queue.forwardedFor", { who: d.data.forwardedFor })}</p>}
          <b>{t("queue.recipients")}</b>
          <div className="mq-scroll">
            <table className="mq-table">
              <thead><tr><th>{t("queue.recipient")}</th><th>{t("admin.statusLabel")}</th><th className="num">{t("queue.tries")}</th><th>{t("queue.lastError")}</th></tr></thead>
              <tbody>
                {d.data.recipients.map(r => (
                  <tr key={r.id}>
                    <td>{r.domain}{r.remoteMta && <div className="mq-sub mono">{r.remoteMta}</div>}</td>
                    <td><Status tone={r.status === "delivered" ? "ok" : r.status === "failed" ? "danger" : "warn"}>{word(r.status)}</Status>
                      {r.nextAttemptAt && <div className="mq-sub">{t("queue.nextTryAt", { date: formatDate(r.nextAttemptAt) })}</div>}</td>
                    <td className="num">{r.attempts}</td>
                    <td>{r.lastError ? <>{r.lastCode > 0 && <span className="mono">{r.lastCode} {r.lastStatus} </span>}<span className="mq-sub">{r.lastError}</span></> : <span className="faint">-</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </Dialog>
  );
}

function Flagged() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [all, setAll] = useState(false);
  const flags = useLoad(signal => api.get<{ items: Flag[]; holdFlagged: boolean }>("/api/admin/outbound/flags" + query({ all: all ? 1 : null }), { signal }), [all]);

  const clear = async (f: Flag) => {
    if (!(await confirm({ title: t("queue.clearTitle", { who: f.email || t("admin.userId", { id: f.userId }) }), body: t("queue.clearBody"), ok: t("queue.clearFlag"), danger: false }))) return;
    try {
      await api.delete(`/api/admin/outbound/flags/${f.userId}`);
      toast(t("queue.flagCleared"));
      void flags.reload();
    } catch (e) { toast.error(e); }
  };

  return (
    <Panel>
      <PanelHead title={t("queue.flagged")} icon="alert" aside={<Button variant="ghost" onClick={() => setAll(a => !a)}>{all ? t("queue.onlyActive") : t("queue.includeCleared")}</Button>} />
      <div className="stack">
        {flags.error && <Alert tone="error">{flags.error}</Alert>}
        {flags.data && (
          <p className="faint">{flags.data.holdFlagged ? t("queue.holdFlagged") : t("queue.noHoldFlagged")} {t("queue.whyFlagged")}</p>
        )}
        {!flags.data ? !flags.error && <Spinner /> : flags.data.items.length === 0 ? (
          <EmptyState icon="circle-check" title={t("queue.nobodyFlagged")}>{t("queue.nobodyFlaggedText")}</EmptyState>
        ) : (
          <div className="mq-scroll">
            <table className="mq-table">
              <thead><tr><th>{t("queue.sender")}</th><th>{t("queue.reason")}</th><th className="num">{t("queue.bounces")}</th><th className="num">{t("queue.sent")}</th><th>{t("queue.flaggedAt")}</th><th /></tr></thead>
              <tbody>
                {flags.data.items.map(f => (
                  <tr key={f.userId + f.flaggedAt}>
                    <td>{f.email || t("admin.userId", { id: f.userId })}</td>
                    <td>{f.reason}</td>
                    <td className="num">{f.bounces}</td>
                    <td className="num">{f.sent}</td>
                    <td>{formatDate(f.flaggedAt)}{f.clearedAt && <div className="mq-sub">{t("queue.clearedAt", { date: formatDate(f.clearedAt) })}</div>}</td>
                    <td className="num">{!f.clearedAt && <Button size="sm" onClick={() => void clear(f)}>{t("queue.clearFlag")}</Button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Panel>
  );
}

function OutStats() {
  const t = useT();
  const [days, setDays] = useState("14");
  const st = useLoad(signal => api.get<{ days: OutboundDay[]; queuedRecipients: number }>(`/api/admin/outbound/stats?days=${days}`, { signal }), [days]);
  const rows = st.data?.days ?? [];
  const sum = (k: keyof OutboundDay) => rows.reduce((n, r) => n + Number(r[k]), 0);
  return (
    <Panel>
      <PanelHead title={t("queue.outPerDay")} icon="chart"
        aside={<Select value={days} onChange={e => setDays(e.target.value)} aria-label={t("admin.period")} style={{ width: "auto" }}
          options={["7", "14", "30", "90"].map(v => ({ value: v, label: t("admin.lastDays", { days: v }) }))} />} />
      {st.error && <Alert tone="error">{st.error}</Alert>}
      {!st.data ? !st.error && <Spinner /> : (
        <div className="stack">
          <Stats>
            <Stat label={t("queue.waitingNow")} icon="clock" value={st.data.queuedRecipients} unit={t("queue.unitRecipients")} />
            <Stat label={t("queue.status.delivered")} icon="send" value={sum("delivered") + sum("local")} />
            <Stat label={t("queue.status.failed")} icon="alert" value={sum("failed")} />
          </Stats>
          <DayBars rows={rows} series={[
            { key: "delivered", label: t("queue.status.delivered"), color: "var(--success)" },
            { key: "local", label: t("queue.local"), color: "var(--info)" },
            { key: "deferred", label: t("queue.status.deferred"), color: "var(--warning)" },
            { key: "failed", label: t("queue.status.failed"), color: "var(--danger)" },
          ]} />
          <div className="mq-scroll">
            <table className="mq-table">
              <thead><tr><th>{t("admin.day")}</th><th className="num">{t("queue.submitted")}</th><th className="num">{t("queue.status.delivered")}</th><th className="num">{t("queue.local")}</th><th className="num">{t("queue.status.deferred")}</th><th className="num">{t("queue.status.failed")}</th><th className="num">{t("queue.bouncesSent")}</th></tr></thead>
              <tbody>
                {[...rows].reverse().map(r => (
                  <tr key={r.day}><td>{r.day}</td><td className="num">{r.submitted}</td><td className="num">{r.delivered}</td><td className="num">{r.local}</td><td className="num">{r.deferred}</td><td className="num">{r.failed}</td><td className="num">{r.dsn}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </Panel>
  );
}

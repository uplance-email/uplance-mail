import { useEffect, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router";
import { api, errorMessage, isApiError, query, useCan, type Page } from "@/api";
import { useToast } from "@/components/providers";
import {
  Alert, Button, Dialog, EmptyState, Facts, Field, Icon, Input, Panel, Select, Spinner, Status, type StatusTone,
} from "@/components/ui";
import { formatBytes, formatDate, useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import type { DeliveryEntry, DeliveryStatus, DeliveryWithRelated, LogSettings } from "./types";
import "./logs.css";
import { t as liveT, useT, type Key } from "./i18n";

export const STATUS_TONE: Record<DeliveryStatus, StatusTone> = {
  delivered: "ok", local: "ok", forwarded: "ok", junk: "warn", queued: "neutral", deferred: "warn",
  discarded: "neutral", rejected: "danger", failed: "danger",
};
/** Status words (keys of ./i18n); statusWord() translates. */
export const STATUS_WORD: Record<DeliveryStatus, Key> = {
  delivered: "status.delivered", local: "status.local", forwarded: "status.forwarded", junk: "status.junk", queued: "status.queued",
  deferred: "status.deferred", discarded: "status.discarded", rejected: "status.rejected", failed: "status.failed",
};
const statusWord = (s: string) => (s in STATUS_WORD ? liveT(STATUS_WORD[s as DeliveryStatus]) : s);
const KIND_WORD: Record<string, Key> = { user: "kind.user", forward: "kind.forward", system: "kind.system", dsn: "kind.dsn" };
const kindWord = (k: string) => (KIND_WORD[k] ? liveT(KIND_WORD[k]) : k);
const STAGE_WORD: Record<string, string> = { mail: "MAIL FROM", rcpt: "RCPT TO", data: "DATA" };
const stageWord = (s: string) => (s === "connect" ? liveT("stage.connect") : s === "delivery" ? liveT("stage.delivery") : STAGE_WORD[s] ?? s);

const FILTER_KEYS = ["address", "role", "status", "direction", "from", "to", "msgid", "session"] as const;
type Filters = Record<(typeof FILTER_KEYS)[number], string>;

/** Admin: the delivery log, /admin/logs/delivery. Filters live in the URL (?address=…&status=…), so views can be linked. */
export function DeliveryLogPage() {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const applied = Object.fromEntries(FILTER_KEYS.map(k => [k, params.get(k) ?? ""])) as Filters;
  const [draft, setDraft] = useState<Filters>(applied);
  const [items, setItems] = useState<DeliveryEntry[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const [retention, setRetention] = useState(false);
  // Moderators read the log; how long it is kept is the admins' setting.
  const admin = useCan()("admin");
  const settings = useLoad(signal => (admin ? api.get<LogSettings>("/api/admin/logs/settings", { signal }) : Promise.resolve(null)), [admin]);
  const key = params.toString();

  const load = async (more: boolean, signal?: AbortSignal) => {
    setLoading(true);
    try {
      const p = await api.get<Page<DeliveryEntry>>("/api/admin/logs/delivery" + query({ ...applied, limit: 50, cursor: more ? cursor : null }), { signal });
      setItems(xs => (more ? [...xs, ...p.items] : p.items));
      setCursor(p.nextCursor);
      setError(null);
    } catch (e) {
      if (signal?.aborted) return;
      setError(isApiError(e, "validation_failed") ? Object.entries(e.fields).map(([k, v]) => `${k}: ${v}`).join(" ") : errorMessage(e));
      if (!more) setItems([]);
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  };
  useEffect(() => {
    setDraft(applied);
    const c = new AbortController();
    void load(false, c.signal);
    return () => c.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const apply = (f: Filters) => {
    const next: Record<string, string> = {};
    for (const k of FILTER_KEYS) if (f[k].trim()) next[k] = f[k].trim();
    setParams(next);
  };
  const submit = (e: FormEvent) => { e.preventDefault(); apply(draft); };
  const set = (k: keyof Filters) => (v: string) => setDraft(d => ({ ...d, [k]: v }));
  const pick = (k: keyof Filters) => (v: string) => { const f = { ...draft, [k]: v }; setDraft(f); apply(f); };
  const filtered = FILTER_KEYS.some(k => applied[k]);

  return (
    <AdminFrame title={t("delivery.title")}
      text={settings.data ? t("delivery.textKept", { count: settings.data.retentionDays }) : t("delivery.text")}
      actions={admin && <Button icon="settings" onClick={() => setRetention(true)}>{t("delivery.retention")}</Button>}>
      <Panel>
        <form className="lg-filters" onSubmit={submit} role="search">
          <Input type="search" placeholder={t("delivery.addressPlaceholder")} value={draft.address} onChange={e => set("address")(e.target.value)} aria-label={t("delivery.addressLabel")} />
          <Select value={draft.role} onChange={e => pick("role")(e.target.value)} aria-label={t("delivery.role")}
            options={[{ value: "", label: t("delivery.fromOrTo") }, { value: "from", label: t("delivery.from") }, { value: "to", label: t("delivery.to") }]} />
          <Input type="search" placeholder="Message-ID" value={draft.msgid} onChange={e => set("msgid")(e.target.value)} aria-label="Message-ID" />
          <Select value={draft.direction} onChange={e => pick("direction")(e.target.value)} aria-label={t("delivery.direction")}
            options={[{ value: "", label: t("delivery.inAndOut") }, { value: "in", label: t("delivery.inbound") }, { value: "out", label: t("delivery.outbound") }]} />
          <Select value={draft.status} onChange={e => pick("status")(e.target.value)} aria-label={t("delivery.status")}
            options={[
              { value: "", label: t("status.any") },
              { value: "delivered,local,forwarded", label: t("status.delivered") },
              { value: "junk", label: t("status.junk") },
              { value: "rejected,failed", label: t("status.rejectedFailed") },
              { value: "deferred", label: t("status.deferred") },
              { value: "queued", label: t("status.queued") },
              { value: "discarded", label: t("status.discarded") },
            ]} />
          <Input type="date" className="lg-narrow" value={draft.from} onChange={e => pick("from")(e.target.value)} aria-label={t("delivery.fromDate")} title={t("delivery.fromDate")} />
          <Input type="date" className="lg-narrow" value={draft.to} onChange={e => pick("to")(e.target.value)} aria-label={t("delivery.toDate")} title={t("delivery.toDateTitle")} />
          <Button type="submit" variant="primary" icon="search">{t("action.search")}</Button>
          {filtered && <Button variant="ghost" onClick={() => setParams({})}>{t("delivery.clear")}</Button>}
          <Button variant="ghost" icon="refresh" onClick={() => void load(false)} aria-label={t("action.refresh")} tooltip={t("action.refresh")} square />
        </form>
        {applied.session && <p className="lg-sub mt">{t.rich("delivery.session", { id: <span className="lg-mono">{applied.session}</span> })}</p>}
        {error && <Alert tone="error" className="mt">{error}</Alert>}
        {!loading && items.length === 0 && !error ? (
          <div className="mt"><EmptyState icon="logs" title={t("delivery.empty")}>{filtered ? t("delivery.emptyFiltered") : t("delivery.emptyText")}</EmptyState></div>
        ) : items.length > 0 && <DeliveryTable items={items} onOpen={setOpen} />}
        {loading && <div className="btn-row mt"><Spinner /><span className="muted">{t("word.loading")}</span></div>}
        {cursor && !loading && <div className="btn-row mt"><Button onClick={() => void load(true)}>{t("action.loadMore")}</Button></div>}
      </Panel>
      {open !== null && <DeliveryDialog id={open} onClose={() => setOpen(null)} onOpen={setOpen} />}
      {retention && settings.data && <RetentionDialog value={settings.data} onClose={() => setRetention(false)} onSaved={() => { setRetention(false); void settings.reload(); }} />}
    </AdminFrame>
  );
}

function Direction({ e }: { e: DeliveryEntry }) {
  const t = useT();
  return e.direction === "in"
    ? <span className="lg-dir" title={t("delivery.inbound")}><Icon name="inbox" /><span className="lg-hide-sm">{t("delivery.in")}</span></span>
    : <span className="lg-dir" title={t("delivery.outbound")}><Icon name="send" /><span className="lg-hide-sm">{t("delivery.out")}</span></span>;
}

/** What happened, in a few words: the refusing check, the remote host, the attempt. */
function summary(e: DeliveryEntry): string {
  if (e.direction === "in") {
    if (e.status === "rejected" || e.status === "deferred") return [stageWord(e.stage), e.check].filter(Boolean).join(" · ");
    return [e.tls ? e.tls : liveT("delivery.noTls"), e.size ? formatBytes(e.size) : ""].filter(Boolean).join(" · ");
  }
  if (e.event === "queued") return [kindWord(e.kind), e.size ? formatBytes(e.size) : ""].filter(Boolean).join(" · ");
  return [e.remoteMta || (e.status === "local" ? liveT("delivery.localMailbox") : ""), e.attempt ? liveT("delivery.attempt", { n: e.attempt }) : ""].filter(Boolean).join(" · ");
}

function rcptText(r: string[]) {
  if (r.length === 0) return <span className="faint">-</span>;
  return <>{r[0]}{r.length > 1 && <span className="lg-sub"> +{r.length - 1}</span>}</>;
}

export function DeliveryTable({ items, onOpen, current }: { items: DeliveryEntry[]; onOpen: (id: number) => void; current?: number }) {
  const t = useT();
  return (
    <div className="lg-scroll mt">
      <table className="lg-table lg-cards">
        <thead><tr><th>{t("delivery.time")}</th><th /><th>{t("delivery.status")}</th><th>{t("delivery.from")}</th><th>{t("delivery.to")}</th><th>{t("delivery.details")}</th><th className="lg-hide-sm">HELO</th></tr></thead>
        <tbody>
          {items.map(e => (
            <tr key={e.id} className={e.id === current ? "lg-current" : "lg-click"} tabIndex={0} onClick={() => onOpen(e.id)}
              onKeyDown={k => { if (k.key === "Enter") onOpen(e.id); }}>
              <td className="nowrap">{formatDate(e.at)}</td>
              <td><Direction e={e} /></td>
              <td className="nowrap"><Status tone={STATUS_TONE[e.status] ?? "neutral"}>{statusWord(e.status)}</Status></td>
              <td className="lg-addr" data-label={t("delivery.from")}>{e.mailFrom || <span className="faint">&lt;&gt;</span>}</td>
              <td className="lg-addr" data-label={t("delivery.to")}>{rcptText(e.rcpts)}</td>
              <td className="lg-reason">{summary(e)}{e.reason && <div className="lg-sub">{e.code > 0 && <span className="lg-mono">{e.code} </span>}{e.reason}</div>}</td>
              <td className="lg-hide-sm lg-mono">{e.helo || <span className="faint">-</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DeliveryDialog({ id, onClose, onOpen }: { id: number; onClose: () => void; onOpen: (id: number) => void }) {
  const t = useT();
  const d = useLoad(signal => api.get<DeliveryWithRelated>(`/api/admin/logs/delivery/${id}`, { signal }), [id]);
  const e = d.data?.entry;
  const det = e?.detail ?? {};
  const facts = e ? [
    { label: t("delivery.time"), value: formatDate(e.at) },
    { label: t("delivery.status"), value: <Status tone={STATUS_TONE[e.status] ?? "neutral"}>{statusWord(e.status)}</Status> },
    e.direction === "in"
      ? { label: t("entry.stage"), value: e.stage ? stageWord(e.stage) : "-" }
      : { label: t("entry.type"), value: e.kind ? kindWord(e.kind) : "-" },
    { label: t("entry.envelopeSender"), value: e.mailFrom || t("entry.nullSender"), mono: true },
    ...(e.helo ? [{ label: "HELO", value: e.helo, mono: true }] : []),
    ...(e.direction === "in" ? [{ label: "TLS", value: e.tls || t("entry.none") }] : []),
    ...(e.remoteMta ? [{ label: t("entry.remoteServer"), value: e.remoteMta, mono: true }] : []),
    ...(e.messageId ? [{ label: "Message-ID", value: e.messageId, mono: true }] : []),
    ...(e.size ? [{ label: t("entry.size"), value: formatBytes(e.size) }] : []),
    ...(e.check ? [{ label: t("entry.check"), value: e.check, mono: true }] : []),
    ...(e.attempt ? [{ label: t("entry.attempt"), value: t.number(e.attempt) }] : []),
    ...(e.sessionId ? [{ label: t("entry.smtpSession"), value: e.sessionId, mono: true }] : []),
    ...(e.queueId ? [{ label: t("entry.queueId"), value: <Link to={`/admin/queue`}>{e.queueId}</Link> }] : []),
    ...(e.userId ? [{ label: t("entry.senderAccount"), value: <Link to={`/admin/users/${e.userId}`}>{t("entry.user", { id: e.userId })}</Link> }] : []),
    ...(det.source ? [{ label: t("entry.source"), value: det.source }] : []),
    ...(det.forwardedFor ? [{ label: t("entry.forwardedFor"), value: det.forwardedFor, mono: true }] : []),
    ...(det.headerFrom ? [{ label: t("entry.headerFrom"), value: det.headerFrom, mono: true }] : []),
  ] : [];

  return (
    <Dialog open onClose={onClose} title={e ? (e.direction === "in" ? t("entry.inbound") : e.event === "queued" ? t("entry.queued") : t("entry.attemptTitle")) : t("entry.title")}
      className="lg-dialog" actions={<Button variant="ghost" onClick={onClose}>{t("action.close")}</Button>}>
      {d.error && <Alert tone="error">{d.error}</Alert>}
      {!e ? !d.error && <Spinner /> : (
        <div className="stack">
          <Facts items={facts} />
          {e.reason && <div><b>{t("entry.reply")}</b><pre className="lg-pre lg-mono mt">{[e.code || "", e.enhanced, e.reason].filter(Boolean).join(" ")}</pre></div>}
          <div>
            <b>{t("entry.recipients")}</b>
            <div className="lg-scroll mt">
              <table className="lg-table">
                <thead><tr><th>{t("entry.recipient")}</th><th>{t("entry.result")}</th></tr></thead>
                <tbody>
                  {e.rcpts.length === 0 && <tr><td colSpan={2} className="faint">{t("entry.noneAccepted")}</td></tr>}
                  {e.rcpts.map(r => {
                    const dl = det.deliveries?.find(x => x.rcpt === r);
                    const over = det.overQuota?.includes(r);
                    return (
                      <tr key={r}>
                        <td className="lg-addr">{r}</td>
                        <td>{dl?.status ? <span className="faint">{statusWord(dl.status)}</span> : dl ? (dl.discarded ? t("entry.discarded") : <>{dl.junk ? t("entry.junk") : t("entry.mailbox")} <span className="lg-mono">{dl.mailbox}</span>{!!dl.userId && <> · <Link to={`/admin/users/${dl.userId}`}>{t("entry.user", { id: dl.userId })}</Link></>}</>)
                          : over ? t("entry.mailboxFull") : e.direction === "in" && e.status !== "rejected" && e.status !== "deferred" && det.forwarded?.length ? t("entry.forwarded")
                            : <span className="faint">{statusWord(e.status)}</span>}</td>
                      </tr>
                    );
                  })}
                  {det.forwarded?.map(f => <tr key={"f" + f}><td className="lg-addr">{f}</td><td>{t("entry.forwardQueued")}</td></tr>)}
                </tbody>
              </table>
            </div>
          </div>
          {det.spam && (
            <p className="lg-sub">{t.rich("entry.spamScore", { b: s => <b>{s}</b>, score: t.number(det.spam.score, { minimumFractionDigits: 1, maximumFractionDigits: 1 }) })}{det.spam.isSpam ? t("entry.classifiedSpam") : ""}
              {det.spam.reasons.length > 0 && <> · <span className="lg-mono">{det.spam.reasons.join(", ")}</span></>}</p>
          )}
          {d.data!.related.length > 0 && (
            <div>
              <b>{e.direction === "in" ? t("entry.sameSession") : t("entry.sameMessage")}</b>
              <DeliveryTable items={[...d.data!.related, e].sort((a, b) => a.at.localeCompare(b.at) || a.id - b.id)} onOpen={onOpen} current={e.id} />
            </div>
          )}
        </div>
      )}
    </Dialog>
  );
}

function RetentionDialog({ value, onClose, onSaved }: { value: LogSettings; onClose: () => void; onSaved: () => void }) {
  const t = useT();
  const toast = useToast();
  const [f, setF] = useState({ retentionDays: String(value.retentionDays), activityRetentionDays: String(value.activityRetentionDays) });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.put("/api/admin/logs/settings", { retentionDays: Number(f.retentionDays), activityRetentionDays: Number(f.activityRetentionDays) });
      toast(t("retention.saved"));
      onSaved();
    } catch (err) {
      setError(isApiError(err, "validation_failed") ? Object.values(err.fields).join(" ") : errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("retention.title")}>
      <form className="stack" onSubmit={submit}>
        <Field label={t("retention.delivery")} hint={t("retention.deliveryHint")}>
          <Input type="number" min={1} max={30} required value={f.retentionDays} onChange={e => setF({ ...f, retentionDays: e.target.value })} />
        </Field>
        <Field label={t("retention.activity")} hint={t("retention.activityHint")}>
          <Input type="number" min={1} max={365} required value={f.activityRetentionDays} onChange={e => setF({ ...f, activityRetentionDays: e.target.value })} />
        </Field>
        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row"><Button onClick={onClose}>{t("action.cancel")}</Button><Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button></div>
      </form>
    </Dialog>
  );
}

// Outgoing spam (route /admin/outbound-spam, "moderate"): messages held by
// the outbound spam block, every block, suspended senders, and for admins the
// settings. Moderators who are not admins also review the kept outside
// forwards here (admins have them on the platform domains page).

import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { api, errorMessage, query, useCan, useServerEvents, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, Checkbox, Dialog, EmptyState, Facts, Field, Panel, PanelHead, Segmented, Select, Spinner, Status, Textarea, type StatusTone,
} from "@/components/ui";
import { formatBytes, formatDate, useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import { ForwardReviewSection } from "../ForwardReviewSection";
import { OutboundSpamSettings } from "./OutboundSpamSettings";
import type { HeldContent, HeldDetail, SpamEntry, SpamScore, Suspension } from "./types";
import "../mail.css";
import "./outboundspam.css";
import { t as liveT, useT } from "./i18n";

type View = "held" | "log" | "suspended" | "settings";
const LIVE = ["outbound.held", "outbound.suspended"];

const score1 = (n: number) => liveT.number(n, { minimumFractionDigits: 1, maximumFractionDigits: 1 });

export function OutboundSpamPage() {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const admin = useCan()("admin");
  const asked = (params.get("view") as View) || "held";
  const view = asked === "settings" && !admin ? "held" : asked;
  return (
    <AdminFrame title={t("page.title")} text={t("page.text")}>
      <div>
        <Segmented<View> name="os-view" label={t("page.view")} value={view} onChange={v => setParams(v === "held" ? {} : { view: v })}
          options={[
            { value: "held", label: t("page.held"), icon: "clock" },
            { value: "log", label: t("page.blocked"), icon: "alert-octagon" },
            { value: "suspended", label: t("page.suspended"), icon: "user-check" },
            ...(admin ? [{ value: "settings" as const, label: t("page.settings"), icon: "settings" as const }] : []),
          ]} />
      </div>
      {!admin && view === "held" && <ForwardReviewSection />}
      {view === "held" ? <SpamList held /> : view === "log" ? <SpamList /> : view === "suspended" ? <Suspended /> : <Panel><OutboundSpamSettings /></Panel>}
    </AdminFrame>
  );
}

function verdictOf(e: SpamEntry): { tone: StatusTone; word: string } {
  if (e.decision === "approved") return { tone: "ok", word: liveT("verdict.approved") };
  if (e.decision === "rejected") return { tone: "danger", word: liveT("verdict.rejectedByAdmin") };
  if (e.verdict === "hold") return { tone: "warn", word: liveT("verdict.held") };
  return { tone: "danger", word: e.virus ? liveT("verdict.virus") : liveT("verdict.refused") };
}

/** Score breakdown, largest contributions first. */
export function ScoreBreakdown({ reasons, score }: { reasons: SpamScore[]; score: number }) {
  const t = useT();
  const rs = [...reasons].sort((a, b) => b.points - a.points);
  return (
    <div className="os-score">
      <div className="os-score-total"><span className="muted">{t("score")}</span> <b>{score1(score)}</b></div>
      <ul className="os-reasons">
        {rs.map((r, i) => (
          <li key={i}><span className="mono">{r.reason}</span><span className="os-pts">{r.points > 0 ? "+" : ""}{score1(r.points)}</span></li>
        ))}
      </ul>
    </div>
  );
}

function SpamList({ held }: { held?: boolean }) {
  const t = useT();
  const [verdict, setVerdict] = useState("");
  const [items, setItems] = useState<SpamEntry[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const base = held ? "/api/admin/outbound/spam/held" : "/api/admin/outbound/spam/log";

  const load = async (more: boolean, signal?: AbortSignal) => {
    setLoading(true);
    try {
      const p = await api.get<Page<SpamEntry>>(base + query({ verdict: held ? null : verdict || null, limit: 50, cursor: more ? cursor : null }), { signal });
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
    void load(false, c.signal);
    return () => c.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [held, verdict]);
  useServerEvents(() => { void load(false); }, LIVE);

  return (
    <Panel>
      <PanelHead title={held ? t("list.waiting") : t("list.blocked")} icon={held ? "clock" : "alert-octagon"}
        aside={<div className="btn-row">
          {!held && <Select value={verdict} onChange={e => setVerdict(e.target.value)} aria-label={t("list.verdict")} style={{ width: "auto" }}
            options={[{ value: "", label: t("list.heldAndRefused") }, { value: "hold", label: t("verdict.held") }, { value: "reject", label: t("verdict.refused") }]} />}
          <Button variant="ghost" icon="refresh" onClick={() => void load(false)}>{t("action.refresh")}</Button>
        </div>} />
      {error && <Alert tone="error">{error}</Alert>}
      {!loading && items.length === 0 ? (
        held
          ? <EmptyState icon="circle-check" title={t("list.nothingHeld")}>{t("list.nothingHeldText")}</EmptyState>
          : <EmptyState icon="shield" title={t("list.nothingBlocked")}>{t("list.nothingBlockedText")}</EmptyState>
      ) : (
        <div className="mq-scroll">
          <table className="mq-table">
            <thead><tr><th>{t("list.status")}</th><th>{t("list.sender")}</th><th>{t("list.reason")}</th><th className="num">{t("score")}</th><th className="num">{t("list.recipients")}</th><th>{t("list.when")}</th></tr></thead>
            <tbody>
              {items.map(e => {
                const v = verdictOf(e);
                const top = [...e.reasons].sort((a, b) => b.points - a.points)[0];
                const clickable = e.queueId > 0;
                return (
                  <tr key={e.id} className={clickable ? "mq-click" : undefined} tabIndex={clickable ? 0 : undefined}
                    onClick={() => clickable && setOpen(e.queueId)} onKeyDown={k => { if (k.key === "Enter" && clickable) setOpen(e.queueId); }}>
                    <td><Status tone={v.tone}>{v.word}</Status>{e.kind === "forward" && <div className="mq-sub">{t("list.forward")}</div>}</td>
                    <td>{e.email || e.mailFrom || t("list.user", { id: e.userId })}{e.email && e.mailFrom && e.mailFrom !== e.email && <div className="mq-sub">{e.mailFrom}</div>}</td>
                    {/* No subject: held mail's content stays with its sender (secrecy of telecommunications). */}
                    <td>{top ? <span className="mono">{e.virus ? t("list.virus", { name: e.virus }) : top.reason}</span> : <span className="faint">-</span>}{e.consent === "granted" && <div className="mq-sub">{t("held.consentGranted")}</div>}</td>
                    <td className="num">{score1(e.score)}</td>
                    <td className="num">{t.number(e.rcpts)}</td>
                    <td>{formatDate(e.createdAt)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {loading && <div className="btn-row mt"><Spinner /><span className="muted">{t("word.loading")}</span></div>}
      {cursor && !loading && <div className="btn-row mt"><Button onClick={() => void load(true)}>{t("action.loadMore")}</Button></div>}
      {open !== null && <HeldDrawer id={open} onClose={() => setOpen(null)} onChanged={() => void load(false)} />}
    </Panel>
  );
}

/**
 * Review of one held (or formerly held) message. By default only its
 * traffic data and the automated result (secrecy of telecommunications,
 * docs/TEAM.md "Held mail"); the content only with the sender's consent,
 * opened on purpose and logged by the server. Approve any time; reject once
 * the sender's time to answer is over (or they allowed the review).
 */
export function HeldDrawer({ id, onClose, onChanged }: { id: number; onClose: () => void; onChanged: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const d = useLoad(signal => api.get<HeldDetail>(`/api/admin/outbound/spam/held/${id}`, { signal }), [id]);
  const [busy, setBusy] = useState(false);
  const [dsn, setDsn] = useState(true);
  const [note, setNote] = useState("");
  const [content, setContent] = useState<HeldContent | null>(null);
  const [showHeaders, setShowHeaders] = useState(false);
  const isHeld = d.data?.status === "held";

  const approve = async () => {
    if (!(await confirm({ title: t("held.approveTitle"), body: t("held.approveBody"), ok: t("held.approve"), danger: false }))) return;
    setBusy(true);
    try {
      await api.post(`/api/admin/outbound/spam/held/${id}/approve`);
      toast(t("held.approved"));
      onChanged();
      onClose();
    } catch (e) { toast.error(e); setBusy(false); }
  };
  const reject = async () => {
    if (!(await confirm({ title: t("held.rejectTitle"), body: dsn ? t("held.rejectBodyDsn") : t("held.rejectBody"), ok: t("held.reject") }))) return;
    setBusy(true);
    try {
      await api.post(`/api/admin/outbound/spam/held/${id}/reject`, { dsn, note: note.trim() });
      toast(t("held.rejected"));
      onChanged();
      onClose();
    } catch (e) { toast.error(e); setBusy(false); }
  };
  const open = async () => {
    if (!(await confirm({ title: t("held.showContentTitle"), body: t("held.showContentBody"), ok: t("held.showContent"), danger: false }))) return;
    try {
      setContent(await api.get<HeldContent>(`/api/admin/outbound/spam/held/${id}/content`));
    } catch (e) { toast.error(e); }
  };

  const e = d.data?.entry;
  const consentText = (x: SpamEntry) => {
    const date = x.consentUntil ? formatDate(x.consentUntil) : "";
    switch (x.consent) {
      case "asked": return d.data?.awaitingSender ? t("held.consentAsked", { date }) : t("held.consentExpired", { date });
      case "granted": return t("held.consentGranted");
      case "withdrawn": return t("held.consentWithdrawn");
      default: return t("held.consentNone");
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("held.title")} className="mq-dialog os-dialog"
      actions={<>
        <Button variant="ghost" onClick={onClose}>{t("action.close")}</Button>
        {isHeld && <Button variant="primary" icon="send" loading={busy} onClick={() => void approve()}>{t("held.approve")}</Button>}
        {isHeld && <Button variant="danger" icon="x" disabled={busy || d.data?.awaitingSender} onClick={() => void reject()}>{t("held.reject")}</Button>}
      </>}>
      {d.error && <Alert tone="error">{d.error}</Alert>}
      {!d.data || !e ? !d.error && <Spinner /> : (
        <div className="stack">
          {!isHeld && (() => {
            const state = e.decision === "approved" ? t("held.stateApproved") : e.decision === "rejected" ? t("held.stateRejected") : t("held.stateGone");
            return <Alert tone="info">{e.decidedAt
              ? t("held.stateAt", { state, date: formatDate(e.decidedAt), status: d.data.status })
              : t("held.state", { state, status: d.data.status })}</Alert>;
          })()}
          <Alert tone="info" icon="lock">{t("held.secrecy")}</Alert>
          <Facts items={[
            { label: t("list.sender"), value: e.email || (e.userId ? t("list.user", { id: e.userId }) : "-") },
            { label: t("held.envelopeSender"), value: e.mailFrom || t("held.none"), mono: true },
            { label: t("held.kind"), value: e.kind === "forward" ? t("list.forward") : t("held.sentByUser", { source: e.source || "?" }) },
            { label: t("list.recipients"), value: t.number(e.rcpts) },
            { label: t("held.domains"), value: d.data.domains.map(x => x.count > 1 ? `${x.domain} ×${x.count}` : x.domain).join(", ") || "-", mono: true },
            { label: t("held.size"), value: formatBytes(d.data.size) },
            { label: t("held.held"), value: formatDate(e.createdAt) },
            { label: t("held.consent"), value: consentText(e) },
            { label: t("held.queueId"), value: e.queueId, mono: true },
          ]} />
          <ScoreBreakdown reasons={content?.reasons ?? e.reasons} score={e.score} />
          {d.data.contentAllowed && !content && (
            <div className="btn-row"><Button icon="eye" onClick={() => void open()}>{t("held.showContent")}</Button></div>
          )}
          {content && (
            <div>
              <Alert tone="warn" icon="eye">{t("held.contentLogged")}</Alert>
              <div className="os-row-head">
                <b>{t("held.message")}</b>
                <Button size="sm" variant="ghost" onClick={() => setShowHeaders(x => !x)}>{showHeaders ? t("held.hideHeaders") : t("held.allHeaders")}</Button>
              </div>
              <dl className="os-headers">
                {content.headers.filter(h => showHeaders || /^(from|to|cc|subject)$/i.test(h.name)).map((h, i) => (
                  <div key={i}><dt>{h.name}</dt><dd>{h.value}</dd></div>
                ))}
              </dl>
              <pre className="os-text">{content.text || t("held.noText")}{content.textTruncated && "\n…"}</pre>
              {content.attachments.length > 0 && (
                <ul className="os-attach">
                  {content.attachments.map((a, i) => <li key={i}><span className="mono">{a.filename || t("held.unnamed")}</span> <span className="faint">{a.contentType}, {formatBytes(a.size)}</span></li>)}
                </ul>
              )}
              <b>{t("list.recipients")}</b>
              <ul className="os-rcpts">{content.recipients.map(r => <li key={r.id} className="mono">{r.rcpt} <span className="faint">{r.status}</span></li>)}</ul>
            </div>
          )}
          {isHeld && d.data.awaitingSender && e.consentUntil && <Alert tone="warn">{t("held.awaiting", { date: formatDate(e.consentUntil) })}</Alert>}
          {isHeld && !d.data.awaitingSender && e.kind === "user" && (
            <Field label={t("held.note")} hint={t("held.noteHint")}>
              <Textarea value={note} maxLength={1000} rows={2} onChange={x => setNote(x.target.value)} />
            </Field>
          )}
          {isHeld && e.kind === "user" && <Checkbox label={t("held.dsn")} checked={dsn} onChange={x => setDsn(x.target.checked)} />}
        </div>
      )}
    </Dialog>
  );
}

function Suspended() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [all, setAll] = useState(false);
  const list = useLoad(signal => api.get<{ items: Suspension[] }>("/api/admin/outbound/spam/suspensions" + query({ all: all ? 1 : null }), { signal }), [all]);
  useServerEvents(() => { void list.reload(); }, LIVE);

  const lift = async (s: Suspension) => {
    if (!(await confirm({ title: t("susp.title", { name: s.email || t("list.user", { id: s.userId }) }), body: t("susp.body"), ok: t("susp.unblock"), danger: false }))) return;
    try {
      await api.delete(`/api/admin/outbound/spam/suspensions/${s.userId}`);
      toast(t("susp.unblocked"));
      void list.reload();
    } catch (e) { toast.error(e); }
  };

  return (
    <Panel>
      <PanelHead title={t("page.suspended")} icon="user-check" aside={<Button variant="ghost" onClick={() => setAll(a => !a)}>{all ? t("susp.onlyActive") : t("susp.includeLifted")}</Button>} />
      <div className="stack">
        {list.error && <Alert tone="error">{list.error}</Alert>}
        <p className="faint">{t("susp.text")}</p>
        {!list.data ? !list.error && <Spinner /> : list.data.items.length === 0 ? (
          <EmptyState icon="circle-check" title={t("susp.empty")}>{t("susp.emptyText")}</EmptyState>
        ) : (
          <div className="mq-scroll">
            <table className="mq-table">
              <thead><tr><th>{t("susp.account")}</th><th>{t("susp.reason")}</th><th className="num">{t("susp.blocks")}</th><th>{t("susp.suspended")}</th><th /></tr></thead>
              <tbody>
                {list.data.items.map(s => (
                  <tr key={s.userId + s.suspendedAt}>
                    <td>{s.email || t("list.user", { id: s.userId })}</td>
                    <td>{suspensionReason(s.reason, t)}</td>
                    <td className="num">{t.number(s.blocks)}</td>
                    <td>{formatDate(s.suspendedAt)}{s.clearedAt && <div className="mq-sub">{t("susp.lifted", { date: formatDate(s.clearedAt) })}</div>}</td>
                    <td className="num">{!s.clearedAt && <Button size="sm" onClick={() => void lift(s)}>{t("susp.unblock")}</Button>}</td>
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

/** The stored suspension reason ("3 spam blocks within 24h") in the admin's language. */
function suspensionReason(reason: string, t: ReturnType<typeof useT>): string {
  const m = /^(\d+) spam blocks within (\d+)h$/.exec(reason);
  return m ? t("susp.reasonBlocks", { n: Number(m[1]), h: Number(m[2]) }) : reason;
}

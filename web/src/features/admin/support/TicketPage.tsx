import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { api, ApiError, errorMessage, useCan, withAccount } from "@/api";
import { useToast } from "@/components/providers";
import {
  Alert, Button, ButtonLink, Checkbox, Dialog, Field, Icon, Input, Panel, PanelHead, Select, Spinner, Status, Tabs, Textarea,
} from "@/components/ui";
import { formatBytes } from "@/features/domains/util";
import { SandboxedFrame } from "@/features/mail/SandboxedFrame";
import { useT } from "./i18n";
import { TakedownDialog } from "../TakedownDialog";
import { useT as useNoticeT } from "../i18nNotices";
import { DeskFrame, NoAccess, ticketTone } from "./SupportPage";
import type { Message, Person, Snippet, TicketDetail, TicketStatus } from "./types";
import "./support.css";

/** Sanitized customer HTML in a frame without scripts, forms or same-origin access. */
function frameDocument(html: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><base target="_blank">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>
  html { color-scheme: light; }
  body { margin: 0; padding: 14px; font: 14px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #1b1b20; background: #fff; overflow-wrap: anywhere; }
  table { max-width: 100%; }
  blockquote { margin: 0.5em 0; padding-left: 0.8em; border-left: 2px solid #d4d4da; color: #3c3c44; }
  pre { white-space: pre-wrap; }
  a { color: #2457c5; }
</style></head><body>${html}</body></html>`;
}

const KIND_LABEL = { customer: "t.customer", staff: "t.staff", note: "t.note", system: "t.system" } as const;

/** /admin/support/:id — one ticket: the conversation, reply or note, and the side card. */
export function TicketPage() {
  const t = useT();
  const toast = useToast();
  const id = Number(useParams().id);
  const [d, setD] = useState<TicketDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [forbidden, setForbidden] = useState(false);
  const [team, setTeam] = useState<Person[]>([]);
  const [snippets, setSnippets] = useState<Snippet[]>([]);
  const [deciding, setDeciding] = useState(false);
  const [takedown, setTakedown] = useState(false);
  const tn = useNoticeT();
  const moderate = useCan()("moderate");

  useEffect(() => {
    const c = new AbortController();
    setD(null);
    api.get<TicketDetail>(`/api/admin/support/tickets/${id}`, { signal: c.signal }).then(setD, e => {
      if (c.signal.aborted) return;
      if (e instanceof ApiError && e.status === 403) setForbidden(true); else setError(errorMessage(e));
    });
    return () => c.abort();
  }, [id]);
  useEffect(() => {
    void api.get<{ items: Person[] }>("/api/admin/support/team").then(r => setTeam(r.items), () => {});
    void api.get<{ items: Snippet[] }>("/api/admin/support/snippets").then(r => setSnippets(r.items), () => {});
  }, []);

  const patch = async (body: Record<string, unknown>) => {
    try {
      setD(await api.patch<TicketDetail>(`/api/admin/support/tickets/${id}`, body));
      toast(t("t.updated"));
    } catch (e) { toast.error(e); }
  };

  if (forbidden) return <DeskFrame title={t("title")}><NoAccess /></DeskFrame>;
  const tk = d?.ticket;
  return (
    <DeskFrame title={tk ? tk.subject : t("title")}
      text={tk ? `#${tk.id} · ${tk.requesterEmail || t("anonymous")}` : undefined}
      actions={<ButtonLink to="/admin/support" icon="arrow-left">{t("t.back")}</ButtonLink>}>
      {error && <Alert tone="error">{error}</Alert>}
      {!d || !tk ? !error && <Spinner /> : (
        <div className="sup-grid">
          <div className="sup-conv">
            {d.messages.map(m => <MessageCard key={m.id} m={m} />)}
            <Composer detail={d} snippets={snippets} onDone={setD} />
          </div>
          <aside className="sup-aside">
            <Panel>
              <div className="stack">
                <Field label={t("t.status")}>
                  <Select value={tk.status} onChange={e => void patch({ status: e.target.value })}
                    options={(["open", "waiting", "solved", "spam"] as TicketStatus[]).map(s => ({ value: s, label: t(`status.${s}`) }))} />
                </Field>
                <Field label={t("t.assignee")}>
                  <Select value={String(tk.assignee?.id ?? 0)} onChange={e => void patch({ assigneeId: Number(e.target.value) })}
                    options={[{ value: "0", label: t("nobody") },
                      ...team.map(p => ({ value: String(p.id), label: p.name || p.email })),
                      ...(tk.assignee && !team.some(p => p.id === tk.assignee!.id) ? [{ value: String(tk.assignee.id), label: tk.assignee.email }] : [])]} />
                </Field>
                <TagsField key={tk.tags.join(",")} tags={tk.tags} onSave={tags => void patch({ tags })} />
                <div className="sup-meta">
                  <span>
                    {tk.priority > 0 && <><Status tone="danger">{t("prio.high")}</Status> </>}
                    <Status tone={ticketTone(tk.status)}>{t(`status.${tk.status}`)}</Status>
                  </span>
                  <small>{t("t.created")}: {t.date(tk.createdAt, "dateTime")}</small>
                  <small>{t("t.via")}: {tk.source === "app" ? t("fromApp") : tk.supportAddress}</small>
                  {tk.replyTo && <small>{t("t.replyGoesTo", { email: tk.replyTo })}</small>}
                  {tk.category && <small>{t(`cat.${tk.category}` as "cat.")}</small>}
                </div>
                <Button size="sm" icon="mail" onClick={() => void patch({ unread: true })}>{t("t.markUnread")}</Button>
                {tk.category === "illegal_content" && (tk.requesterEmail
                  ? <Button size="sm" icon="send" onClick={() => setDeciding(true)}>{t("dec.action")}</Button>
                  : <small className="faint">{t("dec.anonymous")}</small>)}
                {moderate && <Button size="sm" icon="alert" onClick={() => setTakedown(true)}>{tn("takedown.action")}</Button>}
              </div>
            </Panel>
            <Panel>
              <PanelHead title={t("t.customer")} icon="users" />
              <dl className="sup-cust">
                <dt>{t("t.cust.email")}</dt><dd className="mono">{d.customer.email || <span className="faint">{t("anonymous")}</span>}</dd>
                {d.customer.name && <><dt>{t("t.cust.name")}</dt><dd>{d.customer.name}</dd></>}
                <dt>{t("t.cust.account")}</dt>
                <dd>{d.customer.user
                  ? <Link to={`/admin/users/${d.customer.user.id}`}>{d.customer.user.email}</Link>
                  : <span className="faint">{t("t.cust.none")}</span>}</dd>
                <dt>{t("t.cust.tickets")}</dt>
                <dd>{d.customer.email
                  ? <Link to={`/admin/support?f=all&q=${encodeURIComponent(d.customer.email)}`}>{t.number(d.customer.tickets)}</Link>
                  : t.number(d.customer.tickets)}</dd>
              </dl>
              <p className="faint sup-small">{t("t.cust.privacy")}</p>
            </Panel>
          </aside>
        </div>
      )}
      {takedown && tk && <TakedownDialog ticketId={tk.id} onClose={() => setTakedown(false)}
        onSent={(r, target, measure) => {
          // An internal note keeps the ticket's history complete.
          void api.post<TicketDetail>(`/api/admin/support/tickets/${tk.id}/notes`, { message: tn("takedown.ticketNote", { number: r.number, target, measure }) })
            .then(setD, () => {});
        }} />}
      {deciding && tk && <DecisionDialog id={tk.id} onClose={() => setDeciding(false)} onDone={x => { setD(x); setDeciding(false); }} />}
    </DeskFrame>
  );
}

const DECISIONS = ["action_taken", "no_action", "not_illegal", "insufficient"] as const;

/** The decision notice to the notifier (DSA Art. 16(5)), sent as a reply; the ticket is solved afterwards by default. */
function DecisionDialog({ id, onClose, onDone }: { id: number; onClose: () => void; onDone: (d: TicketDetail) => void }) {
  const t = useT();
  const toast = useToast();
  const [decision, setDecision] = useState<(typeof DECISIONS)[number]>("action_taken");
  const [text, setText] = useState("");
  const [automated, setAutomated] = useState(false);
  const [after, setAfter] = useState<"solved" | "waiting" | "open">("solved");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e?: FormEvent) => {
    e?.preventDefault();
    if (!text.trim()) return;
    setBusy(true);
    setError(null);
    try {
      onDone(await api.post<TicketDetail>(`/api/admin/support/tickets/${id}/decision`, { decision, text, automated, status: after }));
      toast(t("dec.sent"));
    } catch (err) { setError(errorMessage(err)); } finally { setBusy(false); }
  };

  return (
    <Dialog open onClose={() => { if (!busy) onClose(); }} title={t("dec.action")}
      actions={<>
        <Button disabled={busy} onClick={onClose}>{t("action.cancel")}</Button>
        <Button variant="primary" icon="send" loading={busy} disabled={!text.trim()} onClick={() => void submit()}>{t("dec.send")}</Button>
      </>}>
      <form className="stack" onSubmit={e => void submit(e)}>
        <p className="muted">{t("dec.text")}</p>
        <Field label={t("dec.decision")}>
          <Select value={decision} onChange={e => setDecision(e.target.value as typeof decision)}
            options={DECISIONS.map(x => ({ value: x, label: t(`dec.${x}`) }))} />
        </Field>
        <Field label={t("dec.reasons")} hint={t("dec.reasonsHint")}>
          <Textarea rows={6} maxLength={10000} required value={text} onChange={e => setText(e.target.value)} />
        </Field>
        <Checkbox label={t("dec.automated")} checked={automated} onChange={e => setAutomated(e.target.checked)} />
        <Field label={t("dec.after")}>
          <Select value={after} onChange={e => setAfter(e.target.value as typeof after)}
            options={(["solved", "waiting", "open"] as const).map(s => ({ value: s, label: t(`t.after.${s}`) }))} />
        </Field>
        {error && <Alert tone="error">{error}</Alert>}
      </form>
    </Dialog>
  );
}

function MessageCard({ m }: { m: Message }) {
  const t = useT();
  const [html, setHtml] = useState(false);
  const who = m.kind === "customer" || m.kind === "system"
    ? (m.fromName ? `${m.fromName} <${m.fromEmail}>` : m.fromEmail)
    : (m.author ? (m.author.name || m.author.email) : "");
  return (
    <article className={`sup-msg sup-msg-${m.kind}`}>
      <header>
        <span><b>{t(KIND_LABEL[m.kind])}</b>{who && <span className="sup-who"> · {who}</span>}</span>
        <time dateTime={m.createdAt}>{t.date(m.createdAt, "dateTime")}</time>
      </header>
      {m.kind === "customer" && m.verified === false && (
        <p className="sup-unverified" role="note">
          <Icon name="alert" /><span><b>{t("t.unverified")}</b> · {t("t.unverifiedTip")}</span>
        </p>
      )}
      {html && m.html
        ? <SandboxedFrame className="sup-frame" title={t("t.showHtml")} doc={frameDocument(m.html)} />
        : <p className="sup-text">{m.text}</p>}
      {(m.html || m.attachments.length > 0) && (
        <footer>
          {m.attachments.map(a => (
            <a key={a.id} className="chip" href={withAccount(`/api/admin/support/attachments/${a.id}`)} download={a.filename}>
              <Icon name="paperclip" />{a.filename} <small>{formatBytes(a.size)}</small>
            </a>
          ))}
          {m.html && <button type="button" className="linklike" onClick={() => setHtml(h => !h)}>{html ? t("t.showText") : t("t.showHtml")}</button>}
        </footer>
      )}
    </article>
  );
}

function TagsField({ tags, onSave }: { tags: string[]; onSave: (tags: string[]) => void }) {
  const t = useT();
  const [v, setV] = useState(tags.join(", "));
  const dirty = v !== tags.join(", ");
  return (
    <Field label={t("t.tags")} hint={t("t.tagsHint")}>
      <div className="sup-tags">
        <Input value={v} onChange={e => setV(e.target.value)} maxLength={400} />
        {dirty && <Button size="sm" onClick={() => onSave(v.split(",").map(s => s.trim()).filter(Boolean))}>{t("action.save")}</Button>}
      </div>
    </Field>
  );
}

function Composer({ detail, snippets, onDone }: { detail: TicketDetail; snippets: Snippet[]; onDone: (d: TicketDetail) => void }) {
  const t = useT();
  const toast = useToast();
  const [mode, setMode] = useState<"reply" | "note">("reply");
  const [text, setText] = useState("");
  const [after, setAfter] = useState<"waiting" | "solved" | "open">("waiting");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const tk = detail.ticket;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const path = `/api/admin/support/tickets/${tk.id}/${mode === "reply" ? "reply" : "notes"}`;
      onDone(await api.post<TicketDetail>(path, mode === "reply" ? { message: text, status: after } : { message: text }));
      setText("");
      toast(mode === "reply" ? t("t.sent") : t("t.noted"));
    } catch (err) { setError(errorMessage(err)); } finally { setBusy(false); }
  };

  return (
    <Panel className={mode === "note" ? "sup-compose sup-compose-note" : "sup-compose"}>
      <Tabs value={mode} onChange={setMode} label={t("t.reply")}
        items={[{ id: "reply", label: t("t.reply"), icon: "reply" }, { id: "note", label: t("t.noteTab"), icon: "lock" }]} />
      <form className="stack mt" onSubmit={submit}>
        <p className="faint sup-small">{mode === "reply" ? t("t.replyTo", { from: tk.supportAddress, to: tk.replyTo || tk.requesterEmail }) : t("t.noteHint")}</p>
        {mode === "reply" && snippets.length > 0 && (
          <Select value="" aria-label={t("t.snippet")} onChange={e => {
            const s = snippets.find(x => String(x.id) === e.target.value);
            if (s) setText(v => (v.trim() ? `${v.trimEnd()}\n\n${s.body}` : s.body));
          }} options={[{ value: "", label: t("t.snippet") }, ...snippets.map(s => ({ value: String(s.id), label: s.title }))]} />
        )}
        <Textarea value={text} rows={7} maxLength={50000} required onChange={e => setText(e.target.value)}
          aria-label={mode === "reply" ? t("t.reply") : t("t.noteTab")} />
        {error && <Alert tone="error">{error}</Alert>}
        <div className="sup-send">
          {mode === "reply" && (
            <Select value={after} aria-label={t("t.after")} onChange={e => setAfter(e.target.value as typeof after)}
              options={(["waiting", "solved", "open"] as const).map(s => ({ value: s, label: `${t("t.after")}: ${t(`t.after.${s}`)}` }))} />
          )}
          <Button type="submit" variant="primary" icon={mode === "reply" ? "send" : "check"} loading={busy}>
            {mode === "reply" ? t("t.send") : t("t.addNote")}
          </Button>
        </div>
      </form>
    </Panel>
  );
}

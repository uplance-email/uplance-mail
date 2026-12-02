import { useEffect, useMemo, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Checkbox, EmptyState, Field, Input, Section, Spinner, Status, Switch, Textarea } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import { useT } from "./i18n";
import { CHANNELS, type ChannelId, type ChannelInfo, type Delivery, type NewsInfo, type Post, type PostInput } from "./types";
import "./news.css";

const EMPTY: PostInput = { title: "", body: "", link: "", channels: { telegram: false, discord: false, home: true }, pin: false, linkPreview: true };

/** UTF-16 length, as maxLength and the server count. */
const len = (s: string) => s.length;

/** /admin/news — compose with a live preview per channel, publish, history. */
export function NewsPage() {
  const t = useT();
  const info = useLoad(signal => api.get<NewsInfo>("/api/admin/news", { signal }), []);
  const [posts, setPosts] = useState<Post[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Post | null>(null);
  const [form, setForm] = useState<PostInput>(EMPTY);

  const load = async (cursor?: string) => {
    try {
      const p = await api.get<Page<Post>>(`/api/admin/news/posts${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""}`);
      setPosts(old => (cursor && old ? [...old, ...p.items] : p.items));
      setNext(p.nextCursor);
    } catch (e) { setListError(errorMessage(e)); }
  };
  useEffect(() => { void load(); }, []);

  // A fresh form preselects every channel that is set up.
  useEffect(() => {
    if (!info.data) return;
    const ready = (id: ChannelId) => info.data!.channels.some(c => c.id === id && c.state === "ready");
    setForm(f => (editing ? f : { ...f, channels: { telegram: ready("telegram"), discord: ready("discord"), home: true } }));
  }, [info.data]); // eslint-disable-line react-hooks/exhaustive-deps

  const startEdit = (p: Post) => {
    const ready = (id: ChannelId) => !!info.data?.channels.some(c => c.id === id && c.state === "ready");
    setEditing(p);
    setForm({
      title: p.title, body: p.body, link: p.link, pin: p.pin, linkPreview: p.linkPreview,
      channels: p.draft ? { telegram: ready("telegram"), discord: ready("discord"), home: true }
        : { telegram: has(p, "telegram"), discord: has(p, "discord"), home: has(p, "home") },
    });
    window.scrollTo({ top: 0, behavior: "smooth" });
  };
  const stopEdit = () => {
    setEditing(null);
    const ready = (id: ChannelId) => !!info.data?.channels.some(c => c.id === id && c.state === "ready");
    setForm({ ...EMPTY, channels: { telegram: ready("telegram"), discord: ready("discord"), home: true } });
  };
  const replace = (p: Post) => setPosts(list => (list ? (list.some(x => x.id === p.id) ? list.map(x => (x.id === p.id ? p : x)) : [p, ...list]) : [p]));

  return (
    <AdminFrame title={t("n.title")} text={t("n.text")}>
      {info.error && <Alert tone="error">{info.error}</Alert>}
      {!info.data ? !info.error && <Spinner /> : (
        <Compose info={info.data} form={form} setForm={setForm} editing={editing} onCancel={stopEdit}
          onDone={p => { replace(p); stopEdit(); }} />
      )}
      <Section title={t("n.history")} icon="clock">
        {listError && <Alert tone="error">{listError}</Alert>}
        {!posts ? !listError && <Spinner /> : posts.length === 0 ? <EmptyState icon="file" title={t("n.historyEmpty")} /> : (
          <ul className="nw-history">
            {posts.map(p => <HistoryItem key={p.id} p={p} onEdit={() => startEdit(p)} onChange={replace} />)}
          </ul>
        )}
        {next && <ButtonRow><Button onClick={() => void load(next)}>{t("n.more")}</Button></ButtonRow>}
      </Section>
    </AdminFrame>
  );
}

const has = (p: Post, ch: ChannelId) => p.channels.some(d => d.channel === ch);

function Compose({ info, form, setForm, editing, onCancel, onDone }: {
  info: NewsInfo; form: PostInput; setForm: (f: (x: PostInput) => PostInput) => void; editing: Post | null;
  onCancel: () => void; onDone: (p: Post) => void;
}) {
  const t = useT();
  const confirm = useConfirm();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<Post | null>(null);
  const L = info.limits;
  const draft = !!editing?.draft;
  const live = !!editing && !draft;
  const set = (p: Partial<PostInput>) => setForm(f => ({ ...f, ...p }));
  const tgLen = len(form.body.trim()) + (form.title.trim() ? len(form.title.trim()) + 2 : 0) + (form.link.trim() ? len(form.link.trim()) + 2 : 0);
  const tgTooLong = form.channels.telegram && tgLen > L.telegram;
  const chosen = CHANNELS.filter(c => form.channels[c]);
  const label = (c: ChannelId) => t(`n.ch.${c}`);

  const submit = async (e: FormEvent, asDraft = false) => {
    e.preventDefault();
    setError(null);
    setFields({});
    if (!asDraft) {
      const ok = live
        ? await confirm({ title: t("n.confirm.edit"), body: t("n.confirm.editBody"), ok: t("n.save"), danger: false })
        : await confirm({ title: t("n.confirm.title"), body: t("n.confirm.body", { channels: chosen.map(label).join(", ") }), ok: t("n.publish"), danger: false });
      if (!ok) return;
    }
    setBusy(true);
    try {
      const body = { ...form, draft: asDraft || undefined };
      const p = live ? await api.put<Post>(`/api/admin/news/posts/${editing!.id}`, body)
        : draft ? await api.post<Post>(`/api/admin/news/posts/${editing!.id}/publish`, body)
          : await api.post<Post>("/api/admin/news/posts", body);
      setResult(p.draft ? null : p);
      const failed = p.channels.filter(d => d.status === "failed" || d.error);
      if (!p.draft) toast(failed.length ? t("n.result", { ok: okList(p, label), failed: failed.map(d => label(d.channel)).join(", ") }) : t("n.resultOk"));
      onDone(p);
    } catch (err) {
      if (isApiError(err, "validation_failed")) {
        setFields(err.fields);
        setError(t("n.invalid"));
      } else setError(errorMessage(err));
    } finally { setBusy(false); }
  };

  const hint = (k: string, fallback?: string) => (fields[k] ? <span className="nw-error">{fields[k]}</span> : fallback);
  return (
    <div className="nw-compose">
      <Section title={live ? t("n.edit") : draft ? t("n.editDraft") : t("n.compose")} icon="compose">
        <form className="stack" onSubmit={e => void submit(e)} noValidate>
          <Field label={t("n.f.title")} hint={hint("title")}>
            <Input value={form.title} maxLength={L.title} onChange={e => set({ title: e.target.value.replace(/[\r\n]+/g, " ") })} aria-invalid={!!fields.title || undefined} />
          </Field>
          <Field label={t("n.f.body")} hint={hint("body", t("n.f.bodyHint", { n: len(form.body), max: L.body }))}>
            <Textarea autoGrow rows={6} value={form.body} maxLength={L.body} onChange={e => set({ body: e.target.value })} aria-invalid={!!fields.body || undefined} />
          </Field>
          <small className="hint">{t("englishHint")}</small>
          {tgTooLong && <Alert tone="warn">{t("n.tooLongTelegram", { n: tgLen, max: L.telegram })}</Alert>}
          <Field label={t("n.f.link")} hint={hint("link", t("n.f.linkHint"))}>
            <Input type="url" inputMode="url" value={form.link} maxLength={L.link} placeholder="https://…" spellCheck={false}
              onChange={e => set({ link: e.target.value.trim() })} aria-invalid={!!fields.link || undefined} />
          </Field>
          {!live && (
            <fieldset className="nw-channels">
              <legend>{t("n.f.channels")}</legend>
              {info.channels.map(c => (
                <ChannelBox key={c.id} c={c} checked={form.channels[c.id]} onChange={v => set({ channels: { ...form.channels, [c.id]: v } })} />
              ))}
              {fields.channels && <span className="nw-error">{fields.channels}</span>}
            </fieldset>
          )}
          {form.channels.telegram && (
            <div className="nw-tg-opts">
              {!live && <Switch label={t("n.f.pin")} description={t("n.f.pinHint")} checked={form.pin} onChange={e => set({ pin: e.target.checked })} />}
              <Switch label={t("n.f.preview")} checked={form.linkPreview} onChange={e => set({ linkPreview: e.target.checked })} />
            </div>
          )}
          {error && <Alert tone="error">{error}</Alert>}
          <ButtonRow>
            <Button type="submit" variant="primary" icon="send" loading={busy} disabled={!form.body.trim() || (!live && chosen.length === 0)}>
              {live ? t("n.save") : t("n.publish")}
            </Button>
            {!editing && <Button disabled={busy || !form.body.trim()} onClick={e => void submit(e as unknown as FormEvent, true)}>{t("n.saveDraft")}</Button>}
            {editing && <Button variant="plain" onClick={onCancel}>{t("n.cancel")}</Button>}
          </ButtonRow>
          {result && <ResultList p={result} />}
        </form>
      </Section>
      <Section title={t("n.preview")} icon="eye">
        <Preview form={form} />
      </Section>
    </div>
  );
}

function okList(p: Post, label: (c: ChannelId) => string) {
  return p.channels.filter(d => d.status === "sent" && !d.error).map(d => label(d.channel)).join(", ") || "–";
}

function ChannelBox({ c, checked, onChange }: { c: ChannelInfo; checked: boolean; onChange: (v: boolean) => void }) {
  const t = useT();
  const off = c.state !== "ready";
  return (
    <div className="nw-channel">
      <Checkbox label={<>{t(`n.ch.${c.id}`)}{c.target && <span className="nw-target">{c.target}</span>}</>} checked={!off && checked}
        disabled={off} onChange={e => onChange(e.target.checked)} />
      {off && <small className="nw-missing">{t(c.state === "missing" ? "n.ch.missing" : "n.ch.invalid", { env: c.env.join(", ") })}</small>}
    </div>
  );
}

/** The latest outcome per channel, right under the button. */
function ResultList({ p }: { p: Post }) {
  return (
    <ul className="nw-result" aria-live="polite">
      {p.channels.map(d => <li key={d.channel}><DeliveryLine d={d} /></li>)}
    </ul>
  );
}

function DeliveryLine({ d }: { d: Delivery }) {
  const t = useT();
  const tone = d.status === "unknown" ? "warn" : d.status === "sent" && !d.error ? "ok" : d.status === "failed" || d.error ? "danger" : "neutral";
  return (
    <div className="nw-delivery">
      <Status tone={tone}>{t(`n.ch.${d.channel}`)} · {t(`n.st.${d.status}`)}{d.pinned ? ` · ${t("n.st.pinned")}` : ""}</Status>
      {d.error && d.errorCode === "unknown" && <small className="nw-reason">{t("n.code.unknownLine")}: {d.error}</small>}
      {d.error && d.errorCode !== "unknown" && <small className="nw-reason">{d.errorOp ? t(`n.op.${d.errorOp}`) : ""}{d.errorCode ? ` (${t(`n.code.${d.errorCode}`)})` : ""}: {d.error}</small>}
      {d.pinError && <small className="nw-reason">{t("n.pinRefused", { reason: d.pinError })}</small>}
    </div>
  );
}

function HistoryItem({ p, onEdit, onChange }: { p: Post; onEdit: () => void; onChange: (p: Post) => void }) {
  const t = useT();
  const confirm = useConfirm();
  const toast = useToast();
  const [busy, setBusy] = useState<"" | "retry" | "delete">("");
  const act = async (kind: "retry" | "delete") => {
    if (kind === "delete" && !(await confirm({ title: t("n.confirm.delete"), body: t("n.confirm.deleteBody"), ok: t("n.a.delete") }))) return;
    setBusy(kind);
    try {
      onChange(kind === "delete" ? await api.delete<Post>(`/api/admin/news/posts/${p.id}`) : await api.post<Post>(`/api/admin/news/posts/${p.id}/retry`));
    } catch (e) { toast(errorMessage(e)); } finally { setBusy(""); }
  };
  return (
    <li className={`nw-item${p.deletedAt ? " nw-item-deleted" : ""}`}>
      <div className="nw-item-head">
        <time dateTime={p.createdAt}>{t.date(p.createdAt, "dateTime")}</time>
        {p.draft && <Status tone="warn">{t("n.draft")}</Status>}
        {p.deletedAt && <Status>{t("n.deleted")}</Status>}
      </div>
      <h3 className="nw-item-title">{p.title || <span className="faint">{t("n.untitled")}</span>}</h3>
      <p className="nw-item-body">{p.body}</p>
      {p.channels.length > 0 && <div className="nw-deliveries">{p.channels.map(d => <DeliveryLine key={d.channel} d={d} />)}</div>}
      <ButtonRow className="nw-actions">
        {!p.deletedAt && <Button size="sm" icon="edit" onClick={onEdit}>{p.draft ? t("n.a.review") : t("n.a.edit")}</Button>}
        {p.retryable && <Button size="sm" icon="refresh" loading={busy === "retry"} onClick={() => void act("retry")}>{t("n.a.retry")}</Button>}
        {(!p.deletedAt || p.retryable) && !p.draft && (
          <Button size="sm" variant="plain" icon="trash" loading={busy === "delete"} onClick={() => void act("delete")}>{t("n.a.delete")}</Button>
        )}
      </ButtonRow>
    </li>
  );
}

/** How each channel shows the post, roughly; always text, never HTML. */
function Preview({ form }: { form: PostInput }) {
  const t = useT();
  const title = form.title.trim(), body = form.body.trim(), link = form.link.trim();
  const now = useMemo(() => new Date().toISOString(), []);
  if (!body && !title) return <p className="faint">{t("n.previewEmpty")}</p>;
  const shown = CHANNELS.filter(c => form.channels[c]);
  return (
    <div className="nw-previews">
      {(shown.length ? shown : (["home"] as ChannelId[])).map(c => (
        <figure key={c} className="nw-pv">
          <figcaption>{t(`n.ch.${c}`)}</figcaption>
          {c === "telegram" && (
            <div className="nw-tg">
              {title && <b className="nw-tg-title">{title}</b>}
              <p>{body}</p>
              {link && <span className="nw-tg-link">{link}</span>}
              {link && form.linkPreview && <span className="nw-tg-card">{hostOf(link)}</span>}
            </div>
          )}
          {c === "discord" && (
            <div className="nw-dc">
              {title && <span className="nw-dc-title">{title}</span>}
              <p>{body}</p>
              {link && <span className="nw-dc-link">{link}</span>}
            </div>
          )}
          {c === "home" && (
            <article className="nw-home">
              <time>{t.date(now, "date")}</time>
              {title && <h4>{title}</h4>}
              <p>{body}</p>
              {link && <span className="nw-home-link">{hostOf(link)} ↗</span>}
            </article>
          )}
        </figure>
      ))}
    </div>
  );
}

function hostOf(url: string) {
  try { return new URL(url).host; } catch { return url; }
}

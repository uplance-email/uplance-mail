import { useEffect, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, ButtonLink, ButtonRow, Chip, EmptyState, Field, Input, Section, Segmented, Select, Spinner, Textarea,
} from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import {
  APPLICATION_STATUSES, APPLY_LIMITS, EMPLOYMENT_TYPES, httpUrl, POSTING_LIMITS, POSTING_STATUSES, WORKPLACES,
  type ApplicationStatus, type PostingStatus,
} from "@/features/jobs/types";
import { AdminFrame } from "../AdminFrame";
import { useT } from "./i18n";
import { statusTone, useDeletePosting } from "./JobsAdminPage";
import type { AdminPosting, Application, PostingInput } from "./types";
import "./jobs-admin.css";

const EMPTY: PostingInput = {
  title: "", slug: "", team: "", location: "", employmentType: "full_time", workplace: "remote",
  summary: "", body: "", status: "draft",
};

const toInput = (p: AdminPosting): PostingInput => ({
  title: p.title ?? "", slug: p.slug ?? "", team: p.team ?? "", location: p.location ?? "",
  employmentType: p.employmentType ?? "full_time", workplace: p.workplace ?? "remote",
  summary: p.summary ?? "", body: p.body ?? "", status: p.status ?? "draft",
});

/** /admin/jobs/new and /admin/jobs/:id — the posting's form; for an existing one also its applications. */
export function JobEditPage() {
  const t = useT();
  const { id: rawId } = useParams();
  const id = rawId ? Number(rawId) : 0;
  const isNew = !rawId;
  const badId = !isNew && !(Number.isInteger(id) && id > 0);
  const posting = useLoad<AdminPosting | "missing" | null>(
    signal => (isNew ? Promise.resolve(null) : badId ? Promise.resolve("missing" as const)
      : api.get<AdminPosting>(`/api/admin/jobs/${id}`, { signal })
        .catch(e => { if (isApiError(e) && e.status === 404) return "missing" as const; throw e; })),
    [id, isNew, badId],
  );
  const p = posting.data && posting.data !== "missing" ? posting.data : null;
  const setP = (f: (old: AdminPosting | null) => AdminPosting | null) =>
    posting.setData(o => f(o && o !== "missing" ? o : null));
  const title = isNew ? t("new.title") : p?.title || t("edit.title");
  const back = <Link className="jb-back" to="/admin/jobs">← {t("back")}</Link>;

  if (posting.data === "missing") {
    return (
      <AdminFrame title={t("edit.title")}>
        {back}
        <EmptyState icon="search" title={t("notFound")} actions={<ButtonLink to="/admin/jobs">{t("back")}</ButtonLink>} />
      </AdminFrame>
    );
  }

  return (
    <AdminFrame title={title}
      text={p ? <span className="jb-sub"><Chip tone={statusTone(p.status)}>{t(`st.${p.status}`)}</Chip><span>/jobs/{p.slug}</span></span> : undefined}
      actions={p?.status === "open" ? <ButtonLink to={`/jobs/${encodeURIComponent(p.slug)}`} icon="external" target="_blank" rel="noopener">{t("a.view")}</ButtonLink> : undefined}>
      {back}
      {posting.error && <Alert tone="error">{posting.error}</Alert>}
      {!isNew && !p ? !posting.error && <Spinner /> : (
        <>
          <PostingForm key={p?.id ?? "new"} posting={p} onSaved={x => setP(old => ({ ...x, body: x.body ?? old?.body, applications: x.applications ?? old?.applications ?? { total: 0, new: 0 } }))} />
          {p && <Applications posting={p} onCounts={c => setP(old => old && { ...old, applications: c })} />}
          {p && <DeleteSection posting={p} />}
        </>
      )}
    </AdminFrame>
  );
}

function PostingForm({ posting, onSaved }: { posting: AdminPosting | null; onSaved: (p: AdminPosting) => void }) {
  const t = useT();
  const toast = useToast();
  const navigate = useNavigate();
  const [form, setForm] = useState<PostingInput>(posting ? toInput(posting) : EMPTY);
  const [busy, setBusy] = useState(false);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const set = (x: Partial<PostingInput>) => setForm(f => ({ ...f, ...x }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setFields({});
    const missing: Record<string, string> = {};
    if (!form.title.trim()) missing.title = "required";
    if (form.status === "open" && !form.body.trim()) missing.body = "required";
    if (Object.keys(missing).length) { setFields(missing); setError(t("err.fields")); return; }
    setBusy(true);
    const body: PostingInput = { ...form, title: form.title.trim(), slug: form.slug.trim(), team: form.team.trim(), location: form.location.trim() };
    try {
      if (posting) {
        const saved = await api.put<AdminPosting>(`/api/admin/jobs/${posting.id}`, body);
        onSaved(saved);
        setForm(toInput({ ...saved, body: saved.body ?? body.body }));
        toast(t("saved"));
      } else {
        const created = await api.post<AdminPosting>("/api/admin/jobs", body);
        toast(t("created"));
        navigate(`/admin/jobs/${created.id}`, { replace: true });
      }
    } catch (err) {
      if (isApiError(err, "slug_taken")) { setFields({ slug: "slug_taken" }); setError(t("err.slugTaken")); }
      else if (isApiError(err, "validation_failed") || isApiError(err, "invalid")) { setFields(err.fields); setError(t("err.fields")); }
      else setError(errorMessage(err));
    } finally { setBusy(false); }
  };

  const reason = (k: keyof PostingInput) => {
    const r = fields[k];
    if (k === "body" && r === "required") return t("err.bodyOpen");
    if (r === "slug_taken") return t("err.slugTaken");
    return r === "required" || r === "too_long" || r === "invalid" ? t(`err.${r}`) : r;
  };
  const hint = (k: keyof PostingInput, fallback?: string) => (fields[k] ? <span className="jb-err">{reason(k)}</span> : fallback);
  const inv = (k: keyof PostingInput) => (fields[k] ? true : undefined);

  return (
    <Section title={t("form")} icon="edit" text={t("form.text")}>
      <form className="stack" onSubmit={e => void submit(e)} noValidate>
        <Field label={t("f.title")} hint={hint("title")}>
          <Input value={form.title} maxLength={POSTING_LIMITS.title} required aria-invalid={inv("title")} onChange={e => set({ title: e.target.value })} />
        </Field>
        <Field label={t("f.slug")} hint={hint("slug", t("f.slugHint", { slug: form.slug.trim() || "…" }))}>
          <Input value={form.slug} maxLength={POSTING_LIMITS.slug} autoCapitalize="off" spellCheck={false} aria-invalid={inv("slug")}
            onChange={e => set({ slug: e.target.value.toLowerCase().replace(/\s+/g, "-") })} />
        </Field>
        <div className="jb-pair">
          <Field label={t("f.team")} hint={hint("team")}>
            <Input value={form.team} maxLength={POSTING_LIMITS.team} aria-invalid={inv("team")} onChange={e => set({ team: e.target.value })} />
          </Field>
          <Field label={t("f.location")} hint={hint("location")}>
            <Input value={form.location} maxLength={POSTING_LIMITS.location} aria-invalid={inv("location")} onChange={e => set({ location: e.target.value })} />
          </Field>
          <Field label={t("f.type")} hint={hint("employmentType")}>
            <Select value={form.employmentType} aria-invalid={inv("employmentType")}
              onChange={e => set({ employmentType: e.target.value as PostingInput["employmentType"] })}
              options={EMPLOYMENT_TYPES.map(x => ({ value: x, label: t(`type.${x}`) }))} />
          </Field>
          <Field label={t("f.workplace")} hint={hint("workplace")}>
            <Select value={form.workplace} aria-invalid={inv("workplace")}
              onChange={e => set({ workplace: e.target.value as PostingInput["workplace"] })}
              options={WORKPLACES.map(x => ({ value: x, label: t(`place.${x}`) }))} />
          </Field>
        </div>
        <Field label={t("f.summary")} hint={hint("summary", t("f.summaryHint"))}>
          <Textarea autoGrow rows={2} value={form.summary} maxLength={POSTING_LIMITS.summary} aria-invalid={inv("summary")} onChange={e => set({ summary: e.target.value })} />
        </Field>
        <Field label={t("f.body")} hint={hint("body", t("f.bodyHint"))}>
          <Textarea autoGrow rows={10} value={form.body} maxLength={POSTING_LIMITS.body} aria-invalid={inv("body")} onChange={e => set({ body: e.target.value })} />
        </Field>
        <div className="field jb-seg">
          <span className="label">{t("f.status")}</span>
          <Segmented<PostingStatus> name="jb-status" label={t("f.status")} value={form.status} onChange={v => set({ status: v })}
            options={POSTING_STATUSES.map(x => ({ value: x, label: t(`st.${x}`) }))} />
          <small className="hint">{hint("status", t("f.statusHint"))}</small>
        </div>
        {error && <Alert tone="error">{error}</Alert>}
        <ButtonRow>
          <Button type="submit" variant="primary" icon="check" loading={busy}>{posting ? t("save") : t("create")}</Button>
        </ButtonRow>
      </form>
    </Section>
  );
}

function DeleteSection({ posting }: { posting: AdminPosting }) {
  const t = useT();
  const navigate = useNavigate();
  const del = useDeletePosting();
  return (
    <Section title={t("del")} icon="trash" text={t("del.text")} danger>
      <ButtonRow>
        <Button variant="danger" icon="trash" onClick={async () => { if (await del(posting)) navigate("/admin/jobs", { replace: true }); }}>
          {t("del")}
        </Button>
      </ButtonRow>
    </Section>
  );
}

function Applications({ posting, onCounts }: { posting: AdminPosting; onCounts: (c: { total: number; new: number }) => void }) {
  const t = useT();
  const { hash } = useLocation();
  const list = useLoad(
    signal => api.get<{ applications: Application[] }>(`/api/admin/jobs/${posting.id}/applications`, { signal }),
    [posting.id],
  );
  const apps = list.data?.applications ?? null;

  // /admin/jobs/:id#applications (the list's counts link here): scroll once the list is in.
  useEffect(() => {
    if (hash === "#applications" && apps) document.getElementById("applications")?.scrollIntoView({ block: "start" });
  }, [hash, apps !== null]); // eslint-disable-line react-hooks/exhaustive-deps

  const update = (next: Application[]) => {
    list.setData({ applications: next });
    onCounts({ total: next.length, new: next.filter(a => a.status === "new").length });
  };

  return (
    <div id="applications" className="jb-apps-anchor">
      <Section title={t("apps.title")} icon="users" text={t("apps.text")}>
        {list.error && <Alert tone="error">{list.error}</Alert>}
        {!apps ? !list.error && <Spinner /> : apps.length === 0 ? <EmptyState icon="inbox" title={t("apps.empty")} /> : (
          <ul className="jb-apps">
            {apps.map(a => (
              <ApplicationCard key={a.id} a={a}
                onChange={x => update(apps.map(y => (y.id === x.id ? x : y)))}
                onDeleted={() => update(apps.filter(y => y.id !== a.id))} />
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}

/** A mailto: link to addr, local part and domain each encoded, so nothing in it can add headers or recipients. */
function mailtoHref(addr: string): string {
  const at = addr.lastIndexOf("@");
  if (at <= 0) return `mailto:${encodeURIComponent(addr)}`;
  return `mailto:${encodeURIComponent(addr.slice(0, at))}@${encodeURIComponent(addr.slice(at + 1))}`;
}

function ApplicationCard({ a, onChange, onDeleted }: { a: Application; onChange: (a: Application) => void; onDeleted: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [note, setNote] = useState(a.note ?? "");
  const [savingNote, setSavingNote] = useState(false);
  const [savingStatus, setSavingStatus] = useState(false);
  const links = (a.links ?? []).map(l => httpUrl(l)).filter((u): u is URL => !!u);

  const patch = async (body: { status?: ApplicationStatus; note?: string }) => {
    const x = await api.patch<Application>(`/api/admin/jobs/applications/${a.id}`, body);
    onChange({ ...a, ...x });
    return x;
  };

  const changeStatus = async (s: ApplicationStatus) => {
    setSavingStatus(true);
    try { await patch({ status: s }); toast(t("app.statusSaved")); }
    catch (e) { toast.error(e); }
    finally { setSavingStatus(false); }
  };

  const saveNote = async () => {
    setSavingNote(true);
    try { const x = await patch({ note }); setNote(x.note ?? note); toast(t("app.noteSaved")); }
    catch (e) { toast.error(e); }
    finally { setSavingNote(false); }
  };

  const remove = async () => {
    if (!await confirm({ title: t("app.del.confirm", { name: a.name || a.email }), body: t("app.del.body"), ok: t("a.delete") })) return;
    try { await api.delete(`/api/admin/jobs/applications/${a.id}`); toast(t("app.deleted")); onDeleted(); }
    catch (e) { toast.error(e); }
  };

  return (
    <li className={a.status === "new" ? "jb-app jb-app-new" : "jb-app"}>
      <header className="jb-app-head">
        <div className="jb-app-who">
          <b>{a.name}</b>
          <a href={mailtoHref(a.email)}>{a.email}</a>
          <small>{t("app.received", { date: t.date(a.createdAt, "dateTime") })}</small>
        </div>
        <label className="jb-app-status">
          <span className="sr-only">{t("app.status")}</span>
          <Select value={a.status} disabled={savingStatus} onChange={e => void changeStatus(e.target.value as ApplicationStatus)}
            options={APPLICATION_STATUSES.map(s => ({ value: s, label: t(`app.st.${s}`) }))} />
        </label>
      </header>

      {links.length > 0 && (
        <ul className="jb-app-links" aria-label={t("app.links")}>
          {links.map(u => (
            <li key={u.href}>
              <a href={u.href} target="_blank" rel="noopener noreferrer nofollow">{u.host}{u.pathname !== "/" ? u.pathname : ""}</a>
            </li>
          ))}
        </ul>
      )}

      {a.message && <p className="jb-app-msg">{a.message}</p>}

      <Field label={t("app.note")} hint={t("app.noteHint")}>
        <Textarea autoGrow rows={2} value={note} maxLength={APPLY_LIMITS.note} onChange={e => setNote(e.target.value)} />
      </Field>
      <div className="jb-app-actions">
        <Button size="sm" icon="check" loading={savingNote} disabled={note === (a.note ?? "")} onClick={() => void saveNote()}>{t("app.saveNote")}</Button>
        <Button size="sm" variant="danger-ghost" icon="trash" onClick={() => void remove()}>{t("app.delete")}</Button>
      </div>
    </li>
  );
}

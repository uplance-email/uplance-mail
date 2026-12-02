// Admin, Documents (/admin/documents, the owner's): the documents team
// members sign before a role. Each saved version is immutable with the
// SHA-256 of its text; "New version" starts from the current text and
// retires it on saving. Backend: internal/accounts/esign.go.

import { useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { api } from "@/api";
import { useToast } from "@/components/providers";
import {
  Alert, Button, ButtonRow, Checkbox, Chip, Dialog, EmptyState, Field, Input, Panel, PanelHead, Row, Rows, Spinner, Textarea,
} from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { Markdown } from "@/features/settings/documents/Markdown";
import { useT } from "@/features/settings/documents/i18n";
import type { SignDocument } from "@/features/settings/documents/types";
import { AdminFrame } from "../AdminFrame";
import "@/features/settings/documents/documents.css";

const MAX_BODY = 200 * 1024;

type Draft = { slug: string; title: string; body: string; required: boolean; of?: string };

/** Versions grouped by document, current version first. */
function groups(docs: SignDocument[]): SignDocument[][] {
  const by = new Map<string, SignDocument[]>();
  for (const d of docs) by.set(d.slug, [...(by.get(d.slug) ?? []), d]);
  return [...by.values()].map(vs => vs.sort((a, b) => b.version - a.version));
}

export function DocumentsAdminPage() {
  const t = useT();
  const toast = useToast();
  const navigate = useNavigate();
  const { data, error, reload } = useLoad(signal => api.get<SignDocument[]>("/api/admin/documents", { signal }), []);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [viewing, setViewing] = useState<SignDocument | null>(null);

  async function startVersion(d: SignDocument) {
    try {
      const full = await api.get<SignDocument>(`/api/admin/documents/${d.id}`);
      setDraft({ slug: d.slug, title: full.title, body: full.body ?? "", required: full.required, of: full.title });
    } catch (e) { toast.error(e); }
  }
  async function view(d: SignDocument) {
    try { setViewing(await api.get<SignDocument>(`/api/admin/documents/${d.id}`)); } catch (e) { toast.error(e); }
  }

  return (
    <AdminFrame title={t("nav.admin.documents")} text={t("adoc.text")}
      actions={!draft && <Button icon="plus" variant="primary" onClick={() => setDraft({ slug: "", title: "", body: "", required: true })}>{t("adoc.new")}</Button>}>
      {error && <Alert tone="error">{error}</Alert>}
      {draft && <Editor draft={draft} onClose={() => setDraft(null)} onSaved={async d => { setDraft(null); toast(d.withdrewRequests ? t("adoc.savedWithdrew", { version: d.version, count: d.withdrewRequests }) : t("adoc.saved", { version: d.version })); await reload(); }} />}
      {!data ? !error && <Spinner /> : data.length === 0 ? <Panel><EmptyState icon="text" title={t("adoc.empty")} /></Panel> : groups(data).map(vs => (
        <Panel key={vs[0].slug}>
          <PanelHead title={vs[0].title} icon="text" aside={vs[0].required && vs[0].current ? <Chip tone="expiring">{t("adoc.requiredChip")}</Chip> : undefined}>
            <ButtonRow>
              {vs[0].current && <Button size="sm" icon="edit" onClick={() => void startVersion(vs[0])}>{t("adoc.newVersion")}</Button>}
              {vs[0].current && <Button size="sm" icon="send" onClick={() => navigate(`/admin/signatures?document=${vs[0].id}`)}>{t("adoc.ask")}</Button>}
            </ButtonRow>
          </PanelHead>
          <Rows className="es-list">
            {vs.map(d => (
              <Row key={d.id} icon={d.current ? "circle-check" : "archive"}
                title={<>{`v${d.version}`} <Chip tone={d.current ? "ok" : "disabled"}>{t(d.current ? "adoc.current" : "adoc.retired")}</Chip></>}
                sub={<span className="es-hash">{t.date(d.createdAt, "dateTime")} · SHA-256 {d.sha256}</span>}
                actions={<Button square size="sm" icon="eye" aria-label={t("adoc.view")} tooltip={t("adoc.view")} onClick={() => void view(d)} />} />
            ))}
          </Rows>
        </Panel>
      ))}
      <Dialog open={!!viewing} onClose={() => setViewing(null)} title={viewing ? `${viewing.title} · v${viewing.version}` : ""}
        className="es-dialog" actions={<Button onClick={() => setViewing(null)}>{t("action.close")}</Button>}>
        {viewing && (
          <>
            <p className="es-hash">SHA-256 {viewing.sha256}</p>
            <Markdown source={viewing.body ?? ""} />
          </>
        )}
      </Dialog>
    </AdminFrame>
  );
}

function Editor({ draft, onClose, onSaved }: { draft: Draft; onClose: () => void; onSaved: (d: SignDocument) => void | Promise<void> }) {
  const t = useT();
  const toast = useToast();
  const [title, setTitle] = useState(draft.title);
  const [body, setBody] = useState(draft.body);
  const [required, setRequired] = useState(draft.required);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<{ fields?: Record<string, string> } | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const size = new TextEncoder().encode(body).length;

  async function onFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    if (f.size > MAX_BODY) { toast(t("adoc.uploadTooBig"), "error"); return; }
    const text = await f.text();
    setBody(text);
    if (!title.trim()) {
      const h = /^\s*#\s+(.+)$/m.exec(text);
      if (h) setTitle(h[1].trim().slice(0, 200));
    }
  }
  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const path = draft.slug ? `/api/admin/documents/${encodeURIComponent(draft.slug)}/versions` : "/api/admin/documents";
      await onSaved(await api.post<SignDocument>(path, { title: title.trim(), body, required }));
    } catch (error) {
      setErr(error as { fields?: Record<string, string> });
      toast.error(error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel>
      <PanelHead title={draft.of ? t("adoc.editorVersion", { title: draft.of }) : t("adoc.editorNew")} icon="edit" />
      <form className="es-editor" onSubmit={save}>
        <Field label={t("adoc.titleLabel")} hint={err?.fields?.title}>
          <Input value={title} onChange={e => setTitle(e.target.value)} maxLength={200} required />
        </Field>
        <Field label={t("adoc.bodyLabel")} hint={err?.fields?.body ?? `${t("adoc.bodyHint")} (${t.bytes(size)})`}>
          <Textarea value={body} onChange={e => setBody(e.target.value)} rows={16} spellCheck={false} required />
        </Field>
        {size > MAX_BODY && <Alert tone="error">{t("adoc.uploadTooBig")}</Alert>}
        <Checkbox label={t("adoc.required")} checked={required} onChange={e => setRequired(e.target.checked)} />
        <p className="faint">{t("adoc.requiredHint")}</p>
        <input ref={file} type="file" accept=".md,.markdown,.txt,text/markdown,text/plain" hidden onChange={e => void onFile(e)} />
        <ButtonRow>
          <Button type="submit" variant="primary" icon="check" loading={busy} disabled={!title.trim() || !body.trim() || size > MAX_BODY}>{t("adoc.save")}</Button>
          <Button icon="upload" onClick={() => file.current?.click()}>{t("adoc.upload")}</Button>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
        </ButtonRow>
      </form>
    </Panel>
  );
}

import { useEffect, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError, useCan } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, ButtonLink, ButtonRow, Field, Input, Panel, PanelHead, Rows, Row, Section, Spinner, Status, Textarea,
} from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { FaqBody } from "@/features/help/FaqBody";
import { useT } from "./i18n";
import { DeskFrame } from "./SupportPage";
import type { FAQ, Snippet, SupportSettings } from "./types";
import "./support.css";

/**
 * /admin/support/settings — canned responses and help articles (the
 * "support" permission); the desk addresses, notifications and the way to
 * the team for admins. Who works the desk is a team role (Team page).
 */
export function SupportSettingsPage() {
  const t = useT();
  const can = useCan();
  return (
    <DeskFrame title={t("s.title")}>
      <div className="stack sup-sections">
        {can("admin") && <Addresses />}
        <Snippets />
        <FaqEditor />
      </div>
    </DeskFrame>
  );
}

function Addresses() {
  const t = useT();
  const toast = useToast();
  const s = useLoad(signal => api.get<SupportSettings>("/api/admin/support/settings", { signal }), []);
  const [boxes, setBoxes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fromName, setFromName] = useState("");
  const [nameError, setNameError] = useState<string | null>(null);
  useEffect(() => {
    if (!s.data) return;
    setBoxes(s.data.addresses.length ? s.data.addresses : [""]);
    setFromName(s.data.fromName ?? "");
  }, [s.data]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNameError(null);
    try {
      s.setData(await api.put<SupportSettings>("/api/admin/support/settings", {
        addresses: boxes.map(b => b.trim()).filter(Boolean), fromName: fromName.trim(),
      }));
      toast(t("toast.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed") && err.fields.fromName) setNameError(t("s.invalid"));
      setError(isApiError(err, "validation_failed") ? t("s.invalid") : errorMessage(err));
    } finally { setBusy(false); }
  };

  const d = s.data;
  if (s.error) return <Alert tone="error">{s.error}</Alert>;
  if (!d) return <Spinner />;
  return (
    <>
      <Section title={t("s.addresses")} icon="at-sign" text={t("s.addresses.text")}>
        <form className="stack" onSubmit={save}>
          {!d.configured && <p className="faint">{t("s.defaults")}</p>}
          {boxes.map((b, i) => (
            <div key={i} className="sup-addr">
              <Input type="email" value={b} placeholder="support@uplance.cloud" spellCheck={false} aria-label={t("s.addresses")}
                onChange={e => setBoxes(xs => xs.map((x, j) => (j === i ? e.target.value : x)))} />
              <Button square icon="trash" aria-label={t("action.remove")} tooltip={t("action.remove")} onClick={() => setBoxes(xs => xs.filter((_, j) => j !== i))} />
            </div>
          ))}
          <p className="faint">{d.effective.length ? t("s.effective", { list: d.effective.join(", ") }) : t("s.noneActive")}</p>
          <Field label={t("s.fromName")} hint={nameError ? <span className="sup-error">{nameError}</span> : t("s.fromName.hint")}>
            <Input value={fromName} maxLength={100} placeholder="Uplance Support" aria-invalid={!!nameError || undefined}
              onChange={e => setFromName(e.target.value.replace(/[\r\n]+/g, " "))} />
          </Field>
          {error && <Alert tone="error">{error}</Alert>}
          <div className="btn-row">
            <Button icon="plus" onClick={() => setBoxes(xs => [...xs, ""])} disabled={boxes.length >= 10}>{t("s.addAddress")}</Button>
            <Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button>
          </div>
        </form>
      </Section>
      <Section title={t("s.team")} icon="users" text={t("s.team.text")}>
        <ButtonRow><ButtonLink to="/admin/team" icon="user-check">{t("s.team.open")}</ButtonLink></ButtonRow>
      </Section>
      <Panel>
        <PanelHead title={t("s.notify")} icon="activity" />
        <p className="faint">{t("s.notify.text")}</p>
        <div className="sup-notify mt">
          <span>Discord <Status tone={d.discord ? "ok" : "neutral"}>{d.discord ? t("s.notify.on") : t("s.notify.off")}</Status></span>
          <span>Telegram <Status tone={d.telegram ? "ok" : "neutral"}>{d.telegram ? t("s.notify.on") : t("s.notify.off")}</Status></span>
        </div>
      </Panel>
    </>
  );
}

function Snippets() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const s = useLoad(signal => api.get<{ items: Snippet[] }>("/api/admin/support/snippets", { signal }), []);
  const [edit, setEdit] = useState<{ id: number; title: string; body: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!edit) return;
    setBusy(true);
    try {
      const r = edit.id
        ? await api.put<{ items: Snippet[] }>(`/api/admin/support/snippets/${edit.id}`, edit)
        : await api.post<{ items: Snippet[] }>("/api/admin/support/snippets", edit);
      s.setData(r);
      setEdit(null);
      toast(t("toast.saved"));
    } catch (err) { toast.error(err); } finally { setBusy(false); }
  };
  const remove = async (id: number) => {
    if (!(await confirm({ title: t("s.deleteSnippet"), ok: t("action.delete") }))) return;
    try {
      await api.delete(`/api/admin/support/snippets/${id}`);
      await s.reload();
    } catch (err) { toast.error(err); }
  };

  return (
    <Section title={t("s.snippets")} icon="message" text={t("s.snippets.text")}>
      <div className="stack">
        {!s.data ? <Spinner /> : s.data.items.length > 0 && (
          <Rows>
            {s.data.items.map(x => (
              <Row key={x.id} icon="text" title={x.title} sub={x.body.length > 90 ? `${x.body.slice(0, 90)}…` : x.body}
                actions={<>
                  <Button size="sm" square variant="plain" icon="edit" aria-label={t("action.edit")} onClick={() => setEdit({ id: x.id, title: x.title, body: x.body })} />
                  <Button size="sm" square variant="plain" icon="trash" aria-label={t("action.delete")} onClick={() => void remove(x.id)} />
                </>} />
            ))}
          </Rows>
        )}
        {edit ? (
          <form className="stack sup-edit" onSubmit={save}>
            <Field label={t("s.snippet.title")}><Input value={edit.title} maxLength={100} required onChange={e => setEdit({ ...edit, title: e.target.value })} /></Field>
            <Field label={t("s.snippet.body")}><Textarea value={edit.body} rows={6} maxLength={10000} required onChange={e => setEdit({ ...edit, body: e.target.value })} /></Field>
            <div className="btn-row">
              <Button onClick={() => setEdit(null)}>{t("action.cancel")}</Button>
              <Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button>
            </div>
          </form>
        ) : (
          <div className="btn-row"><Button icon="plus" onClick={() => setEdit({ id: 0, title: "", body: "" })}>{t("s.snippet.new")}</Button></div>
        )}
      </div>
    </Section>
  );
}

type FaqDraft = Omit<FAQ, "updatedAt">;

function FaqEditor() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const s = useLoad(signal => api.get<{ items: FAQ[] }>("/api/admin/support/faq", { signal }), []);
  const [edit, setEdit] = useState<FaqDraft | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!edit) return;
    setBusy(true);
    setFields({});
    try {
      const r = edit.id
        ? await api.put<{ items: FAQ[] }>(`/api/admin/support/faq/${edit.id}`, edit)
        : await api.post<{ items: FAQ[] }>("/api/admin/support/faq", edit);
      s.setData(r);
      setEdit(null);
      toast(t("toast.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields); else toast.error(err);
    } finally { setBusy(false); }
  };
  const remove = async (id: number) => {
    if (!(await confirm({ title: t("s.deleteFaq"), ok: t("action.delete") }))) return;
    try {
      await api.delete(`/api/admin/support/faq/${id}`);
      await s.reload();
    } catch (err) { toast.error(err); }
  };
  const bad = (k: string) => (fields[k] ? t("s.invalid") : undefined);
  const next = (s.data?.items.reduce((m, f) => Math.max(m, f.position), 0) ?? 0) + 10;

  return (
    <Section title={t("s.faq")} icon="file" text={t("s.faq.text")}>
      <div className="stack">
        {!s.data ? <Spinner /> : s.data.items.length > 0 && (
          <Rows>
            {s.data.items.map(f => (
              <Row key={f.id} icon="file" title={f.titleDe} sub={f.titleEn || undefined}
                aside={<small className="faint">{f.position}</small>}
                actions={<>
                  <Button size="sm" square variant="plain" icon="edit" aria-label={t("action.edit")} onClick={() => { setFields({}); setEdit({ ...f }); }} />
                  <Button size="sm" square variant="plain" icon="trash" aria-label={t("action.delete")} onClick={() => void remove(f.id)} />
                </>} />
            ))}
          </Rows>
        )}
        {edit ? (
          <form className="stack sup-edit" onSubmit={save}>
            <Field label={t("s.faq.titleDe")} hint={bad("titleDe")}><Input value={edit.titleDe} maxLength={200} required onChange={e => setEdit({ ...edit, titleDe: e.target.value })} /></Field>
            <Field label={t("s.faq.bodyDe")} hint={bad("bodyDe")}><Textarea value={edit.bodyDe} rows={6} required onChange={e => setEdit({ ...edit, bodyDe: e.target.value })} /></Field>
            <Field label={t("s.faq.titleEn")} hint={bad("titleEn")}><Input value={edit.titleEn} maxLength={200} onChange={e => setEdit({ ...edit, titleEn: e.target.value })} /></Field>
            <Field label={t("s.faq.bodyEn")} hint={bad("bodyEn")}><Textarea value={edit.bodyEn} rows={6} onChange={e => setEdit({ ...edit, bodyEn: e.target.value })} /></Field>
            <Field label={t("s.faq.position")} hint={bad("position")}><Input type="number" min={0} max={10000} value={edit.position} onChange={e => setEdit({ ...edit, position: Number(e.target.value) || 0 })} /></Field>
            {edit.bodyDe.trim() && <div className="sup-preview"><FaqBody text={edit.bodyDe} /></div>}
            <div className="btn-row">
              <Button onClick={() => setEdit(null)}>{t("action.cancel")}</Button>
              <Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button>
            </div>
          </form>
        ) : (
          <div className="btn-row">
            <Button icon="plus" onClick={() => { setFields({}); setEdit({ id: 0, position: next, titleDe: "", bodyDe: "", titleEn: "", bodyEn: "" }); }}>{t("s.faq.new")}</Button>
          </div>
        )}
      </div>
    </Section>
  );
}

import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError, query, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, EmptyState, Input, InlineForm, Panel, PanelHead, Row, Rows, Section, Spinner, Switch,
} from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { AdminFrame } from "./AdminFrame";
import { useT } from "./i18n";
import type { AdminDomain, InstanceSettings, ReservedName } from "./types";

export function SignupPage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const settings = useLoad(signal => api.get<InstanceSettings>("/api/admin/settings", { signal }), []);
  const platform = useLoad(signal => api.get<Page<AdminDomain>>("/api/admin/domains" + query({ kind: "platform" }), { signal }).then(p => p.items), []);
  const reserved = useLoad(signal => api.get<Page<ReservedName>>("/api/admin/reserved-names", { signal }).then(p => p.items), []);
  const [name, setName] = useState("");
  const [reason, setReason] = useState("");
  const [nameError, setNameError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // The switch whose request is running, and the reserved names being
  // released: each stays disabled until its answer is in, so two clicks
  // cannot race each other.
  const [saving, setSaving] = useState<null | "signup" | "email">(null);
  const [releasing, setReleasing] = useState<ReadonlySet<string>>(new Set());

  const toggle = async (on: boolean) => {
    setSaving("signup");
    try {
      settings.setData(await api.put<InstanceSettings>("/api/admin/settings", { signupEnabled: on }));
      toast(on ? t("signup.opened") : t("signup.closed"));
    } catch (e) { toast.error(e); } finally { setSaving(null); }
  };
  const toggleEmailLogin = async (on: boolean) => {
    setSaving("email");
    try {
      settings.setData(await api.put<InstanceSettings>("/api/admin/settings", { webEmailLogin: on }));
      toast(on ? t("signup.emailOn") : t("signup.emailOff"));
    } catch (e) { toast.error(e); } finally { setSaving(null); }
  };
  const add = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setNameError(null);
    try {
      await api.post("/api/admin/reserved-names", { name, reason });
      setName("");
      setReason("");
      void reserved.reload();
    } catch (err) {
      setNameError(isApiError(err, "validation_failed") ? err.fields.name ?? err.message : errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const remove = async (n: string) => {
    if (!(await confirm({ title: t("signup.releaseTitle", { name: n }), body: t("signup.releaseBody", { name: n }), ok: t("signup.release") }))) return;
    setReleasing(s => new Set(s).add(n));
    try {
      await api.delete(`/api/admin/reserved-names/${encodeURIComponent(n)}`);
      reserved.setData(list => (list ?? []).filter(x => x.name !== n));
    } catch (e) { toast.error(e); } finally {
      setReleasing(s => { const next = new Set(s); next.delete(n); return next; });
    }
  };
  const open = platform.data?.filter(d => d.signupOpen) ?? [];

  return (
    <AdminFrame title={t("signup.title")} text={t("signup.text")}>
      <Section title={t("signup.self")} icon="user-check" text={t("signup.selfText")}>
        {settings.data ? (
          <Switch label={settings.data.signupEnabled ? t("signup.isOpen") : t("signup.isClosed")}
            description={open.length ? t("signup.on", { domains: open.map(d => d.displayName).join(", ") }) : t("signup.noDomain")}
            checked={settings.data.signupEnabled} disabled={saving !== null} onChange={e => void toggle(e.target.checked)} />
        ) : settings.error ? <Alert tone="error">{settings.error}</Alert> : <Spinner />}
        <p className="faint">{t.rich("signup.perDomain", { link: s => <Link to="/admin/domains">{s}</Link> })}</p>
      </Section>
      <Section title={t("signup.emailTitle")} icon="key"
        text={t("signup.emailText")}>
        {settings.data ? (
          <Switch label={settings.data.webEmailLogin ? t("signup.emailAccepted") : t("signup.numbersOnly")}
            description={t("signup.unconfirmed", { unconfirmed: t.number(settings.data.unconfirmedNumbers), users: t.number(settings.data.users) })}
            checked={settings.data.webEmailLogin} disabled={saving !== null} onChange={e => void toggleEmailLogin(e.target.checked)} />
        ) : settings.error ? <Alert tone="error">{settings.error}</Alert> : <Spinner />}
      </Section>
      <Panel>
        <PanelHead title={t("signup.reserved")} icon="lock" aside={t("signup.reservedAside")} />
        <div className="stack">
          <InlineForm onSubmit={add}>
            <Input value={name} onChange={e => setName(e.target.value)} placeholder="postmaster" aria-label={t("field.name")} required spellCheck={false} />
            <Input value={reason} onChange={e => setReason(e.target.value)} placeholder={t("signup.reasonPlaceholder")} aria-label={t("signup.reason")} />
            <Button type="submit" variant="primary" icon="plus" loading={busy}>{t("signup.reserve")}</Button>
          </InlineForm>
          {nameError && <Alert tone="error">{nameError}</Alert>}
          {reserved.error && <Alert tone="error">{reserved.error}</Alert>}
          {!reserved.data ? !reserved.error && <Spinner /> : reserved.data.length === 0 ? (
            <EmptyState icon="lock" title={t("signup.nothingReserved")}>{t("signup.reserveHint")}</EmptyState>
          ) : (
            <Rows>
              {reserved.data.map(r => (
                <Row key={r.name} icon="lock" title={r.name} sub={r.reason || undefined}
                  actions={<Button square size="sm" icon="trash" aria-label={t("signup.releaseName", { name: r.name })} tooltip={t("signup.release")} loading={releasing.has(r.name)} onClick={() => void remove(r.name)} />} />
              ))}
            </Rows>
          )}
        </div>
      </Panel>
    </AdminFrame>
  );
}

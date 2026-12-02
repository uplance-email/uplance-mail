import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { useLocale } from "@/i18n";
import { fieldTexts } from "./fieldText";
import { useToast } from "@/components/providers";
import { Alert, Button, Field, Input, Section, Spinner, Status } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { EMPTY_OPERATOR, type LegalInfo, type Operator } from "@/features/legal/types";
import { AdminFrame } from "../AdminFrame";
import { useT, type Key as Word } from "../i18n";
import { TransparencyForm } from "./TransparencyForm";

type Key = keyof Operator;
type Spec = { key: Key; label: Word; hint?: Word; placeholder?: string; type?: string };

const PROVIDER: Spec[] = [
  { key: "name", label: "legal.f.name", placeholder: "Erika Mustermann / Muster GmbH" },
  { key: "representative", label: "legal.f.representative", hint: "legal.f.representativeHint" },
  { key: "street", label: "legal.f.street", hint: "legal.f.streetHint" },
  { key: "postalCode", label: "legal.f.postalCode" },
  { key: "city", label: "legal.f.city" },
  { key: "country", label: "legal.f.country", placeholder: "Deutschland" },
];
const CONTACT: Spec[] = [
  { key: "email", label: "legal.f.email", type: "email", hint: "legal.f.emailHint" },
  { key: "phone", label: "legal.f.phone", type: "tel" },
  { key: "privacyEmail", label: "legal.f.privacyEmail", type: "email", hint: "legal.f.privacyEmailHint" },
];
const EXTRA: Spec[] = [
  { key: "vatId", label: "legal.f.vatId", placeholder: "DE123456789", hint: "legal.f.vatIdHint" },
  { key: "register", label: "legal.f.register", placeholder: "Amtsgericht Berlin-Charlottenburg, HRB 12345" },
  { key: "contentResponsible", label: "legal.f.contentResponsible", hint: "legal.f.contentResponsibleHint" },
  { key: "supervisoryAuthority", label: "legal.f.authority", hint: "legal.f.authorityHint" },
  { key: "supervisoryAuthorityUrl", label: "legal.f.authorityUrl", type: "url", placeholder: "https://…" },
];

/** /admin/legal — the operator data printed in the Impressum, privacy policy and terms. */
export function LegalAdminPage() {
  const t = useT();
  const toast = useToast();
  const s = useLoad(signal => api.get<LegalInfo>("/api/admin/legal", { signal }), []);
  const [form, setForm] = useState<Operator>(EMPTY_OPERATOR);
  const [fields, setFields] = useState<Record<string, string>>({});
  const locale = useLocale();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (s.data) setForm({ ...EMPTY_OPERATOR, ...s.data.operator }); }, [s.data]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFields({});
    try {
      s.setData(await api.put<LegalInfo>("/api/admin/legal", form));
      toast(t("legal.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(fieldTexts(err.fields, locale));
      else setError(errorMessage(err));
    } finally { setBusy(false); }
  };

  const input = (f: Spec) => (
    <Field key={f.key} label={t(f.label)} hint={fields[f.key] ? <span style={{ color: "var(--danger-text)" }}>{fields[f.key]}</span> : f.hint && t(f.hint)}>
      <Input type={f.type ?? "text"} value={form[f.key]} placeholder={f.placeholder} spellCheck={false} maxLength={f.key === "supervisoryAuthorityUrl" ? 500 : 300}
        aria-invalid={!!fields[f.key] || undefined} onChange={e => setForm(x => ({ ...x, [f.key]: e.target.value }))} />
    </Field>
  );

  const d = s.data;
  return (
    <AdminFrame title={t("nav.admin.legal")} text={t("legal.text")}>
      <Alert tone="warn">
        {t.rich("legal.warning", {
          b: s => <b>{s}</b>,
          imprint: s => <Link to="/impressum" target="_blank">{s}</Link>,
          privacy: s => <Link to="/datenschutz" target="_blank">{s}</Link>,
          terms: s => <Link to="/nutzungsbedingungen" target="_blank">{s}</Link>,
        })}
      </Alert>
      {s.error && <Alert tone="error">{s.error}</Alert>}
      {d && (
        <p className="faint">{d.hostRamOnly ? t("legal.hostingRam") : t("legal.hostingNormal")}</p>
      )}
      {!d ? !s.error && <Spinner /> : (
        <form className="stack" onSubmit={save} noValidate>
          <Section title={t("legal.provider")} icon="users"
            text={t.rich("legal.status", { status: d.configured ? <Status tone="ok">{t("legal.complete")}</Status> : <Status tone="warn">{t("legal.incomplete")}</Status> })}>
            <div className="stack">{PROVIDER.map(input)}</div>
          </Section>
          <Section title={t("legal.contact")} icon="mail"><div className="stack">{CONTACT.map(input)}</div></Section>
          <Section title={t("legal.further")} icon="file"><div className="stack">{EXTRA.map(input)}</div></Section>
          {error && <Alert tone="error">{error}</Alert>}
          <div className="btn-row">
            <Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button>
          </div>
        </form>
      )}
      <TransparencyForm />
    </AdminFrame>
  );
}

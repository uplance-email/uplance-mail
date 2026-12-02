import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { useLocale } from "@/i18n";
import { fieldTexts } from "./fieldText";
import { useToast } from "@/components/providers";
import { Alert, Button, Field, Input, Section, Spinner, Status, Switch } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import type { TransparencyInfo } from "@/features/legal/types";
import { useT } from "./i18nTransparency";

type Form = TransparencyInfo["transparency"];
const EMPTY: Form = { reviewedAt: "", canary: true, period: "", received: 0, disclosed: 0, note: "", securityContact: "" };

function today(): string {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

/** The transparency page's content (GET/PUT /api/admin/legal/transparency), on /admin/legal. */
export function TransparencyForm() {
  const t = useT();
  const toast = useToast();
  const s = useLoad(signal => api.get<TransparencyInfo>("/api/admin/legal/transparency", { signal }), []);
  const [form, setForm] = useState<Form>(EMPTY);
  const [fields, setFields] = useState<Record<string, string>>({});
  const locale = useLocale();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (s.data) setForm({ ...EMPTY, ...s.data.transparency }); }, [s.data]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFields({});
    try {
      s.setData(await api.put<TransparencyInfo>("/api/admin/legal/transparency", form));
      toast(t("tr.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(fieldTexts(err.fields, locale));
      else setError(errorMessage(err));
    } finally { setBusy(false); }
  };

  const hint = (key: keyof Form, fallback?: string) =>
    fields[key] ? <span style={{ color: "var(--danger-text)" }}>{fields[key]}</span> : fallback;
  const count = (v: string) => Math.max(0, Math.floor(Number(v) || 0));
  const d = s.data;
  const status = !d?.configured ? <Status tone="warn">{t("tr.never")}</Status>
    : d.stale ? <Status tone="warn">{t("tr.stale")}</Status>
    : <Status tone="ok">{t("tr.ok", { date: d.transparency.reviewedAt })}</Status>;

  return (
    <Section title={t("tr.title")} icon="eye"
      text={t.rich("tr.text", { link: x => <Link to="/transparenz" target="_blank">{x}</Link> })}>
      {s.error && <Alert tone="error">{s.error}</Alert>}
      {!d ? !s.error && <Spinner /> : (
        <form className="stack" onSubmit={save} noValidate>
          <p className="faint">{t.rich("tr.status", { status })}</p>
          <Field label={t("tr.reviewedAt")} hint={hint("reviewedAt", t("tr.reviewedAtHint"))}>
            <div style={{ display: "flex", gap: "0.5rem" }}>
              <Input type="date" value={form.reviewedAt} style={{ flex: 1, minWidth: 0 }}
                onChange={e => setForm(x => ({ ...x, reviewedAt: e.target.value }))} />
              <Button onClick={() => setForm(x => ({ ...x, reviewedAt: today() }))}>{t("tr.today")}</Button>
            </div>
          </Field>
          <Switch label={t("tr.canary")} description={t("tr.canaryText")} checked={form.canary}
            onChange={e => setForm(x => ({ ...x, canary: e.target.checked }))} />
          <Field label={t("tr.period")} hint={hint("period", t("tr.periodHint"))}>
            <Input value={form.period} maxLength={40} onChange={e => setForm(x => ({ ...x, period: e.target.value }))} />
          </Field>
          <Field label={t("tr.received")} hint={hint("received")}>
            <Input type="number" min={0} inputMode="numeric" value={form.received}
              onChange={e => setForm(x => ({ ...x, received: count(e.target.value) }))} />
          </Field>
          <Field label={t("tr.disclosed")} hint={hint("disclosed")}>
            <Input type="number" min={0} inputMode="numeric" value={form.disclosed}
              onChange={e => setForm(x => ({ ...x, disclosed: count(e.target.value) }))} />
          </Field>
          <Field label={t("tr.note")} hint={hint("note")}>
            <Input value={form.note} maxLength={300} onChange={e => setForm(x => ({ ...x, note: e.target.value }))} />
          </Field>
          <Field label={t("tr.securityContact")} hint={hint("securityContact", t("tr.securityContactHint", { current: s.data?.securityContact ?? "" }))}>
            <Input value={form.securityContact ?? ""} maxLength={200} placeholder="security@example.org" onChange={e => setForm(x => ({ ...x, securityContact: e.target.value }))} />
          </Field>
          {error && <Alert tone="error">{error}</Alert>}
          <div className="btn-row">
            <Button type="submit" variant="primary" loading={busy}>{t("tr.save")}</Button>
          </div>
        </form>
      )}
    </Section>
  );
}

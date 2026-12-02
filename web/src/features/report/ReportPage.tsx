import { useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { AuthLayout } from "@/components/shell";
import { Alert, Button, Checkbox, Field, Input, Select, Textarea } from "@/components/ui";
import { LegalLinks } from "@/features/legal/LegalLinks";
import "@/features/legal/legal.css";
import { useLocale } from "@/i18n";
import { BRAND } from "@/lib/brand";
import { useT } from "./i18n";
import "./report.css";

/** Mirrors internal/support (report.go): ReportCategories. */
const CATEGORIES = ["csam", "terrorism", "hate_violence", "fraud_phishing", "malware_spam",
  "ip_infringement", "privacy_personal", "other"] as const;
type Category = (typeof CATEGORIES)[number];

const LOCATION = ["senderAddress", "recipientAddress", "dateTime", "messageId", "alias", "other"] as const;
type LocationField = (typeof LOCATION)[number];

const EMPTY_LOCATION: Record<LocationField, string> = { senderAddress: "", recipientAddress: "", dateTime: "", messageId: "", alias: "", other: "" };

/**
 * /melden (/report) — the public notice form for illegal content (DSA
 * Art. 16): on submit a high-priority ticket for the team, a receipt by
 * mail, and the reference number here.
 */
export function ReportPage() {
  const t = useT();
  const lang = useLocale();
  const [category, setCategory] = useState<Category | "">("");
  const [explanation, setExplanation] = useState("");
  const [loc, setLoc] = useState(EMPTY_LOCATION);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [goodFaith, setGoodFaith] = useState(false);
  const [busy, setBusy] = useState(false);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ id: number; receipt: boolean } | null>(null);
  const csam = category === "csam";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFields({});
    try {
      setDone(await api.post<{ id: number; receipt: boolean }>("/api/support/report",
        { category, explanation, ...loc, name, email, goodFaith, lang }));
      window.scrollTo({ top: 0 });
    } catch (err) {
      if (isApiError(err, "validation_failed")) { setFields(err.fields); setError(t("err.fields")); }
      else if (isApiError(err, "no_support_address")) setError(t("err.unavailable"));
      else setError(errorMessage(err));
    } finally { setBusy(false); }
  };

  const reset = () => {
    setDone(null); setCategory(""); setExplanation(""); setLoc(EMPTY_LOCATION); setGoodFaith(false);
  };

  const hint = (field: string, fallback?: string) => {
    const code = fields[field];
    if (!code) return fallback;
    if (field === "location") return t("err.location");
    if (field === "goodFaith") return t("err.goodFaith");
    return code === "required" || code === "too_long" || code === "invalid" ? t(`err.${code}`) : code;
  };
  const optional = <span className="faint report-opt"> ({t("optional")})</span>;

  return (
    <AuthLayout>
      <title>{`${t("title")} · ${BRAND}`}</title>
      <article className="panel auth-card legal-card report-card" lang={lang}>
        <header className="legal-head">
          <div><h1>{t("title")}</h1></div>
        </header>
        {done ? (
          <div className="stack" role="status">
            <Alert tone="info" icon="check"><b>{t("done.title")}</b></Alert>
            <p className="report-ref">{t("done.ref", { id: done.id })}</p>
            <p className="muted">{done.receipt ? t("done.receipt") : t("done.anonymous")}</p>
            <div className="btn-row"><Button onClick={reset}>{t("done.again")}</Button></div>
          </div>
        ) : (
          <form className="stack" onSubmit={e => void submit(e)} noValidate>
            <div className="legal-text report-intro">
              <p>{t("intro")}</p>
              <p>{t("intro.receipt")}</p>
              <p>{t("intro.misuse")}</p>
            </div>
            <Alert tone="warn" icon="alert">{t("intro.police")}</Alert>

            <Field label={t("category")} hint={hint("category", csam ? t("csam.hint") : undefined)}>
              <Select value={category} required aria-invalid={!!fields.category} onChange={e => setCategory(e.target.value as Category | "")}
                options={[{ value: "", label: t("category.pick") }, ...CATEGORIES.map(c => ({ value: c, label: t(`cat.${c}`) }))]} />
            </Field>

            <Field label={t("explanation")} hint={hint("explanation", t("explanation.hint"))}>
              <Textarea value={explanation} rows={6} maxLength={5000} required aria-invalid={!!fields.explanation}
                onChange={e => setExplanation(e.target.value)} />
            </Field>

            <fieldset className="report-group">
              <legend>{t("location")}</legend>
              <p className={fields.location ? "report-err" : "faint report-small"}>{fields.location ? t("err.location") : t("location.hint")}</p>
              <div className="report-grid">
                {LOCATION.filter(f => f !== "other").map(f => (
                  <Field key={f} label={t(f === "senderAddress" ? "sender" : f === "recipientAddress" ? "recipient" : f)}
                    hint={hint(f, f === "messageId" ? t("messageId.hint") : undefined)}>
                    <Input value={loc[f]} maxLength={500} aria-invalid={!!fields[f] || !!fields.location}
                      type={f === "dateTime" ? "datetime-local" : "text"} inputMode={f.endsWith("Address") || f === "alias" ? "email" : undefined}
                      onChange={e => setLoc(l => ({ ...l, [f]: e.target.value }))} />
                  </Field>
                ))}
              </div>
              <Field label={t("other")} hint={hint("other")}>
                <Textarea value={loc.other} rows={3} maxLength={2000} aria-invalid={!!fields.other || !!fields.location}
                  onChange={e => setLoc(l => ({ ...l, other: e.target.value }))} />
              </Field>
            </fieldset>

            <fieldset className="report-group">
              <legend>{t("you")}</legend>
              <div className="report-grid">
                <Field label={<>{t("name")}{csam && optional}</>} hint={hint("name")}>
                  <Input value={name} maxLength={500} autoComplete="name" required={!csam} aria-invalid={!!fields.name}
                    onChange={e => setName(e.target.value)} />
                </Field>
                <Field label={<>{t("email")}{csam && optional}</>} hint={hint("email")}>
                  <Input type="email" value={email} maxLength={254} autoComplete="email" required={!csam} aria-invalid={!!fields.email}
                    onChange={e => setEmail(e.target.value)} />
                </Field>
              </div>
              <p className="faint report-small">{csam && !email.trim() ? t("you.anonymous") : t("you.hint")}</p>
            </fieldset>

            <div>
              <Checkbox label={t("goodFaith")} checked={goodFaith} onChange={e => setGoodFaith(e.target.checked)} aria-invalid={!!fields.goodFaith} />
              {fields.goodFaith && <p className="report-err">{t("err.goodFaith")}</p>}
            </div>

            {error && <Alert tone="error">{error}</Alert>}
            <div className="btn-row">
              <Button type="submit" variant="primary" icon="send" loading={busy}>{t("send")}</Button>
            </div>
          </form>
        )}
      </article>
      <LegalLinks />
    </AuthLayout>
  );
}

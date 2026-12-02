import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api } from "@/api";
import { Alert, Button, Checkbox, Field, Input, Textarea } from "@/components/ui";
import { useLocale } from "@/i18n";
import { ContractPage, Receipt, fieldErrors, isEmail, today, usePrefill } from "./common";
import { useT } from "./i18n";
import { termsPath, withdrawPath, withdrawalInfoPath } from "./paths";
import type { CancellationReceipt, CancellationRequest } from "./types";

type Kind = CancellationRequest["kind"];
type Errors = Partial<Record<"kind" | "reason" | "identity" | "contract" | "when" | "confirmTo", string>>;

/**
 * /kuendigen and /cancel — the page behind "Verträge hier kündigen"
 * (§ 312k BGB): public, no sign-in. The visitor gives the type of
 * cancellation (and a reason for an extraordinary one), who they are, the
 * contract, when it should end and where the confirmation goes, then presses
 * "jetzt kündigen". POST /api/billing/cancellation answers the same whether or
 * not the account exists; the receipt shows the full declaration with date
 * and time to print or save. Signed in, the address and plan are filled in.
 */
export function CancelPage() {
  const t = useT();
  const locale = useLocale();
  const prefill = usePrefill();
  const [kind, setKind] = useState<Kind>("ordinary");
  const [reason, setReason] = useState("");
  const [identity, setIdentity] = useState("");
  // null: not typed in; then the plan of the signed-in account, else the default (in the current language).
  const [typedContract, setContract] = useState<string | null>(null);
  const contract = typedContract ?? prefill?.contract ?? t("contract.default");
  const [whenMode, setWhenMode] = useState<"next" | "date">("next");
  const [date, setDate] = useState("");
  const [extra, setExtra] = useState("");
  const [errors, setErrors] = useState<Errors>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [receipt, setReceipt] = useState<CancellationReceipt | null>(null);

  // Signed in: fill in the address once (never over what was typed).
  const prefillEmail = prefill?.email ?? "";
  useEffect(() => {
    if (prefillEmail) setIdentity(v => v || prefillEmail);
  }, [prefillEmail]);

  const own: Required<Errors> = {
    kind: t("err.field"), reason: t("err.reason"), identity: t("err.identity"), contract: t("err.contract"), when: t("err.date"), confirmTo: t("err.email"),
  };

  const check = (): Errors => {
    const e: Errors = {};
    if (!identity.trim()) e.identity = own.identity;
    if (!contract.trim()) e.contract = own.contract;
    if (kind === "extraordinary" && !reason.trim()) e.reason = own.reason;
    if (whenMode === "date" && (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date < today())) e.when = own.when;
    if (extra.trim() && !isEmail(extra.trim())) e.confirmTo = own.confirmTo;
    return e;
  };

  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    if (busy) return;
    const e = check();
    setErrors(e);
    setError(null);
    if (Object.keys(e).length > 0) {
      setError(t("err.check"));
      return;
    }
    setBusy(true);
    try {
      const body: CancellationRequest = {
        kind, reason: kind === "extraordinary" ? reason.trim() : "", identity: identity.trim(), contract: contract.trim(),
        when: whenMode === "date" ? date : "next_possible", confirmTo: extra.trim(), lang: locale,
      };
      setReceipt(await api.post<CancellationReceipt>("/api/billing/cancellation", body));
      window.scrollTo(0, 0);
    } catch (err) {
      const fe = fieldErrors(err, own, { no_links: t("err.noLinks") });
      if (fe) {
        setErrors(fe);
        setError(t("err.check"));
      } else {
        setError(t.error(err));
      }
    } finally {
      setBusy(false);
    }
  };

  if (receipt) return <Receipt kind="cancel" {...receipt} />;

  return (
    <ContractPage title={t("cancel.title")} lead={<><p>{t("cancel.lead")}</p><p>{t("page.noLogin")}</p></>}>
      {prefill && <Alert tone="info" icon="user-check">{t("page.signedIn", { email: prefill.email })}</Alert>}
      <form className="ct-form" onSubmit={e => void submit(e)} noValidate>
        <fieldset className="ct-set" aria-describedby={errors.kind ? "ct-kind-err" : undefined}>
          <legend className="label">{t("cancel.kind")}</legend>
          <div className="ct-options">
            <Option name="ct-kind" checked={kind === "ordinary"} onChange={() => setKind("ordinary")} title={t("cancel.ordinary")} text={t("cancel.ordinaryText")} />
            <Option name="ct-kind" checked={kind === "extraordinary"} onChange={() => setKind("extraordinary")} title={t("cancel.extraordinary")} text={t("cancel.extraordinaryText")} />
          </div>
          {errors.kind && <small className="ct-err" id="ct-kind-err">{errors.kind}</small>}
        </fieldset>

        {kind === "extraordinary" && (
          <Field label={t("cancel.reason")} hint={errors.reason && <span className="ct-err">{errors.reason}</span>}>
            <Textarea autoGrow rows={3} required value={reason} onChange={e => setReason(e.target.value)} maxLength={1000}
              aria-invalid={!!errors.reason || undefined} />
          </Field>
        )}

        <Field label={t("field.identity")} hint={errors.identity ? <span className="ct-err">{errors.identity}</span> : t("field.identityHint")}>
          <Input required value={identity} onChange={e => setIdentity(e.target.value)} autoComplete="username" spellCheck={false}
            autoCapitalize="none" maxLength={254} aria-invalid={!!errors.identity || undefined} />
        </Field>

        <Field label={t("field.contract")} hint={errors.contract ? <span className="ct-err">{errors.contract}</span> : t("field.contractHint")}>
          <Input required value={contract} onChange={e => setContract(e.target.value)} maxLength={200}
            aria-invalid={!!errors.contract || undefined} />
        </Field>

        <fieldset className="ct-set">
          <legend className="label">{t("cancel.when")}</legend>
          <div className="ct-options">
            <Option name="ct-when" checked={whenMode === "next"} onChange={() => setWhenMode("next")} title={t("cancel.whenNext")} />
            <Option name="ct-when" checked={whenMode === "date"} onChange={() => setWhenMode("date")} title={t("cancel.whenDate")} />
          </div>
          {whenMode === "date" && (
            <Field label={t("cancel.date")} className="ct-date" hint={errors.when && <span className="ct-err">{errors.when}</span>}>
              <Input type="date" value={date} min={today()} onChange={e => setDate(e.target.value)} aria-invalid={!!errors.when || undefined} />
            </Field>
          )}
        </fieldset>

        <fieldset className="ct-set">
          <legend className="label">{t("field.confirmTo")}</legend>
          <Checkbox checked disabled readOnly label={t("field.mailbox")} />
          <Field label={t("field.extraEmail")} hint={errors.confirmTo ? <span className="ct-err">{errors.confirmTo}</span> : t("field.extraEmailHint")}>
            <Input type="email" value={extra} onChange={e => setExtra(e.target.value)} autoComplete="email" spellCheck={false}
              autoCapitalize="none" maxLength={320} aria-invalid={!!errors.confirmTo || undefined} />
          </Field>
        </fieldset>

        {error && <Alert tone="error">{error}</Alert>}
        <Button type="submit" variant="primary" size="lg" block loading={busy}>{t("cancel.submit")}</Button>
      </form>
      <p className="ct-muted">{t("cancel.orWithdraw")} <Link to={withdrawPath(locale)}>{t("withdraw.title")}</Link></p>
      <p className="ct-links">
        <Link to={withdrawalInfoPath(locale)}>{t("link.info")}</Link>
        <Link to={termsPath(locale)}>{t("link.terms")}</Link>
      </p>
    </ContractPage>
  );
}

/** One radio choice with a title and an optional line. */
export function Option({ name, checked, onChange, title, text }: { name: string; checked: boolean; onChange: () => void; title: string; text?: string }) {
  return (
    <label className="ct-option">
      <input type="radio" name={name} checked={checked} onChange={onChange} />
      <span><b>{title}</b>{text && <small>{text}</small>}</span>
    </label>
  );
}

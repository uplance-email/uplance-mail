import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api } from "@/api";
import { Alert, Button, ButtonRow, Checkbox, Field, Input } from "@/components/ui";
import { useLocale } from "@/i18n";
import { ContractPage, Receipt, fieldErrors, isEmail, usePrefill } from "./common";
import { useT } from "./i18n";
import { cancelPath, termsPath, withdrawalInfoPath } from "./paths";
import type { WithdrawalReceipt, WithdrawalRequest } from "./types";

type Errors = Partial<Record<"name" | "identity" | "contract" | "confirmTo", string>>;

/**
 * /widerrufen and /withdraw — the withdrawal function (§ 356a BGB): public,
 * no sign-in. The visitor fills in who they are (a name is optional:
 * accounts are anonymous), the contract and where the confirmation goes;
 * "Weiter" shows the declaration to check, "Widerruf bestätigen" sends it
 * (POST /api/billing/withdrawal, the same answer whether or not the account
 * or a contract that can be withdrawn from exists). The receipt confirms the
 * receipt of the declaration only, never that the withdrawal is effective.
 */
export function WithdrawPage() {
  const t = useT();
  const locale = useLocale();
  const prefill = usePrefill();
  const [name, setName] = useState("");
  const [identity, setIdentity] = useState("");
  const [typedContract, setContract] = useState<string | null>(null);
  const contract = typedContract ?? prefill?.contract ?? t("contract.default");
  const [extra, setExtra] = useState("");
  const [step, setStep] = useState<"form" | "review">("form");
  const [errors, setErrors] = useState<Errors>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [receipt, setReceipt] = useState<WithdrawalReceipt | null>(null);
  const reviewRef = useRef<HTMLHeadingElement>(null);

  const prefillEmail = prefill?.email ?? "";
  useEffect(() => {
    if (prefillEmail) setIdentity(v => v || prefillEmail);
  }, [prefillEmail]);
  useEffect(() => {
    if (step === "review") reviewRef.current?.focus();
  }, [step]);

  const own: Required<Errors> = { name: t("err.name"), identity: t("err.identity"), contract: t("err.contract"), confirmTo: t("err.email") };

  const next = (ev: FormEvent) => {
    ev.preventDefault();
    const e: Errors = {};
    if (!identity.trim()) e.identity = own.identity;
    if (!contract.trim()) e.contract = own.contract;
    if (extra.trim() && !isEmail(extra.trim())) e.confirmTo = own.confirmTo;
    setErrors(e);
    setError(Object.keys(e).length > 0 ? t("err.check") : null);
    if (Object.keys(e).length === 0) setStep("review");
  };

  const confirm = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const body: WithdrawalRequest = { name: name.trim(), identity: identity.trim(), contract: contract.trim(), confirmTo: extra.trim(), lang: locale };
      setReceipt(await api.post<WithdrawalReceipt>("/api/billing/withdrawal", body));
      window.scrollTo(0, 0);
    } catch (err) {
      const fe = fieldErrors(err, own, { no_links: t("err.noLinks") });
      if (fe) {
        setErrors(fe);
        setError(t("err.check"));
        setStep("form");
      } else {
        setError(t.error(err));
      }
    } finally {
      setBusy(false);
    }
  };

  if (receipt) return <Receipt kind="withdraw" {...receipt} />;

  const lead = <><p>{t("withdraw.lead")}</p><p>{t("page.noLogin")}</p></>;
  if (step === "review") {
    return (
      <ContractPage title={t("withdraw.title")} lead={lead}>
        <section className="ct-review" aria-labelledby="ct-review-title">
          <h2 id="ct-review-title" tabIndex={-1} ref={reviewRef}>{t("withdraw.review")}</h2>
          <p>{t("withdraw.reviewLead")}</p>
          <blockquote className="ct-statement">{t("withdraw.statement", { contract: contract.trim() })}</blockquote>
          <dl className="ct-dl">
            <div><dt>{t("withdraw.name")}</dt><dd>{name.trim() || t("withdraw.none")}</dd></div>
            <div><dt>{t("field.identity")}</dt><dd>{identity.trim()}</dd></div>
            <div><dt>{t("field.contract")}</dt><dd>{contract.trim()}</dd></div>
            <div><dt>{t("field.confirmTo")}</dt><dd>{[t("field.mailbox"), extra.trim()].filter(Boolean).join(" · ")}</dd></div>
          </dl>
        </section>
        {error && <Alert tone="error">{error}</Alert>}
        <div className="ct-review-actions">
          <Button variant="primary" size="lg" block loading={busy} onClick={() => void confirm()}>{t("withdraw.submit")}</Button>
          <Button block disabled={busy} onClick={() => { setStep("form"); setError(null); }}>{t("withdraw.edit")}</Button>
        </div>
      </ContractPage>
    );
  }

  return (
    <ContractPage title={t("withdraw.title")} lead={lead}>
      {prefill && <Alert tone="info" icon="user-check">{t("page.signedIn", { email: prefill.email })}</Alert>}
      <form className="ct-form" onSubmit={next} noValidate>
        <Field label={t("withdraw.name")} hint={errors.name ? <span className="ct-err">{errors.name}</span> : t("withdraw.nameHint")}>
          <Input value={name} onChange={e => setName(e.target.value)} autoComplete="name" maxLength={100} aria-invalid={!!errors.name || undefined} />
        </Field>
        <Field label={t("field.identity")} hint={errors.identity ? <span className="ct-err">{errors.identity}</span> : t("field.identityHint")}>
          <Input required value={identity} onChange={e => setIdentity(e.target.value)} autoComplete="username" spellCheck={false}
            autoCapitalize="none" maxLength={254} aria-invalid={!!errors.identity || undefined} />
        </Field>
        <Field label={t("field.contract")} hint={errors.contract ? <span className="ct-err">{errors.contract}</span> : t("field.contractHint")}>
          <Input required value={contract} onChange={e => setContract(e.target.value)} maxLength={200} aria-invalid={!!errors.contract || undefined} />
        </Field>
        <fieldset className="ct-set">
          <legend className="label">{t("field.confirmTo")}</legend>
          <Checkbox checked disabled readOnly label={t("field.mailbox")} />
          <Field label={t("field.extraEmail")} hint={errors.confirmTo ? <span className="ct-err">{errors.confirmTo}</span> : t("field.extraEmailHint")}>
            <Input type="email" value={extra} onChange={e => setExtra(e.target.value)} autoComplete="email" spellCheck={false}
              autoCapitalize="none" maxLength={320} aria-invalid={!!errors.confirmTo || undefined} />
          </Field>
        </fieldset>
        {error && <Alert tone="error">{error}</Alert>}
        <ButtonRow className="ct-submit">
          <Button type="submit" variant="primary" size="lg" block>{t("withdraw.next")}</Button>
        </ButtonRow>
      </form>
      <p className="ct-muted">{t("withdraw.orCancel")} <Link to={cancelPath(locale)}>{t("cancel.title")}</Link></p>
      <p className="ct-links">
        <Link to={withdrawalInfoPath(locale)}>{t("link.info")}</Link>
        <Link to={termsPath(locale)}>{t("link.terms")}</Link>
      </p>
    </ContractPage>
  );
}

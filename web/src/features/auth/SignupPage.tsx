import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage, query, useSession, type SessionInfo } from "@/api";
import { AuthCard, AuthLayout } from "@/components/shell";
import { Alert, Button, ButtonLink, Checkbox, Field, Input, Select, Spinner, Status } from "@/components/ui";
import { markFreshAccount } from "@/features/keys/RecoveryKey";
import { useLegalHref } from "@/features/legal/clearnet";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { TERMS_VERSION, TKG_NOTICE } from "@/features/legal/terms";
import { signUp, type Step } from "@/crypto/unlock";
import { useLocale } from "@/i18n";
import { BRAND } from "@/lib/brand";
import { wasmAvailable } from "@/lib/env";
import { checkPassword, MIN_PASSWORD_LENGTH } from "@/lib/passwordPolicy";
import { formatAccountNumber } from "./accountNumber";
import { AccountNumberSecret } from "./AccountNumberSecret";
import { useT } from "./i18n";
import { NewPasswordField } from "./PasswordStrength";
import { dropReferralCode, referralCode } from "./referral";
import { signupFailure, type SignupAlert } from "./signupFailure";
import { StepLine } from "./StepLine";
import { Turnstile } from "./Turnstile";
import type { Availability, SignupConfig } from "./types";

type Check = { state: "idle" | "checking" } | { state: "done"; result: Availability };

const LOCAL_RE = /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/;

/**
 * Create a mailbox on one of the open platform domains. The new account's
 * number is shown before the session is adopted (which sends the user on).
 */
export function SignupPage() {
  const { adopt } = useSession();
  const [cfg, setCfg] = useState<SignupConfig | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [local, setLocal] = useState("");
  const [domain, setDomain] = useState("");
  const [password, setPassword] = useState("");
  const [recovery, setRecovery] = useState("");
  const [terms, setTerms] = useState(false);
  const [captcha, setCaptcha] = useState("");
  const [captchaReset, setCaptchaReset] = useState(0);
  const [captchaBroken, setCaptchaBroken] = useState(false);
  // Turnstile loads (a request to Cloudflare) only once the visitor starts
  // signing up: the first input on the form, or "Create mailbox". Merely
  // opening the page contacts nobody but us.
  const [captchaStarted, setCaptchaStarted] = useState(false);

  const [check, setCheck] = useState<Check>({ state: "idle" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [step, setStep] = useState<Step | null>(null);
  // The failure message sits next to the button and is scrolled to: at the
  // top of the form it was off screen, and a refused sign-up looked like
  // being sent back to the form (signupFailure.ts).
  const errorRef = useRef<HTMLDivElement>(null);
  // The new session, held back until the user has seen their account number.
  const [created, setCreated] = useState<SessionInfo | null>(null);
  // An invite link was opened in this tab (referral.ts). Nothing asks the
  // server about the code before the sign-up; an unknown one is ignored
  // there without a word.
  const [invite] = useState(() => referralCode() !== "");
  const t = useT();
  const legalHref = useLegalHref();
  const locale = useLocale();
  const noWasm = !wasmAvailable(); // Argon2id needs WebAssembly (lib/env.ts)

  useEffect(() => {
    api.get<SignupConfig>("/api/auth/signup/config")
      .then(c => { setCfg(c); setDomain(c.domains[0] ?? ""); })
      .catch(e => setLoadError(errorMessage(e)));
  }, []);

  const localNorm = local.trim().toLowerCase();
  // The server never sees the password with sign-in v2 (docs/E2EE.md): its rule is checked here.
  const minPassword = cfg?.minPasswordLength || MIN_PASSWORD_LENGTH;
  const problem = checkPassword(password, [localNorm, `${localNorm}@${domain}`], minPassword);

  // Live availability, debounced; obviously bad input is answered locally.
  useEffect(() => {
    if (!cfg || !localNorm || !domain) { setCheck({ state: "idle" }); return; }
    // "+" is subaddressing (name+tag@): never part of a new address.
    if (localNorm.includes("+")) {
      setCheck({ state: "done", result: { available: false, reason: "not_allowed" } });
      return;
    }
    if (localNorm.length < cfg.minLocalLength || localNorm.length > cfg.maxLocalLength || !LOCAL_RE.test(localNorm) || localNorm.includes("..")) {
      setCheck({ state: "done", result: { available: false, reason: "invalid" } });
      return;
    }
    setCheck({ state: "checking" });
    const ctl = new AbortController();
    const timer = setTimeout(() => {
      api.get<Availability>("/api/auth/signup/check" + query({ localPart: localNorm, domain }), { signal: ctl.signal })
        .then(result => setCheck({ state: "done", result }))
        .catch(() => setCheck({ state: "idle" }));
    }, 350);
    return () => { clearTimeout(timer); ctl.abort(); };
  }, [cfg, localNorm, domain]);

  useEffect(() => {
    if (error) errorRef.current?.scrollIntoView({ block: "nearest" });
  }, [error]);

  function alertText(a: SignupAlert): string {
    if ("text" in a) return t("signup.failed", { reason: a.text });
    if (a.key === "signup.rejected") return t("signup.rejected", { detail: a.detail });
    if (a.key === "signup.rateLimited") return t("signup.failed", { reason: t("signup.rateLimited") });
    return t(a.key);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    // A second submit while the first runs would send the same single-use
    // Turnstile token again (Enter, or a click on the busy button).
    if (busy) return;
    if (cfg?.turnstileSiteKey && !captchaStarted) { setCaptchaStarted(true); return; }
    if (!cfg || problem) return;
    const address = `${localNorm}@${domain}`;
    setError(null);
    setFields({});
    setBusy(true);
    try {
      const info = await signUp({
        localPart: localNorm, domain, recoveryEmail: recovery.trim(),
        captchaToken: captcha, acceptTerms: terms, termsVersion: cfg.termsVersion || TERMS_VERSION,
        referralCode: referralCode(),
      }, password, address, setStep);
      dropReferralCode();
      setCreated(info);
      setBusy(false);
      setStep(null);
    } catch (err) {
      setStep(null);
      // Never silent: field messages go under their fields, and the
      // message next to the button says what happened.
      const f = signupFailure(err, errorMessage);
      setFields(f.fields);
      if (f.taken) setCheck({ state: "done", result: { available: false, reason: "taken" } });
      setError(alertText(f.alert));
      if (cfg.turnstileSiteKey) setCaptchaReset(n => n + 1);
      setBusy(false);
    }
  }

  function saved(e: FormEvent) {
    e.preventDefault();
    if (!created) return;
    markFreshAccount();
    adopt({ ...created, user: { ...created.user, accountNumberConfirmed: true } }); // RequireAnonymous sends the new user on
    void api.post("/api/account/account-number/confirm").catch(() => undefined);
  }

  if (created) {
    return (
      <AuthLayout>
        <title>{`${t("acctNo.title")} · ${BRAND}`}</title>
        <AuthCard title={t("acctNo.title")} text={t.rich("signup.ready", { b: s => <b>{s}</b>, email: created.user.email })}>
          <form onSubmit={saved} className="stack">
            {/* Lets password managers store the number as the username for this password. */}
            <input type="text" name="username" autoComplete="username" value={formatAccountNumber(created.user.accountNumber)} readOnly hidden />
            <input type="password" name="password" autoComplete="new-password" value={password} readOnly hidden />
            <AccountNumberSecret number={created.user.accountNumber} />
            <p className="muted">{t("signup.numberText")}</p>
            <Button type="submit" variant="primary" block autoFocus>{t("acctNo.saved")}</Button>
          </form>
        </AuthCard>
        <LegalLinks />
      </AuthLayout>
    );
  }

  let body;
  if (loadError) {
    body = <Alert tone="error">{loadError}</Alert>;
  } else if (!cfg) {
    body = <div className="stack" style={{ alignItems: "center" }}><Spinner /></div>;
  } else if (!cfg.enabled) {
    body = (
      <div className="stack">
        <Alert tone="info">{t("signup.closed")}</Alert>
        <ButtonLink to="/login" variant="primary" block>{t("auth.backToSignIn")}</ButtonLink>
      </div>
    );
  } else {
    const r = check.state === "done" ? check.result : null;
    const addrHint = fields.localPart || fields.domain
      ? <span style={{ color: "var(--danger-text)" }}>{fields.localPart || fields.domain}</span>
      : check.state === "checking"
        ? <Status tone="warn">{t("signup.checking")}</Status>
        : r
          ? r.available
            ? <Status tone="ok">{cfg.paired?.[domain]
                ? t("signup.freePaired", { address: `${localNorm}@${domain}`, partner: `${localNorm}@${cfg.paired[domain]}` })
                : t("signup.free", { address: `${localNorm}@${domain}` })}</Status>
            : <Status tone="danger">{availabilityText(r.reason, cfg, t) || r.message}</Status>
          : t("signup.addressHint", { min: cfg.minLocalLength, max: cfg.maxLocalLength });
    // Before the human check has started, "Create mailbox" starts it.
    const canSubmit = terms && !problem && !!localNorm && r?.available !== false &&
      (!cfg.turnstileSiteKey || !!captcha || captchaBroken || !captchaStarted);
    const startCaptcha = () => { if (cfg.turnstileSiteKey && !captchaStarted) setCaptchaStarted(true); };
    // Bubble phase, not capture: a state change in a capture handler is
    // rendered (in a microtask) before the field's own onChange runs, which
    // puts the old value back and swallows the first character typed.
    body = (
      <form onSubmit={submit} className="stack" noValidate onInput={startCaptcha} onChange={startCaptcha}>
        {invite && <Alert tone="info" icon="sparkles">{t("signup.invited")}</Alert>}
        <Field label={t("signup.address")} hint={addrHint}>
          <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
            <Input name="localPart" autoComplete="off" required autoFocus value={local} onChange={e => setLocal(e.target.value)}
              placeholder="maria" maxLength={cfg.maxLocalLength} spellCheck={false} autoCapitalize="none"
              style={{ flex: "1 1 0", minWidth: 0 }} aria-invalid={r?.available === false || undefined} />
            <span className="muted">@</span>
            {cfg.domains.length > 1
              ? <Select value={domain} onChange={e => setDomain(e.target.value)} aria-label={t("signup.domain")} style={{ flex: "1 1 0", minWidth: 0 }}
                  options={cfg.domains.map(d => ({ value: d, label: d }))} />
              : <b style={{ flex: "none" }}>{domain}</b>}
          </div>
        </Field>
        <NewPasswordField label={t("auth.password")} name="new-password" required value={password} problem={problem} min={minPassword} error={fields.password}
          onChange={v => { setPassword(v); if (fields.password) setFields(({ password: _, ...rest }) => rest); }} />
        <Field label={t("signup.recovery")} hint={fields.recoveryEmail
          ? <span style={{ color: "var(--danger-text)" }}>{fields.recoveryEmail}</span>
          : t("signup.recoveryHint")}>
          <Input type="email" name="recovery" autoComplete="email" value={recovery} onChange={e => setRecovery(e.target.value)} placeholder={t("signup.recoveryPlaceholder")}
            aria-invalid={!!fields.recoveryEmail || undefined} />
        </Field>
        <Checkbox
          checked={terms}
          onChange={e => setTerms(e.target.checked)}
          label={t.rich("signup.terms", {
            terms: s => <a href={cfg.termsUrl || legalHref(locale === "en" ? "/terms" : "/nutzungsbedingungen")} target="_blank" rel="noreferrer">{s}</a>,
            privacy: s => <a href={legalHref(locale === "en" ? "/privacy" : "/datenschutz")} target="_blank" rel="noreferrer">{s}</a>,
          })}
        />
        <small className="hint">{TKG_NOTICE[locale === "en" ? "en" : "de"]}</small>
        {fields.acceptTerms && <small className="hint" style={{ color: "var(--danger-text)" }}>{fields.acceptTerms}</small>}
        {cfg.turnstileSiteKey && (
          <div className="stack" style={{ gap: "0.35rem" }}>
            {captchaStarted && <Turnstile siteKey={cfg.turnstileSiteKey} action="signup" frameUrl={cfg.captchaUrl} lang={locale === "en" ? "en" : "de"} onToken={setCaptcha} resetKey={captchaReset} onError={() => setCaptchaBroken(true)} />}
            <small className="hint">{t.rich("signup.turnstileNotice", {
              privacy: s => <a href={legalHref(locale === "en" ? "/privacy" : "/datenschutz")} target="_blank" rel="noreferrer">{s}</a>,
            })}</small>
          </div>
        )}
        {captchaBroken && <Alert tone="warn">{t("signup.captchaBroken")}</Alert>}
        {noWasm && <Alert tone="warn" icon="lock">{t("wasm.needed")}</Alert>}
        {error && <div ref={errorRef} style={{ scrollMarginBlock: "1rem" }}><Alert tone="error">{error}</Alert></div>}
        <Button type="submit" variant="primary" block loading={busy} disabled={!canSubmit || noWasm}>{t("signup.submit")}</Button>
        {busy && <StepLine step={step} />}
      </form>
    );
  }

  return (
    <AuthLayout>
      <title>{`${t("landing.signUp")} · ${BRAND}`}</title>
      <AuthCard title={t("signup.title")} text={t("signup.text")}>
        {body}
        <p className="muted">{t.rich("signup.haveAccount", { link: s => <Link to="/login">{s}</Link> })}</p>
      </AuthCard>
      <LegalLinks />
    </AuthLayout>
  );
}

function availabilityText(reason: Availability["reason"], cfg: SignupConfig, t: ReturnType<typeof useT>): string {
  switch (reason) {
    case "taken": return t("signup.taken");
    case "reserved": return t("signup.reserved");
    case "not_allowed": return t("signup.plus");
    case "domain": return t("signup.pickDomain");
    case "invalid": return t("signup.invalid", { min: cfg.minLocalLength, max: cfg.maxLocalLength });
    default: return "";
  }
}

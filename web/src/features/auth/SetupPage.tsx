import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { api, errorMessage, isApiError, useSession } from "@/api";
import { AuthCard, AuthLayout } from "@/components/shell";
import { Alert, Button, ButtonLink, Field, PasswordInput, Spinner } from "@/components/ui";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { setupAccount, type SetupCheck, type Step } from "@/crypto/unlock";
import { BRAND } from "@/lib/brand";
import { wasmAvailable } from "@/lib/env";
import { checkPassword } from "@/lib/passwordPolicy";
import { formatAccountNumber } from "./accountNumber";
import { AccountNumberSecret } from "./AccountNumberSecret";
import { t as tLive, useT } from "./i18n";
import { MfaStep } from "./MfaStep";
import { NewPasswordField } from "./PasswordStrength";
import { StepLine } from "./StepLine";
import { isMfaChallenge, type MfaChallenge } from "./types";

/**
 * One check per link (as ResetPage): a remount reuses the answer. The token
 * goes in the body, never in an API URL (access logs).
 */
let tokenCheck: { token: string; answer: Promise<SetupCheck> } | null = null;
function checkToken(token: string): Promise<SetupCheck> {
  if (tokenCheck?.token !== token) {
    const answer = api.post<SetupCheck>("/api/auth/setup/check", { token });
    tokenCheck = { token, answer };
    answer.catch(() => { if (tokenCheck?.answer === answer) tokenCheck = null; });
  }
  return tokenCheck.answer;
}

/**
 * The token is the URL fragment (/setup#<token>): browsers never send it, so
 * it reaches no server, proxy or log. Read once and taken out of the address
 * bar (history, screen shares); kept here for a remount.
 */
let heldToken = "";
function takeToken(): string {
  const h = window.location.hash.slice(1);
  if (h) {
    heldToken = h;
    window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
  }
  return heldToken;
}

/**
 * The page behind a setup link (/setup#<token>): an administrator or a domain
 * owner made the account, the person it is for chooses the password here.
 * As at sign-up the password never leaves the browser; then the mailbox key
 * is made here and its recovery key shown once (adopt, "new").
 */
export function SetupPage() {
  const [token] = useState(takeToken);
  const { adopt } = useSession();
  const navigate = useNavigate();
  const t = useT();
  const [check, setCheck] = useState<SetupCheck | null>(null);
  const [invalid, setInvalid] = useState<{ title: string; text: string; done?: boolean } | null>(null);
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [step, setStep] = useState<Step | null>(null);
  const [challenge, setChallenge] = useState<MfaChallenge | null>(null);
  const noWasm = !wasmAvailable(); // Argon2id needs WebAssembly (lib/env.ts)

  const refuse = (e: unknown) => {
    if (isApiError(e, "setup_done")) setInvalid({ title: tLive("setup.doneTitle"), text: tLive("setup.doneText"), done: true });
    else setInvalid({ title: tLive("setup.invalidTitle"), text: isApiError(e, "invalid_token") ? tLive("setup.invalidText") : errorMessage(e) });
  };

  useEffect(() => {
    if (!token) { setInvalid({ title: tLive("setup.invalidTitle"), text: tLive("setup.invalidText") }); return; }
    let live = true;
    checkToken(token).then(r => { if (live) setCheck(r); }).catch(e => { if (live) refuse(e); });
    return () => { live = false; };
  }, [token]);

  // The server never sees the password (docs/E2EE.md): its rule is checked here.
  const problem = checkPassword(password, [check?.email ?? "", check?.accountNumber ?? "", check?.displayName ?? ""]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy || problem || !check) return;
    if (password !== again) { setError(t("reset.mismatch")); return; }
    setBusy(true);
    setError(null);
    setPasswordError(null);
    try {
      const info = await setupAccount<MfaChallenge>(token, password, check, setStep);
      tokenCheck = null; // the link is used up
      setStep(null);
      if (isMfaChallenge(info)) setChallenge(info);
      else adopt(info, "new");
    } catch (err) {
      setStep(null);
      if (isApiError(err, "invalid_token") || isApiError(err, "setup_done")) refuse(err);
      else if (isApiError(err) && err.fields?.password) setPasswordError(err.fields.password);
      else setError(errorMessage(err));
      setBusy(false);
    }
  }

  let content;
  if (challenge) {
    content = <MfaStep challenge={challenge} notice={t("setup.saved")} onDone={info => adopt(info, "new")} onRestart={() => navigate("/login", { replace: true })} />;
  } else if (invalid) {
    content = (
      <AuthCard title={invalid.title} text={invalid.text}>
        <ButtonLink to="/login" variant={invalid.done ? "primary" : undefined} block>{t("auth.backToSignIn")}</ButtonLink>
      </AuthCard>
    );
  } else if (!check) {
    content = <Spinner large />;
  } else {
    content = (
      <AuthCard title={t("setup.title")} text={t.rich("setup.text", { b: s => <b>{s}</b>, email: check.email })}>
        <form onSubmit={submit} className="stack">
          {noWasm && <Alert tone="warn" icon="lock">{t("wasm.needed")}</Alert>}
          {error && <Alert tone="error">{error}</Alert>}
          <Field label={t("acctNo.title")} hint={t("setup.numberHint")}>
            <AccountNumberSecret number={check.accountNumber} />
          </Field>
          <input type="text" name="username" autoComplete="username" value={formatAccountNumber(check.accountNumber)} readOnly hidden />
          <NewPasswordField label={t("auth.password")} name="new-password" required autoFocus value={password} problem={problem} error={passwordError}
            onChange={v => { setPassword(v); setPasswordError(null); }} />
          <Field label={t("reset.repeat")}>
            <PasswordInput name="new-password-2" autoComplete="new-password" required value={again} onChange={e => setAgain(e.target.value)} />
          </Field>
          <Button type="submit" variant="primary" block loading={busy} disabled={!!problem || !again || noWasm}>{t("setup.submit")}</Button>
          {busy && <StepLine step={step} />}
        </form>
      </AuthCard>
    );
  }

  return (
    <AuthLayout>
      <title>{`${t("setup.title")} · ${BRAND}`}</title>
      {content}
      <LegalLinks />
    </AuthLayout>
  );
}

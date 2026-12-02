// After a password reset by an administrator or domain owner (docs/E2EE.md,
// "Reset by someone else"): the account is in "password change required".
// The server refuses everything but the password change (403
// password_change_required), so the app shows nothing else either: one
// full page with the password set by the administrator, the new password
// twice and its strength, then, when the change made a new account key in
// this browser, its recovery key. Continue reloads who is signed in; the
// reset notice (features/keys/ResetNotice.tsx) comes next, then the app.

import { useState, type FormEvent, type ReactNode } from "react";
import { errorMessage, isApiError, useSession, type User } from "@/api";
import { AuthCard, AuthLayout } from "@/components/shell";
import { Alert, Button, Field, PasswordInput } from "@/components/ui";
import { changePassword, type Step } from "@/crypto/unlock";
import { RecoveryKeySave, RecoveryKeyView } from "@/features/keys/RecoveryKey";
import { BRAND } from "@/lib/brand";
import { wasmAvailable } from "@/lib/env";
import { checkPassword } from "@/lib/passwordPolicy";
import { formatAccountNumber } from "./accountNumber";
import { useT } from "./i18n";
import { NewPasswordField } from "./PasswordStrength";
import { StepLine } from "./StepLine";
import "./password-change.css";

/** Shows the password change, and nothing else, while the account needs it. Rendered once around the routes (App.tsx). */
export function PasswordChangeGate({ children }: { children: ReactNode }) {
  const session = useSession();
  if (session.status !== "authenticated" || !session.user.passwordChangeRequired) return <>{children}</>;
  return <PasswordChangePage key={session.user.id} user={session.user} />;
}

function fieldOf(err: unknown, name: string): string | undefined {
  return isApiError(err) ? err.fields?.[name] : undefined;
}

function PasswordChangePage({ user }: { user: User }) {
  const t = useT();
  const noWasm = !wasmAvailable(); // Argon2id needs WebAssembly (lib/env.ts)
  const session = useSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState<Step | null>(null);
  const [err, setErr] = useState<unknown>(null);
  // The new password is the one that was given (checked on submit).
  const [same, setSame] = useState(false);
  const [mismatch, setMismatch] = useState(false);
  // The change made a new account key here: its recovery key, shown once.
  const [recoveryKey, setRecoveryKey] = useState<string | null>(null);
  const [leaving, setLeaving] = useState(false);

  // On to the reset notice and the app: /api/me now says the change is done.
  const proceed = () => { void session.refresh().catch(() => undefined); };

  // The server never sees the new password with sign-in v2 (docs/E2EE.md): its rule is checked here.
  const problem = checkPassword(next, [user.email, user.accountNumber, user.displayName]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (problem) return;
    setErr(null);
    if (next !== again) { setMismatch(true); return; }
    if (next === current) { setSame(true); return; }
    setBusy(true);
    try {
      const r = await changePassword(current, next, setStep);
      setCurrent("");
      setNext("");
      setAgain("");
      if (r.recoveryKey) setRecoveryKey(r.recoveryKey);
      else proceed();
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
      setStep(null);
    }
  }

  async function signOut() {
    setLeaving(true);
    try {
      await session.logout();
    } finally {
      setLeaving(false);
    }
  }

  const date = user.passwordResetAt ? t.date(user.passwordResetAt, "dateTime") : null;
  const currentError = fieldOf(err, "currentPassword") ?? fieldOf(err, "password");
  const general = err && !currentError && !fieldOf(err, "newPassword")
    ? (isApiError(err, "rate_limited") ? t("auth.tooManyAttempts") : errorMessage(err)) : null;

  if (recoveryKey) {
    return (
      <AuthLayout>
        <title>{`${t("pcr.keyTitle")} · ${BRAND}`}</title>
        <AuthCard title={t("pcr.keyTitle")} text={t("pcr.keyText")}>
          <div className="stack pcr">
            <RecoveryKeyView value={recoveryKey} email={user.email} />
            <RecoveryKeySave onDone={proceed} />
          </div>
        </AuthCard>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout>
      <title>{`${t("pcr.title")} · ${BRAND}`}</title>
      <AuthCard title={t("pcr.title")} text={user.passwordInitial
        ? (date ? t("pcr.textInitial", { date }) : t("pcr.textInitialNoDate"))
        : (date ? t("pcr.text", { date }) : t("pcr.textNoDate"))}>
        <form className="stack pcr" onSubmit={submit}>
          {noWasm && <Alert tone="warn" icon="lock">{t("wasm.needed")}</Alert>}
          {general && <Alert tone="error">{general}</Alert>}
          <input type="text" name="username" autoComplete="username" value={user.accountNumber ? formatAccountNumber(user.accountNumber) : user.email} readOnly hidden />
          <Field label={t("pcr.current")} hint={currentError ?? t(user.passwordInitial ? "pcr.currentHintInitial" : "pcr.currentHint")}>
            <PasswordInput name="current-password" autoComplete="current-password" required autoFocus value={current}
              onChange={e => { setCurrent(e.target.value); setErr(null); }} />
          </Field>
          <NewPasswordField label={t("pcr.new")} name="new-password" required value={next} problem={problem}
            error={same ? t("pcr.same") : fieldOf(err, "newPassword")}
            onChange={v => { setNext(v); setSame(false); setMismatch(false); setErr(null); }} />
          <Field label={t("pcr.repeat")} hint={mismatch ? t("reset.mismatch") : undefined}>
            <PasswordInput name="new-password-2" autoComplete="new-password" required value={again}
              onChange={e => { setAgain(e.target.value); setMismatch(false); }} />
          </Field>
          <Button type="submit" variant="primary" block loading={busy} disabled={!current || !!problem || !again || noWasm}>{t("pcr.submit")}</Button>
          {busy && <StepLine step={step} />}
          <div className="pcr-foot">
            <p className="muted">{t("pcr.notYou")}</p>
            <Button block onClick={() => void signOut()} loading={leaving} disabled={busy}>{t("pcr.signOut")}</Button>
          </div>
        </form>
      </AuthCard>
    </AuthLayout>
  );
}

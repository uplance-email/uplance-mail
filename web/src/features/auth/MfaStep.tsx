import { useState, type FormEvent, type ReactNode } from "react";
import { api, errorMessage, isApiError, type SessionInfo } from "@/api";
import { followSignedInAccount } from "@/app/AccountMenu";
import { useToast } from "@/components/providers";
import { AuthCard } from "@/components/shell";
import { Alert, Button, Field, Input } from "@/components/ui";
import { finishSignIn, type Step } from "@/crypto/unlock";
import { useT } from "./i18n";
import { StepLine } from "./StepLine";
import type { MfaChallenge } from "./types";
import { legacyRpId, legacySignInURL } from "./legacyPasskey";
import { getPasskey, passkeyProblem, passkeysSupported } from "./webauthn";
import "./twofa.css";

type Method = MfaChallenge["methods"][number];

const SWITCH_LABEL = {
  passkey: "mfa.switch.passkey",
  totp: "mfa.switch.totp",
  recovery: "mfa.switch.recovery",
} as const satisfies Record<Method, string>;

/**
 * The second step of signing in: the password was accepted, now a code from
 * the authenticator app, a passkey, or a recovery code. Rendered inside an
 * AuthLayout by the page that did the first step.
 */
export function MfaStep({ challenge, notice, onDone, onRestart }: {
  challenge: MfaChallenge;
  /** Something to say first, e.g. that the new password was saved. */
  notice?: ReactNode;
  /** The session the second step opened. */
  onDone: (info: SessionInfo) => void;
  /** Back to the password form (the pending sign-in expired, or the user gave up). */
  onRestart: () => void;
}) {
  const methods = challenge.methods.filter(m => m !== "passkey" || passkeysSupported());
  const [method, setMethod] = useState<Method | null>(methods[0] ?? null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expired, setExpired] = useState(false);
  const [step, setStep] = useState<Step | null>(null);
  // The former web address the passkey prompt named (legacyPasskey.ts).
  const [usedLegacy, setUsedLegacy] = useState<string | null>(null);
  const toast = useToast();
  const t = useT();

  function fail(err: unknown) {
    if (followSignedInAccount(err)) return;
    if (isApiError(err, "mfa_expired")) setExpired(true);
    else if (isApiError(err, "rate_limited")) setError(t("auth.tooManyAttempts"));
    else if (isApiError(err, "invalid_code")) setError(method === "passkey" ? t("error.passkey_failed") : t("mfa.codeRejected"));
    else setError(errorMessage(err));
  }

  async function submitCode(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onDone(await finishSignIn(await api.post<SessionInfo>("/api/auth/mfa/verify", { mfaToken: challenge.mfaToken, code: code.trim() }), setStep));
    } catch (err) {
      setCode("");
      fail(err);
      setBusy(false);
    }
  }

  async function signInWithPasskey() {
    setBusy(true);
    setError(null);
    try {
      const { publicKey } = await api.post<{ publicKey: Record<string, unknown> }>("/api/auth/mfa/passkey/begin", { mfaToken: challenge.mfaToken });
      const old = legacyRpId(publicKey);
      setUsedLegacy(old);
      const credential = await getPasskey(publicKey);
      const session = await finishSignIn(await api.post<SessionInfo>("/api/auth/mfa/passkey/finish", { mfaToken: challenge.mfaToken, credential }), setStep);
      if (old) toast(t("legacy.suggest", { old, host: location.hostname }));
      onDone(session);
    } catch (err) {
      if (err instanceof DOMException) setError(passkeyProblem(err));
      else fail(err);
      setBusy(false);
    }
  }

  function choose(m: Method) {
    setMethod(m);
    setCode("");
    setError(null);
  }

  if (expired) {
    return (
      <AuthCard title={t("mfa.expiredTitle")} text={t("mfa.expiredText")}>
        <Button variant="primary" block onClick={onRestart}>{t("auth.backToSignIn")}</Button>
      </AuthCard>
    );
  }

  const elsewhere = challenge.passkeyHosts.length > 0
    ? t.rich("mfa.elsewhere", { hosts: <b>{challenge.passkeyHosts.join(", ")}</b> })
    : null;

  // A passkey of a former web address did not work in this browser (no
  // Related Origin Requests): its sign-in still opens there once. Only the
  // addresses this account has passkeys for.
  const legacyHosts = usedLegacy ? [usedLegacy] : passkeysSupported() ? [] : (challenge.legacyPasskeyHosts ?? []);
  const fallback = legacyHosts.length > 0
    ? <>{legacyHosts.map(host => (
      <p key={host} className="muted">{t.rich("legacy.fallback", { host, link: s => <a href={legacySignInURL(host)}>{s}</a> })}</p>
    ))}</>
    : null;

  if (!method) {
    return (
      <AuthCard title={t("mfa.title")} text={t("mfa.needsStep")}>
        <Alert tone="warn">
          {elsewhere ?? t("mfa.noStep")}{" "}
          {elsewhere ? t("mfa.signInThere") : t("mfa.otherBrowser")}
        </Alert>
        {challenge.methods.includes("passkey") && fallback}
        <Button block onClick={onRestart}>{t("auth.backToSignIn")}</Button>
      </AuthCard>
    );
  }

  const text = method === "totp" ? t("mfa.totpText")
    : method === "recovery" ? t("mfa.recoveryText")
      : t("mfa.passkeyText");

  return (
    <AuthCard title={t("mfa.title")} text={text}>
      {notice && !error && <Alert tone="info" icon="circle-check">{notice}</Alert>}
      {error && <Alert tone="error">{error}</Alert>}
      {method === "passkey" ? (
        <Button variant="primary" block icon="key" loading={busy} onClick={() => void signInWithPasskey()}>{t("mfa.usePasskey")}</Button>
      ) : (
        <form onSubmit={submitCode} className="stack">
          {method === "totp" ? (
            <Field label={t("mfa.code")}>
              <Input code key="totp" name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]*" maxLength={7}
                placeholder="123 456" required autoFocus value={code} onChange={e => setCode(e.target.value)} />
            </Field>
          ) : (
            <Field label={t("mfa.recoveryCode")}>
              <Input code key="recovery" name="recovery-code" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={24}
                placeholder="xxxx-xxxx-xxxx-xxxx" required autoFocus value={code} onChange={e => setCode(e.target.value)} />
            </Field>
          )}
          <Button type="submit" variant="primary" block loading={busy} disabled={!code.trim()}>{t("landing.signIn")}</Button>
        </form>
      )}
      {busy && <StepLine step={step} />}
      {method === "passkey" && !busy && fallback}
      {method === "recovery" && elsewhere && <p className="muted">{elsewhere}</p>}

      <p className="auth-alt mfa-switch">
        {methods.filter(m => m !== method).map(m => (
          <button key={m} type="button" className="linklike" onClick={() => choose(m)}>{t(SWITCH_LABEL[m])}</button>
        ))}
        <button type="button" className="linklike" onClick={onRestart}>{t("auth.backToSignIn")}</button>
      </p>
    </AuthCard>
  );
}

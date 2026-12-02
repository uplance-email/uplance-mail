import { useState, type FormEvent, type ReactNode } from "react";
import { api, useSession } from "@/api";
import { useToast } from "@/components/providers";
import { AuthCard, AuthLayout } from "@/components/shell";
import { Alert, Button, ButtonRow, Checkbox, Secret } from "@/components/ui";
import { BRAND } from "@/lib/brand";
import { useT } from "./i18n";
import { loadKeyStatus } from "./status";
import "./keys.css";

/** "ABCD EFGH …": the recovery key in groups of four. */
export function formatRecoveryKey(key: string): string {
  return key.replace(/[\s-]+/g, "").toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
}

/** The recovery key, grouped, with Copy and Download (.txt). */
export function RecoveryKeyView({ value, email }: { value: string; email: string }) {
  const t = useT();
  const toast = useToast();
  const grouped = formatRecoveryKey(value);

  async function copy() {
    try {
      await navigator.clipboard.writeText(grouped);
      toast(t("toast.copied"));
    } catch {
      toast(t("rk.copyFailed"), "error");
    }
  }

  function download() {
    const text = t("rk.file", { brand: BRAND, email, key: grouped });
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${BRAND}-${t("rk.label")}-${email}.txt`.replace(/[^\p{L}\p{N}@._-]+/gu, "-");
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="rk">
      <Secret value={grouped}>
        <Button square size="sm" icon="copy" aria-label={t("action.copy")} tooltip={t("action.copy")} onClick={() => void copy()} />
      </Secret>
      <ButtonRow>
        <Button size="sm" icon="download" onClick={download}>{t("rk.download")}</Button>
      </ButtonRow>
    </div>
  );
}

/**
 * "I have stored it safely" and Continue: records the confirmation
 * (POST /api/keys/recovery/confirm), then onDone.
 */
export function RecoveryKeySave({ onDone, extra }: { onDone: () => void; extra?: ReactNode }) {
  const t = useT();
  const toast = useToast();
  const session = useSession();
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post("/api/keys/recovery/confirm");
      if (session.status === "authenticated") void loadKeyStatus(session.user.id).catch(() => undefined);
      onDone();
    } catch (err) {
      toast.error(err);
      setBusy(false);
    }
  }

  return (
    <form className="stack" onSubmit={submit}>
      {extra}
      <Checkbox label={t("rk.saved")} checked={saved} onChange={e => setSaved(e.target.checked)} required />
      <Button type="submit" variant="primary" block loading={busy} disabled={!saved}>{t("rk.continue")}</Button>
    </form>
  );
}

// Set by sign-up just before it adopts the session: a brand-new account has
// no app passwords yet, so the gate skips the line about replacing them.
let freshAccount = false;
export function markFreshAccount() { freshAccount = true; }

/**
 * Shows a recovery key the server just handed out (sign-in, sign-up,
 * password reset, an unlock that made the account's key) as a page of its
 * own, before anything else, until the user confirms saving it. Rendered
 * once around the routes (App.tsx).
 */
export function RecoveryKeyGate({ children }: { children: ReactNode }) {
  const session = useSession();
  const t = useT();
  const pending = session.recoveryKey;
  if (!pending || session.status !== "authenticated") return <>{children}</>;
  return (
    <AuthLayout>
      <title>{`${t("rk.title")} · ${BRAND}`}</title>
      <AuthCard title={t("rk.title")} text={pending.reason === "reset" ? t("rk.textReset") : t("rk.text")}>
        <div className="stack">
          <RecoveryKeyView value={pending.key} email={session.user.email} />
          <Alert icon="mail">{freshAccount ? t("rk.apps") : `${t("rk.appsOld")} ${t("rk.apps")}`}</Alert>
          <RecoveryKeySave onDone={() => { freshAccount = false; session.clearRecoveryKey(); }} />
        </div>
      </AuthCard>
    </AuthLayout>
  );
}

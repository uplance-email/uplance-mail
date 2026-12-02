import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { api, isApiError, notifyMailboxUnlocked, onLocked, useSession } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, Dialog, Field, Input, PasswordInput } from "@/components/ui";
import { setUnlockRequester } from "@/crypto/keys";
import { unlockWithPassword, unlockWithRecoveryKey, type Step } from "@/crypto/unlock";
import { StepLine } from "@/features/auth/StepLine";
import { wasmAvailable } from "@/lib/env";
import { useT } from "./i18n";
import { loadKeyStatus } from "./status";

let opener: (() => Promise<boolean>) | null = null;

/** Opens the unlock dialog; true once the session is unlocked (false: cancelled). */
export function unlockMailbox(): Promise<boolean> {
  return opener ? opener() : Promise.resolve(false);
}

/**
 * The one unlock dialog (docs/E2EE.md): opened when a request finds the
 * mailbox locked (HTTP 423, see onLocked in @/api) or by unlockMailbox().
 * Sign-in v2 accounts unlock in the browser (unlockWithPassword: the key is
 * derived here from the password, which never leaves it; or
 * unlockWithRecoveryKey, which opens older generations in the browser and
 * adds them to the tab's keyring); older accounts send
 * the password, or the recovery key, to POST /api/keys/unlock. Then the
 * request that was refused is sent again and the views reload. Also the
 * requester for the browser keyring (setUnlockRequester). Rendered once
 * inside the session provider (App.tsx).
 */
export function UnlockProvider() {
  const session = useSession();
  const t = useT();
  const noWasm = !wasmAvailable(); // Argon2id needs WebAssembly (lib/env.ts)
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [useRecovery, setUseRecovery] = useState(false);
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [step, setStep] = useState<Step | null>(null);
  // Every caller waiting for this dialog: several requests can find the
  // mailbox locked at once, and all of them retry after one unlock.
  const waiting = useRef<Array<(ok: boolean) => void>>([]);
  const signedIn = session.status === "authenticated";
  const userId = signedIn ? session.user.id : 0;
  // v2: the key comes from the password, or the recovery key, in the browser.
  const v2 = signedIn && session.user.authVersion === 2;
  const { showRecoveryKey } = session;

  const ask = useCallback(() => new Promise<boolean>(resolve => {
    waiting.current.push(resolve);
    setOpen(true);
  }), []);

  // Bumped on every submit and close: answers to an older attempt are dropped.
  const attempt = useRef(0);
  const finish = useCallback((ok: boolean) => {
    attempt.current++;
    const list = waiting.current;
    waiting.current = [];
    setOpen(false);
    setSecret("");
    setError(null);
    setBusy(false);
    setStep(null);
    for (const resolve of list) resolve(ok);
  }, []);

  useEffect(() => {
    if (!signedIn) return;
    opener = ask;
    onLocked(ask);
    setUnlockRequester(ask);
    return () => {
      opener = null;
      onLocked(null);
      setUnlockRequester(async () => false);
      finish(false);
    };
  }, [signedIn, ask, finish]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const mine = ++attempt.current;
    setBusy(true);
    setError(null);
    try {
      const onStep = (s: Step) => { if (attempt.current === mine) setStep(s); };
      const r: { recoveryKey?: string } = v2 && useRecovery
        ? await unlockWithRecoveryKey(secret, onStep).then(() => ({}))
        : v2
          ? await unlockWithPassword(secret, onStep)
          : await api.post<{ unlocked: boolean; recoveryKey?: string }>("/api/keys/unlock",
          useRecovery ? { recoveryKey: secret } : { password: secret });
      if (r.recoveryKey) showRecoveryKey(r.recoveryKey);
      if (userId) void loadKeyStatus(userId).catch(() => undefined);
      toast(t("unlock.done"));
      finish(true);
      notifyMailboxUnlocked();
    } catch (err) {
      if (attempt.current !== mine) return; // closed meanwhile
      setError(err);
      setBusy(false);
      setStep(null);
    }
  }

  const field = useRecovery ? "recoveryKey" : "password";
  const fieldErr = isApiError(error) ? error.fields[field] : undefined;
  const general = error && !fieldErr ? t.error(error) : null;

  return (
    <Dialog open={open} onClose={() => finish(false)} title={t("unlock.title")}>
      <form className="stack" onSubmit={submit}>
        <p className="muted">{t("unlock.text")}</p>
        {noWasm && !useRecovery && <Alert tone="warn" icon="lock">{t("wasm.needed")}</Alert>}
        {general && <Alert tone="error">{general}</Alert>}
        {useRecovery ? (
          <Field label={t("unlock.recoveryKey")} hint={fieldErr ?? t("unlock.recoveryHint")}>
            <Input className="mono" autoComplete="off" autoCapitalize="characters" spellCheck={false} required autoFocus
              value={secret} onChange={e => setSecret(e.target.value)} placeholder="ABCD EFGH IJKL MNOP …" />
          </Field>
        ) : (
          <Field label={t("unlock.password")} hint={fieldErr ?? t("unlock.passwordHint")}>
            <PasswordInput autoComplete="current-password" required autoFocus value={secret} onChange={e => setSecret(e.target.value)} />
          </Field>
        )}
        <Button variant="plain" size="sm" onClick={() => { setUseRecovery(r => !r); setSecret(""); setError(null); }}>
          {useRecovery ? t("unlock.usePassword") : t("unlock.useRecovery")}
        </Button>
        <div className="btn-row">
          <Button onClick={() => finish(false)}>{t("action.cancel")}</Button>
          <Button type="submit" variant="primary" icon="lock" loading={busy} disabled={!secret.trim() || (noWasm && !useRecovery)}>{t("unlock.submit")}</Button>
        </div>
        {busy && <StepLine step={step} />}
      </form>
    </Dialog>
  );
}

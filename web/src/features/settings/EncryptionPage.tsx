import { useEffect, useState, useSyncExternalStore, type FormEvent } from "react";
import { api, errorMessage, isApiError, useUser, withAccount } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Dialog, Facts, Field, Icon, Meter, PasswordInput, Section, Status, Switch } from "@/components/ui";
import { getKeyring, onKeyringChange } from "@/crypto/keys";
import { keyUserIDs, loadKeyUserIDs, missingUserIDs, onKeyUserIDs, type KeyUserIDs } from "@/crypto/uidsync";
import { credential, newRecoveryKey, reloadUnlockEnabled, setReloadUnlock, type Step } from "@/crypto/unlock";
import { StepLine } from "@/features/auth/StepLine";
import { ContactKeysSection } from "./ContactKeysSection";
import { KeyPublishingSection } from "./KeyPublishingSection";
import { useT as useKeysT } from "@/features/keys/i18n";
import { RecoveryKeySave, RecoveryKeyView } from "@/features/keys/RecoveryKey";
import { useKeyStatus, type KeyStatus } from "@/features/keys/status";
import { unlockMailbox } from "@/features/keys/UnlockDialog";
import "@/features/keys/keys.css";
import { Loading, SettingsPage, fieldError, formatDate } from "./common";

/** "ABCD EF01 …": a fingerprint in groups of four. */
function groupFingerprint(f: string): string {
  return f.toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
}

/**
 * Settings, Encryption (docs/E2EE.md): the account key's status, the
 * progress of encrypting older mail, the public key, the recovery key, the
 * mail apps switch and what the server can and cannot see.
 */
export function EncryptionPage() {
  const t = useKeysT();
  const { status, reload } = useKeyStatus();
  const [error, setError] = useState<string | null>(null);

  // Fresh numbers on every visit, and every few seconds while older mail is
  // still being encrypted.
  useEffect(() => { reload().catch(e => setError(errorMessage(e))); }, [reload]);
  const pending = status?.sealedPending ?? 0;
  useEffect(() => {
    if (pending <= 0) return;
    const id = setInterval(() => { void reload().catch(() => undefined); }, 5000);
    return () => clearInterval(id);
  }, [pending, reload]);

  return (
    <SettingsPage title={t("nav.encryption")} text={t("enc.text")}>
      {!status ? <Loading error={error} /> : (
        <>
          <Hero status={status} />
          {status.enabled && <KeySection status={status} />}
          {status.enabled && <RecoverySection status={status} />}
          {status.enabled && <ReloadSection />}
          <MailAppsSection status={status} />
          <KeyPublishingSection />
          <ContactKeysSection />
          <ExplainSection />
        </>
      )}
    </SettingsPage>
  );
}

/** The headline: is the mailbox encrypted, is this session unlocked, and how
 *  far the encryption of older mail has got. */
function Hero({ status }: { status: KeyStatus }) {
  const t = useKeysT();
  const done = Math.max(0, status.total - status.sealedPending);
  const on = status.enabled;
  // A v2 session is unlocked in this tab, never on the server (docs/E2EE.md,
  // stage B): status.unlocked only covers the server-side unlock.
  const inTab = useSyncExternalStore(onKeyringChange, () => getKeyring()?.keys.length ?? 0);
  const unlocked = status.unlocked || inTab > 0;
  // Generations from before a password reset open with the earlier password.
  const older = inTab > 0 && inTab < status.generations;
  return (
    <section className={on ? "keys-hero" : "keys-hero keys-hero-off"}>
      <div className="keys-hero-top">
        <span className="keys-hero-icon"><Icon name={on ? "shield" : "alert"} /></span>
        <div className="keys-hero-text">
          <h2>{on ? t("enc.hero.on") : t("enc.hero.off")}</h2>
          <p>{on ? t("enc.status.text") : t("enc.inactiveText")}</p>
        </div>
        {on && (
          <div className="keys-hero-side">
            {unlocked
              ? <Status tone="ok">{t("enc.session")}: {t("enc.unlocked")}</Status>
              : <Button size="sm" icon="lock" onClick={() => void unlockMailbox()}>{t("enc.unlock")}</Button>}
            {older && <Button size="sm" icon="lock" onClick={() => void unlockMailbox()}>{t("enc.unlockOlder")}</Button>}
          </div>
        )}
      </div>
      {on && status.sealedPending > 0 && (
        <div className="keys-hero-progress">
          <Meter label={t("enc.sealing")} detail={t("enc.sealingDetail", { done: t.number(done), total: t.number(status.total) })}
            value={done} max={status.total || 1} warnAt={101} fullAt={101} />
          <p className="muted">{t("enc.sealingText")}</p>
        </div>
      )}
    </section>
  );
}

/** The key's user IDs and the account's addresses (crypto/uidsync.ts), loaded once per user. */
function useKeyUserIDs(userId: number, fingerprint?: string): KeyUserIDs | null {
  const data = useSyncExternalStore(onKeyUserIDs, () => keyUserIDs(userId));
  useEffect(() => {
    const cur = keyUserIDs(userId);
    if (userId && (!cur || cur.fingerprint !== fingerprint)) void loadKeyUserIDs(userId).catch(() => undefined);
  }, [userId, fingerprint]);
  return data;
}

/** The account key: fingerprint, age, generations, the addresses it covers and the public key. */
function KeySection({ status }: { status: KeyStatus }) {
  const t = useKeysT();
  const user = useUser();
  const uids = useKeyUserIDs(user.id, status.fingerprint);
  const shown = uids?.hasKey && uids.fingerprint === status.fingerprint ? uids : null;
  const pending = shown ? missingUserIDs(shown).length : 0;
  return (
    <Section title={t("enc.key.title")} icon="key" text={t("enc.key.text")}>
      <Facts items={[
        { label: t("enc.fingerprint"), value: <span className="keys-fp">{groupFingerprint(status.fingerprint ?? "")}</span> },
        { label: t("enc.created"), value: formatDate(status.createdAt) },
        { label: t("enc.generations"), value: t.number(status.generations) },
        ...(shown && shown.userIds.length > 0 ? [{
          label: t("enc.uids"),
          value: <span className="keys-uids">{shown.userIds.map(a => <span key={a}>{a}</span>)}</span>,
        }] : []),
      ]} />
      {pending > 0 && <p className="muted keys-uids-note">{pending === 1 ? t("enc.uids.pendingOne") : t("enc.uids.pending", { n: t.number(pending) })}</p>}
      <div className="keys-public">
        <a className="btn" href={withAccount("/api/keys/public")} download>
          <Icon name="download" />
          <span>{t("enc.public.download")}</span>
        </a>
        <p className="muted">{t("enc.public.text")}</p>
      </div>
    </Section>
  );
}

function RecoverySection({ status }: { status: KeyStatus }) {
  const t = useKeysT();
  const user = useUser();
  const { reload } = useKeyStatus();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [key, setKey] = useState<string | null>(null);
  const [step, setStep] = useState<Step | null>(null);

  function close() {
    setOpen(false);
    setPassword("");
    setErr(null);
    setKey(null);
    // The server cleared "saved" when it made the key: show the real state.
    void reload().catch(() => undefined);
  }

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const recoveryKey = await newRecoveryKey(password, setStep);
      setPassword("");
      setKey(recoveryKey);
      void reload().catch(() => undefined);
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
      setStep(null);
    }
  }

  const general = err && !fieldError(err, "password") ? (isApiError(err, "rate_limited") ? t.error(err) : errorMessage(err)) : null;
  return (
    <Section title={t("enc.recovery.title")} icon="shield" text={t("enc.recovery.text")}>
      <div className="keys-state">
        <Status tone={status.recoveryConfirmed ? "ok" : "warn"}>{status.recoveryConfirmed ? t("enc.recovery.saved") : t("enc.recovery.unsaved")}</Status>
        <p className="muted">{status.recoveryConfirmed ? t("enc.recovery.savedText") : t("enc.recovery.unsavedText")}</p>
      </div>
      <ButtonRow>
        <Button icon="refresh" onClick={() => setOpen(true)}>{t("enc.recovery.newShort")}</Button>
      </ButtonRow>
      <Dialog open={open} onClose={close} dismissable={!key} title={key ? t("rk.title") : t("enc.recovery.new")}>
        {key ? (
          <div className="stack">
            <p>{t("rk.textNew")}</p>
            <RecoveryKeyView value={key} email={user.email} />
            <RecoveryKeySave onDone={close} />
          </div>
        ) : (
          <form className="stack" onSubmit={create}>
            <p className="muted">{t("enc.recovery.newText")}</p>
            {general && <Alert tone="error">{general}</Alert>}
            <Field label={t("unlock.password")} hint={fieldError(err, "password")}>
              <PasswordInput autoComplete="current-password" required autoFocus value={password} onChange={e => setPassword(e.target.value)} />
            </Field>
            <div className="btn-row">
              <Button onClick={close}>{t("action.cancel")}</Button>
              <Button type="submit" variant="primary" loading={busy} disabled={!password}>{t("enc.recovery.create")}</Button>
            </div>
            {busy && <StepLine step={step} />}
          </form>
        )}
      </Dialog>
    </Section>
  );
}

function MailAppsSection({ status }: { status: KeyStatus }) {
  const t = useKeysT();
  const toast = useToast();
  const { set } = useKeyStatus();
  // The state the user asked for; the dialog confirms it with the password.
  const [want, setWant] = useState<boolean | null>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  function close() {
    setWant(null);
    setPassword("");
    setErr(null);
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    if (want === null) return;
    setBusy(true);
    setErr(null);
    try {
      const s = await api.put<KeyStatus>("/api/keys/mail-apps", { enabled: want, ...(await credential(password)) });
      set(s);
      toast(want ? t("enc.apps.onDone") : t("enc.apps.offDone"));
      close();
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  }

  const general = err && !fieldError(err, "password") ? errorMessage(err) : null;
  return (
    <Section title={t("enc.apps.title")} icon="phone" text={t("enc.apps.text")}>
      <Switch label={t("enc.apps.switch")} description={status.mailApps ? t("enc.apps.onText") : t("enc.apps.offText")}
        checked={status.mailApps} onChange={e => setWant(e.target.checked)} />
      <Dialog open={want !== null} onClose={close} title={want ? t("enc.apps.onTitle") : t("enc.apps.offTitle")}>
        <form className="stack" onSubmit={save}>
          <Alert tone={want ? "default" : "warn"}>{want ? t("enc.apps.onWarn") : t("enc.apps.offWarn")}</Alert>
          {general && <Alert tone="error">{general}</Alert>}
          <Field label={t("unlock.password")} hint={fieldError(err, "password")}>
            <PasswordInput autoComplete="current-password" required autoFocus value={password} onChange={e => setPassword(e.target.value)} />
          </Field>
          <div className="btn-row">
            <Button onClick={close}>{t("action.cancel")}</Button>
            <Button type="submit" variant={want ? "primary" : "danger"} loading={busy} disabled={!password}>
              {want ? t("enc.apps.on") : t("enc.apps.off")}
            </Button>
          </div>
        </form>
      </Dialog>
    </Section>
  );
}

/**
 * Staying unlocked across reloads, for this device (unlock.ts): convenient,
 * but the browser keeps the key that reopens the mailbox on disk for
 * session restore.
 */
function ReloadSection() {
  const t = useKeysT();
  const toast = useToast();
  const [on, setOn] = useState(reloadUnlockEnabled);
  const change = async (next: boolean) => {
    setOn(next);
    try {
      await setReloadUnlock(next);
    } catch (e) {
      toast.error(e);
    }
  };
  return (
    <Section title={t("enc.reload.title")} icon="refresh" text={t("enc.reload.text")}>
      <Switch label={t("enc.reload.switch")} description={on ? t("enc.reload.onText") : t("enc.reload.offText")}
        checked={on} onChange={e => void change(e.target.checked)} />
    </Section>
  );
}

function ExplainSection() {
  const t = useKeysT();
  return (
    <Section title={t("enc.explain.title")} icon="eye" text={t("enc.explain.text")}>
      <div className="keys-explain-grid">
        <div className="keys-explain-card">
          <p className="keys-explain-head"><Icon name="lock" />{t("enc.explain.cannot")}</p>
          <ul className="keys-explain">
            <li>{t("enc.explain.c1")}</li>
            <li>{t("enc.explain.c2")}</li>
          </ul>
        </div>
        <div className="keys-explain-card">
          <p className="keys-explain-head"><Icon name="eye" />{t("enc.explain.can")}</p>
          <ul className="keys-explain">
            <li>{t("enc.explain.v1")}</li>
            <li>{t("enc.explain.v2")}</li>
          </ul>
        </div>
      </div>
      <Alert icon="alert">{t("enc.explain.limit")}</Alert>
    </Section>
  );
}

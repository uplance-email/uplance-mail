import { useEffect, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError, useSession, useUser, withAccount } from "@/api";
import { AppPage, useSignOut } from "@/app/AppPage";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, ButtonRow, Checkbox, Chip, Dialog, Facts, Field, Input, Meter, PageTitle, Panel, PasswordInput, Row, Rows,
  Secret, Section, Segmented, Select, Shortcut, Shortcuts, Switch,
} from "@/components/ui";
import { getKeyring, onKeyringChange } from "@/crypto/keys";
import { changePassword, createAppPassword, credential, type Step } from "@/crypto/unlock";
import { ActivityLog } from "@/features/admin/logs/ActivityLog";
import { AccountNumberSecret } from "@/features/auth/AccountNumberSecret";
import { formatAccountNumber } from "@/features/auth/accountNumber";
import type { Mailbox } from "@/features/mail/types";
import { mailboxIcon, mailboxLabel } from "@/features/mail/util";
import { NewPasswordField } from "@/features/auth/PasswordStrength";
import { NeedMore } from "@/features/pricing/CustomPlan";
import { useKeyStatus } from "@/features/keys/status";
import { unlockMailbox } from "@/features/keys/UnlockDialog";
import { StepLine } from "@/features/auth/StepLine";
import { LANGUAGE_NAMES, saveLanguageChoice, useLocale, type LanguageChoice } from "@/i18n";
import { checkPassword } from "@/lib/passwordPolicy";
import { saveThemeChoice, useThemeChoice, type ThemeChoice } from "@/lib/theme";
import { DiscordSection } from "./DiscordSection";
import { DocumentsShortcut } from "./documents/DocumentsPages";
import { EffectsSection } from "./EffectsSection";
import { TwoFactorSection } from "./TwoFactorSection";
import { Loading, SettingsPage, copyText, describeAgent, fieldError, formatBytes, formatDate, useLoad } from "./common";
import { useT } from "./i18n";
import { useT as useBookingT } from "@/features/booking/i18n";
import { useT as useAliasT } from "./i18nAliases";
import { useT as useInviteT } from "./i18nInvite";
import { APP_SCOPES, type Account, type AppPassword, type AppScope, type ConnectInfo, type Preferences, type Referral, type SessionRow, type Storage } from "./types";

// ---------------------------------------------------------------- index

/** The invite entry; hidden for mailboxes on a customer's own domain, which take no part. */
function InviteShortcut() {
  const ti = useInviteT();
  const { data } = useLoad<Referral>("/api/referral");
  if (data?.reason === "domain_mailbox") return null;
  return <Shortcut href="/settings/invite" icon="users" title={ti("invite.title")} text={ti("invite.homeText")} />;
}

export function SettingsHome() {
  const t = useT();
  const ta = useAliasT();
  const tb = useBookingT();
  const user = useUser();
  const signOut = useSignOut();
  return (
    <AppPage title={t("nav.settings")}>
      <PageTitle title={t("nav.settings")} text={user.email} actions={<Button icon="logout" onClick={signOut}>{t("nav.signOut")}</Button>} />
      <Shortcuts>
        <Shortcut href="/settings/profile" icon="users" title={t("home.profile")} text={t("home.profile.text")} />
        <Shortcut href="/settings/plan" icon="star" title={t("home.plan")} text={t("home.plan.text")} />
        <InviteShortcut />
        <Shortcut href="/settings/security" icon="lock" title={t("home.security")} text={t("home.security.text")} />
        <Shortcut href="/settings/encryption" icon="shield" title={t("nav.encryption")} text={t("home.encryption.text")} />
        <Shortcut href="/settings/addresses" icon="at-sign" title={t("home.addresses")} text={t("home.addresses.text")} />
        <Shortcut href="/settings/aliases" icon="eye-off" title={ta("aliases.title")} text={ta("aliases.homeText")} />
        <Shortcut href="/settings/booking" icon="clock" title={tb("title")} text={tb("homeText")} />
        <Shortcut href="/settings/signature" icon="pen-square" title={t("home.signature")} text={t("home.signature.text")} />
        <Shortcut href="/settings/vacation" icon="sun" title={t("home.vacation")} text={t("home.vacation.text")} />
        <Shortcut href="/settings/forwarding" icon="forward" title={t("home.forwarding")} text={t("home.forwarding.text")} />
        <Shortcut href="/settings/filters" icon="filter" title={t("home.filters")} text={t("home.filters.text")} />
        <Shortcut href="/settings/appearance" icon="palette" title={t("home.appearance")} text={t("home.appearance.text")} />
        <Shortcut href="/settings/connect" icon="phone" title={t("home.connect")} text={t("home.connect.text")} />
        <DocumentsShortcut />
        <Shortcut href="/settings/delete" icon="trash" title={t("home.delete")} text={t("home.delete.text")} />
        <Shortcut href="/datenschutz" icon="file" title={t("legal.nav")} text={t("home.legal.text")} />
      </Shortcuts>
    </AppPage>
  );
}

// ---------------------------------------------------------------- profile

export function ProfilePage() {
  const t = useT();
  const { refresh } = useSession();
  const toast = useToast();
  const { data: acct, setData, error } = useLoad<Account>("/api/account");
  const { data: storage } = useLoad<Storage>("/api/account/storage");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [shown, setShown] = useState(false);
  const [confirming, setConfirming] = useState(false);
  useEffect(() => { if (acct) setName(acct.displayName); }, [acct]);

  async function confirmNumber() {
    if (!acct) return;
    setConfirming(true);
    try {
      await api.post("/api/account/account-number/confirm");
      setData({ ...acct, accountNumberConfirmed: true });
      await refresh();
      toast(t("toast.saved"));
    } catch (err) {
      toast.error(err);
    } finally {
      setConfirming(false);
    }
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      setData(await api.patch<Account>("/api/account", { displayName: name.trim() }));
      await refresh();
      toast(t("toast.saved"));
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  }

  if (!acct) return <SettingsPage title={t("home.profile")}><Loading error={error} /></SettingsPage>;
  const limit = (n: number) => (n < 0 ? t("profile.account.noLimit") : t.number(n));
  return (
    <SettingsPage title={t("home.profile")}>
      <Section title={t("profile.number.title")} icon="key" text={t("profile.number.text")}>
        <div className="stack max-md">
          <AccountNumberSecret number={acct.accountNumber} masked={!shown}>
            <Button size="sm" icon={shown ? "eye-off" : "eye"} onClick={() => setShown(v => !v)}>{shown ? t("action.hide") : t("action.show")}</Button>
          </AccountNumberSecret>
          {!acct.accountNumberConfirmed && (
            <ButtonRow end><Button variant="primary" loading={confirming} onClick={() => void confirmNumber()}>{t("acctNo.saved")}</Button></ButtonRow>
          )}
        </div>
      </Section>
      <Section title={t("profile.name.title")} icon="user-check" text={t("profile.name.text")}>
        <form className="stack max-md" onSubmit={save}>
          <Field label={t("profile.name.label")}><Input value={name} maxLength={100} onChange={e => setName(e.target.value)} autoComplete="off" /></Field>
          <ButtonRow end><Button type="submit" variant="primary" loading={busy} disabled={name.trim() === acct.displayName}>{t("action.save")}</Button></ButtonRow>
        </form>
      </Section>
      <Section title={t("profile.storage.title")} icon="drive" text={t("profile.storage.text")}>
        <Meter label={t("profile.storage.used")} value={acct.usedBytes} max={acct.quotaBytes || 1}
          detail={acct.quotaBytes
            ? t("limit.of", { used: formatBytes(acct.usedBytes), max: formatBytes(acct.quotaBytes) })
            : t("profile.storage.noLimit", { used: formatBytes(acct.usedBytes) })} />
        {/* Nearly full (the meter's amber, 80 %) or full: a larger plan or a custom one. */}
        {acct.quotaBytes > 0 && acct.usedBytes >= acct.quotaBytes * 0.8 && <NeedMore />}
        {storage && storage.mailboxes.length > 0 && (
          <Rows>
            {storage.mailboxes.filter(m => m.messages > 0 || m.specialUse).map(m => (
              <Row key={m.id} icon={mailboxIcon(asMailbox(m))}
                title={mailboxLabel(asMailbox(m))} sub={t("profile.storage.messages", { count: m.messages })} aside={<span className="muted">{formatBytes(m.bytes)}</span>} />
            ))}
          </Rows>
        )}
      </Section>
      <Section title={t("profile.account.title")} icon="settings" text={t("profile.account.text")}>
        <Facts items={[
          { label: t("settings.address"), value: acct.email },
          { label: t("profile.account.plan"), value: acct.tier.name || t("profile.account.standard") },
          { label: t("profile.account.perHour"), value: limit(acct.tier.sendPerHour) },
          { label: t("profile.account.perDay"), value: limit(acct.tier.sendPerDay) },
          { label: t("profile.account.since"), value: t.date(acct.createdAt, "date") },
          { label: t("profile.account.recovery"), value: acct.recoveryEmail || t("profile.account.notSet") },
        ]} />
      </Section>
      <DiscordSection />
    </SettingsPage>
  );
}

// ---------------------------------------------------------------- security

export function SecurityPage() {
  const t = useT();
  // Shared: a password change revokes every app password, so the list
  // reloads after one, and the password section says so beforehand.
  const appPasswords = useLoad<AppPassword[]>("/api/account/app-passwords");
  return (
    <SettingsPage title={t("home.security")}>
      <PasswordSection appPasswords={appPasswords.data?.length ?? 0} onChanged={appPasswords.reload} />
      <TwoFactorSection />
      <RecoverySection />
      <SessionsSection />
      <AppPasswordsSection list={appPasswords} />
      <Section title={t("security.activity.title")} icon="activity" text={t("security.activity.text")}>
        <ActivityLog />
      </Section>
    </SettingsPage>
  );
}

function PasswordSection({ appPasswords, onChanged }: { appPasswords: number; onChanged: () => void }) {
  const t = useT();
  const toast = useToast();
  const user = useUser();
  const { showRecoveryKey } = useSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [step, setStep] = useState<Step | null>(null);
  // The new password never reaches the server (docs/E2EE.md): its rule is checked here.
  const problem = checkPassword(next, [user.email, user.accountNumber, user.displayName]);

  async function save(e: FormEvent) {
    e.preventDefault();
    if (problem) return;
    setErr(null);
    setBusy(true);
    try {
      const { recoveryKey } = await changePassword(current, next, setStep);
      setCurrent("");
      setNext("");
      toast(t("password.changed"));
      onChanged();
      // A new account key replaced the one made after a reset by someone else.
      if (recoveryKey) showRecoveryKey(recoveryKey, "new");
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
      setStep(null);
    }
  }
  const general = err && !fieldError(err, "currentPassword") && !fieldError(err, "newPassword") ? errorMessage(err) : null;
  return (
    <Section title={t("password.title")} icon="lock" text={t("password.text")}>
      <form className="stack max-md" onSubmit={save}>
        {general && <Alert tone="error">{isApiError(err, "rate_limited") ? t("settings.tooManyTries") : general}</Alert>}
        <input type="text" name="username" autoComplete="username" value={user.accountNumber ? formatAccountNumber(user.accountNumber) : user.email} readOnly hidden />
        <Field label={t("password.current")} hint={fieldError(err, "currentPassword")}>
          <PasswordInput autoComplete="current-password" required value={current} onChange={e => setCurrent(e.target.value)} />
        </Field>
        <NewPasswordField label={t("password.new")} required value={next} problem={problem} error={fieldError(err, "newPassword")}
          onChange={v => { setNext(v); setErr(null); }} />
        {appPasswords > 0 && <p className="muted">{t("password.appPwHint")}</p>}
        <ButtonRow end><Button type="submit" variant="primary" loading={busy} disabled={!current || !!problem}>{t("password.change")}</Button></ButtonRow>
        {busy && <StepLine step={step} />}
      </form>
    </Section>
  );
}

function RecoverySection() {
  const t = useT();
  const toast = useToast();
  const { data: acct, setData, error } = useLoad<Account>("/api/account");
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const a = await api.put<Account>("/api/account/recovery-email", { email: email.trim(), ...(await credential(password)) });
      setData(a);
      setOpen(false);
      setPassword("");
      toast(email.trim() ? t("recovery.checkInbox") : t("recovery.removed"));
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section title={t("recovery.title")} icon="mail" text={t("recovery.text")}>
      {!acct ? <Loading error={error} /> : (
        <>
          <Rows>
            <Row icon="mail" title={acct.recoveryEmail || t("recovery.none")}
              sub={acct.recoveryEmail ? t("recovery.confirmed") : t("recovery.noneText")}
              aside={acct.recoveryEmail ? <Chip>{t("chip.confirmed")}</Chip> : undefined} />
            {acct.recoveryEmailPending && (
              <Row icon="clock" title={acct.recoveryEmailPending} sub={t("recovery.pendingText")} aside={<Chip>{t("chip.pending")}</Chip>} />
            )}
          </Rows>
          <ButtonRow>
            <Button onClick={() => { setEmail(acct.recoveryEmailPending || acct.recoveryEmail); setErr(null); setOpen(true); }}>
              {acct.recoveryEmail ? t("recovery.change") : t("recovery.add")}
            </Button>
          </ButtonRow>
        </>
      )}
      <Dialog open={open} onClose={() => setOpen(false)} title={t("recovery.title")}>
        <form className="stack" onSubmit={save}>
          {err && !fieldError(err, "email") && !fieldError(err, "password") ? <Alert tone="error">{errorMessage(err)}</Alert> : null}
          <Field label={t("settings.address")} hint={fieldError(err, "email") ?? t("recovery.emptyHint")}>
            <Input type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder={t("recovery.placeholder")} />
          </Field>
          <Field label={t("settings.yourPassword")} hint={fieldError(err, "password")}>
            <PasswordInput autoComplete="current-password" required value={password} onChange={e => setPassword(e.target.value)} />
          </Field>
          <div className="btn-row">
            <Button onClick={() => setOpen(false)}>{t("action.cancel")}</Button>
            <Button type="submit" variant="primary" loading={busy} disabled={!password}>{t("action.save")}</Button>
          </div>
        </form>
      </Dialog>
    </Section>
  );
}

function SessionsSection() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, error, reload } = useLoad<SessionRow[]>("/api/account/sessions");

  async function revoke(id: string) {
    try { await api.delete(`/api/account/sessions/${encodeURIComponent(id)}`); await reload(); toast(t("sessions.signedOut")); } catch (e) { toast.error(e); }
  }
  async function revokeOthers() {
    if (!(await confirm({ title: t("sessions.confirmTitle"), body: t("sessions.confirmBody"), ok: t("sessions.confirmOk") }))) return;
    try { await api.delete("/api/account/sessions"); await reload(); toast(t("sessions.ended")); } catch (e) { toast.error(e); }
  }

  return (
    <Section title={t("sessions.title")} icon="monitor" text={t("sessions.text")}>
      {!data ? <Loading error={error} /> : (
        <>
          <Rows>
            {data.map(s => (
              <Row key={s.id} icon={/Android|iPhone|iPad/.test(s.userAgent) ? "phone" : "monitor"} title={describeAgent(s.userAgent)}
                sub={t("sessions.lastActive", { when: formatDate(s.lastSeenAt) })}
                aside={s.current ? <Chip>{t("sessions.thisDevice")}</Chip> : undefined}
                actions={s.current ? undefined : <Button square size="sm" icon="logout" aria-label={t("nav.signOut")} tooltip={t("nav.signOut")} onClick={() => revoke(s.id)} />} />
            ))}
          </Rows>
          {data.length > 1 && <ButtonRow><Button variant="danger-ghost" onClick={revokeOthers}>{t("sessions.signOutOthers")}</Button></ButtonRow>}
        </>
      )}
    </Section>
  );
}

function AppPasswordsSection({ list }: { list: ReturnType<typeof useLoad<AppPassword[]>> }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, error, reload } = list;
  const [name, setName] = useState("");
  // Only what the app needs: a calendar app gets no way into the mailbox.
  const [scopes, setScopes] = useState<AppScope[]>(APP_SCOPES);
  // The account password is asked again: a stolen session alone must not be
  // able to mint an app password (it would skip 2FA and outlive a logout).
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<{ name: string; password: string } | null>(null);
  // A new app password gets key slots for the generations this tab holds
  // (crypto/unlock currentAKs): older mail from before a password reset is
  // readable in the mail app only when it was unlocked here first.
  const { status } = useKeyStatus();
  const inTab = useSyncExternalStore(onKeyringChange, () => getKeyring()?.keys.length ?? 0);
  const olderLocked = !!status && inTab > 0 && inTab < status.generations;

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const r = await createAppPassword(name.trim(), password, scopes);
      setCreated({ name: r.appPassword.name, password: r.password });
      setName("");
      setPassword("");
      setScopes(APP_SCOPES);
      await reload();
    } catch (error) {
      setErr(error);
      if (!fieldError(error, "password")) toast.error(error);
    } finally {
      setBusy(false);
    }
  }
  async function remove(ap: AppPassword) {
    if (!(await confirm({ title: t("appPw.revokeTitle", { name: ap.name }), body: t("appPw.revokeBody"), ok: t("appPw.revoke") }))) return;
    try { await api.delete(`/api/account/app-passwords/${ap.id}`); await reload(); toast(t("appPw.revoked")); } catch (e) { toast.error(e); }
  }

  return (
    <Section title={t("appPw.title")} icon="phone" text={t("appPw.text")}>
      <form className="ap-create" onSubmit={create}>
        <div className="inline-form">
          <Input value={name} onChange={e => setName(e.target.value)} placeholder={t("appPw.placeholder")} maxLength={100} aria-label={t("appPw.nameLabel")} />
          <PasswordInput autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)}
            placeholder={t("settings.yourPassword")} aria-label={t("settings.yourPassword")} />
          <Button type="submit" variant="primary" icon="plus" loading={busy} disabled={!name.trim() || !password || scopes.length === 0}>{t("action.create")}</Button>
        </div>
        <fieldset className="ap-scopes">
          <legend>{t("appPw.scopes")}</legend>
          {APP_SCOPES.map(sc => (
            <Checkbox key={sc} label={t(`appPw.scope.${sc}`)} checked={scopes.includes(sc)}
              onChange={e => setScopes(x => APP_SCOPES.filter(y => y === sc ? e.target.checked : x.includes(y)))} />
          ))}
        </fieldset>
      </form>
      {fieldError(err, "scopes") && <Alert tone="error">{fieldError(err, "scopes")}</Alert>}
      {fieldError(err, "password") && <Alert tone="error">{fieldError(err, "password")}</Alert>}
      {olderLocked && (
        <>
          <Alert tone="info" icon="lock">{t("appPw.olderLocked")}</Alert>
          <ButtonRow><Button icon="lock" onClick={() => void unlockMailbox()}>{t("appPw.unlockOlder")}</Button></ButtonRow>
        </>
      )}
      {!data ? <Loading error={error} /> : data.length === 0 ? <p className="muted">{t("appPw.empty")}</p> : (
        <Rows>
          {data.map(ap => (
            <Row key={ap.id} icon="key" title={ap.name}
              sub={[
                (ap.scopes ?? APP_SCOPES).map(sc => t(`appPw.scope.${sc}`)).join(", "),
                ap.lastUsedAt ? t("appPw.lastUsed", { when: formatDate(ap.lastUsedAt) }) : t("appPw.created", { when: formatDate(ap.createdAt) }),
              ].join(" · ")}
              actions={<Button square size="sm" icon="trash" aria-label={t("appPw.revoke")} tooltip={t("appPw.revoke")} onClick={() => remove(ap)} />} />
          ))}
        </Rows>
      )}
      <Dialog open={!!created} onClose={() => setCreated(null)} title={t("appPw.dialogTitle", { name: created?.name ?? "" })}
        actions={<Button variant="primary" onClick={() => setCreated(null)}>{t("action.done")}</Button>}>
        <p>{t("appPw.dialogText")}</p>
        {created && (
          <Secret value={created.password}>
            <Button square size="sm" icon="copy" aria-label={t("action.copy")} tooltip={t("action.copy")} onClick={() => copyText(created.password, toast)} />
          </Secret>
        )}
      </Dialog>
    </Section>
  );
}

// ---------------------------------------------------------------- appearance

export function AppearancePage() {
  const t = useT();
  const locale = useLocale();
  const toast = useToast();
  const { data: prefs, setData, error } = useLoad<Preferences>("/api/settings/preferences");

  async function save(patch: Partial<Preferences>) {
    if (!prefs) return;
    setData({ ...prefs, ...patch });
    try {
      setData(await api.put<Preferences>("/api/settings/preferences", patch));
    } catch (e) {
      toast.error(e);
    }
  }
  /** Switches the UI now (cached on this device) and saves the choice with the account. */
  function pickLanguage(v: LanguageChoice) {
    saveLanguageChoice(v);
    void save({ language: v });
  }

  if (!prefs) return <SettingsPage title={t("home.appearance")}><Loading error={error} /></SettingsPage>;
  const language: LanguageChoice = prefs.language ?? "";
  return (
    <SettingsPage title={t("home.appearance")}>
      <Section title={t("lang.label")} icon="globe" text={t("appearance.lang.text")}>
        <Field label={t("appearance.lang.field")}
          hint={language === "" ? t("appearance.lang.autoHint", { lang: LANGUAGE_NAMES[locale] }) : t("settings.savedWithAccount")}>
          <Select value={language} onChange={e => pickLanguage(e.target.value as LanguageChoice)}
            options={[{ value: "", label: t("lang.auto") }, { value: "de", label: LANGUAGE_NAMES.de }, { value: "en", label: LANGUAGE_NAMES.en }]} />
        </Field>
      </Section>
      <ThemeSection />
      <Section title={t("appearance.list.title")} icon="list" text={t("appearance.list.text")}>
        <Segmented<Preferences["density"]> name="density" label={t("appearance.density")} value={prefs.density} onChange={v => save({ density: v })}
          options={[{ value: "comfortable", label: t("appearance.comfortable") }, { value: "compact", label: t("appearance.compact") }]} />
        <Segmented<"25" | "50" | "100"> name="pageSize" label={t("appearance.pageSize")} value={String(prefs.pageSize) as "25" | "50" | "100"}
          onChange={v => save({ pageSize: Number(v) as Preferences["pageSize"] })}
          options={[{ value: "25", label: "25" }, { value: "50", label: "50" }, { value: "100", label: "100" }]} />
        <Switch label={t("appearance.conversations")} description={t("appearance.conversationsText")}
          checked={prefs.conversationView} onChange={e => save({ conversationView: e.target.checked })} />
      </Section>
      <EffectsSection />
      <Section title={t("appearance.privacy.title")} icon="eye-off" text={t("appearance.privacy.text")}>
        <Switch label={t("appearance.images")} description={t("appearance.imagesText")}
          checked={prefs.showImages} onChange={e => save({ showImages: e.target.checked })} />
      </Section>
      <Section title={t("appearance.sending.title")} icon="send" text={t("appearance.sending.text")}>
        <Segmented<"0" | "5" | "10" | "20" | "30"> name="undo" label={t("appearance.undo")} value={String(prefs.undoSendSeconds) as "0"}
          onChange={v => save({ undoSendSeconds: Number(v) as Preferences["undoSendSeconds"] })}
          options={[{ value: "0", label: t("word.off") }, ...(["5", "10", "20", "30"] as const).map(n => ({ value: n, label: t("appearance.seconds", { n }) }))]} />
      </Section>
    </SettingsPage>
  );
}

/** Light, dark or the system's: per browser (lib/theme.ts), applied at once. */
function ThemeSection() {
  const t = useT();
  const choice = useThemeChoice();
  return (
    <Section title={t("appearance.theme.title")} icon="sun" text={t("appearance.theme.text")}>
      <Segmented<ThemeChoice> name="theme" label={t("appearance.theme")} value={choice} onChange={saveThemeChoice}
        options={[
          { value: "system", label: t("appearance.theme.system"), icon: "monitor" },
          { value: "light", label: t("appearance.theme.light"), icon: "sun" },
          { value: "dark", label: t("appearance.theme.dark"), icon: "moon" },
        ]} />
    </Section>
  );
}

// ---------------------------------------------------------------- connect

export function ConnectPage() {
  const t = useT();
  const toast = useToast();
  const { data, error } = useLoad<ConnectInfo>("/api/settings/connect");
  const copy = (v: string) => <Button square size="sm" icon="copy" aria-label={t("action.copy")} tooltip={t("action.copy")} onClick={() => copyText(v, toast)} />;
  return (
    <SettingsPage title={t("home.connect")} text={t("connect.text")}>
      {!data ? <Loading error={error} /> : (
        <>
          <Alert tone="info">{t.rich("connect.useAppPassword", { link: s => <Link to="/settings/security">{s}</Link> })}</Alert>
          <Section title={t("connect.username")} icon="at-sign" text={t("connect.usernameText")}>
            <Secret value={data.username}>{copy(data.username)}</Secret>
          </Section>
          <Section title={t("connect.imap")} icon="inbox" text={t("connect.imapText")}>
            {data.imap.length === 0 ? <p className="muted">{t("connect.noImap")}</p> : data.imap.map(ep => (
              <Endpoint key={ep.port} ep={ep} copy={copy} />
            ))}
          </Section>
          <Section title={t("connect.smtp")} icon="send" text={t("connect.smtpText")}>
            {data.smtp.length === 0 ? <p className="muted">{t("connect.noSmtp")}</p> : data.smtp.map(ep => (
              <Endpoint key={ep.port} ep={ep} copy={copy} />
            ))}
          </Section>
          {data.dav && (
            <Section title={t("connect.dav")} icon="users" text={t("connect.davText")}>
              <Panel>
                <div className="stack">
                  <Facts items={[
                    { label: t("connect.server"), value: data.dav.server, mono: true },
                    { label: t("connect.carddav"), value: data.dav.carddavUrl, mono: true },
                    { label: t("connect.caldav"), value: data.dav.caldavUrl, mono: true },
                    { label: t("connect.storage"), value: t("limit.of", { used: formatBytes(data.dav.usedBytes), max: formatBytes(data.dav.maxBytes) }) },
                  ]} />
                  <ButtonRow>{copy(data.dav.server)}<span className="muted">{t("connect.copyServer")}</span></ButtonRow>
                  <p className="muted">{t.rich("connect.davHelp", { link: s => <a className="label-link" href={withAccount("/api/domains/mobileconfig")} download>{s}</a> })}</p>
                </div>
              </Panel>
            </Section>
          )}
        </>
      )}
    </SettingsPage>
  );
}

function Endpoint({ ep, copy }: { ep: ConnectInfo["imap"][number]; copy: (v: string) => ReactNode }) {
  const t = useT();
  return (
    <Panel>
      <div className="stack">
        <Facts items={[{ label: t("connect.server"), value: ep.host, mono: true }, { label: t("connect.port"), value: String(ep.port), mono: true }, { label: t("connect.security"), value: ep.security }]} />
        <ButtonRow>{copy(ep.host)}<span className="muted">{t("connect.copyHost")}</span></ButtonRow>
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------- delete

export function DeletePage() {
  const t = useT();
  const user = useUser();
  const [password, setPassword] = useState("");
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await api.post("/api/account/delete", { ...(await credential(password)) });
    } catch (e2) {
      setErr(e2);
      setBusy(false);
      return;
    }
    // A full load of the homepage: the session is gone, and a client-side
    // navigate would race RequireAuth into /login?next=/settings/delete.
    window.location.replace("/");
  }

  return (
    <SettingsPage title={t("home.delete")}>
      <Section title={t("delete.section")} icon="trash" text={t("delete.text")} danger>
        {user.isAdmin ? <Alert tone="warn">{t("delete.admin")}</Alert> : (
          <form className="stack max-md" onSubmit={submit}>
            {err && !fieldError(err, "password") ? <Alert tone="error">{errorMessage(err)}</Alert> : null}
            <Field label={t.rich("delete.typeToConfirm", { email: <b>{user.email}</b> })}>
              <Input value={typed} onChange={e => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
            </Field>
            <Field label={t("settings.yourPassword")} hint={fieldError(err, "password")}>
              <PasswordInput autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} />
            </Field>
            <ButtonRow><Button type="submit" variant="danger" loading={busy} disabled={!password || typed.trim().toLowerCase() !== user.email}>{t("home.delete")}</Button></ButtonRow>
          </form>
        )}
      </Section>
    </SettingsPage>
  );
}

/** A storage row as a Mailbox, for the mail view's folder names and icons.
 * The snooze folder is the plain folder named "Snoozed" (as the server sees it). */
function asMailbox(m: Storage["mailboxes"][number]): Mailbox {
  const specialUse = m.specialUse as Mailbox["specialUse"];
  const role = !specialUse && m.name === "Snoozed" ? "snoozed" as const : undefined;
  return { id: m.id, name: m.name, specialUse, role, total: m.messages, unseen: 0 };
}

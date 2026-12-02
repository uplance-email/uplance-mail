// Two-factor authentication on the Security page: authenticator app (TOTP),
// passkeys, recovery codes. Backend: internal/accounts/twofa.go.
//
// Every change is confirmed first (ConfirmDialog): the password and, while
// two-factor authentication is on, a second factor. That yields a token the
// server accepts for exactly one change.

import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, errorMessage, isApiError, useSession, useUser } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Chip, Dialog, Field, Input, PasswordInput, Row, Rows, Secret, Section, Switch } from "@/components/ui";
import { credential as passwordProof } from "@/crypto/unlock";
import { createPasskey, getPasskey, passkeyProblem, passkeysSupported } from "@/features/auth/webauthn";
import "@/features/auth/twofa.css";
import { Loading, copyText, fieldError, formatDate, useLoad } from "./common";
import { useT } from "./i18n2fa";

type Translator = ReturnType<typeof useT>;

/** GET /api/account/2fa (internal/accounts.twoFADTO). */
export type Passkey = {
  id: number; name: string; host: string; usableHere: boolean;
  /** Made on the former web address: works here in current browsers, a new one is suggested. */
  legacy?: boolean;
  createdAt: string; lastUsedAt: string | null;
};
export type TwoFactor = {
  enabled: boolean;
  totp: boolean;
  totpSince: string | null;
  passkeys: Passkey[];
  recoveryCodesLeft: number;
  /** Passkeys can be registered and used on the address this page is open on. */
  passkeysAvailable: boolean;
  /** Instance policy, reported to administrators only. */
  requiredForAdmins: boolean;
};
type Changed = { status: TwoFactor; recoveryCodes: string[] };
type TotpSetup = { secret: string; url: string; qr: string };

type Action =
  | { kind: "totp" }
  | { kind: "passkey" }
  | { kind: "removeTotp" }
  | { kind: "removePasskey"; passkey: Passkey }
  | { kind: "codes" }
  | { kind: "disable" };

export function TwoFactorSection() {
  const user = useUser();
  const { refresh } = useSession();
  const toast = useToast();
  const t = useT();
  const { data: status, setData: setStatus, error, reload } = useLoad<TwoFactor>("/api/account/2fa");
  // Two-factor sign-in decides whether a team role is usable (staff need it
  // while the instance requires it): every change reads /api/me again, so
  // the menu and the admin pages follow at once.
  const setData = (s: TwoFactor) => {
    setStatus(s);
    void refresh().catch(() => undefined);
  };
  const [action, setAction] = useState<Action | null>(null);
  const [setup, setSetup] = useState<TotpSetup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [renaming, setRenaming] = useState<Passkey | null>(null);
  const supported = passkeysSupported();

  function changed(r: Changed, message: string) {
    setData(r.status);
    if (r.recoveryCodes.length > 0) setCodes(r.recoveryCodes);
    else toast(message);
  }

  /** Runs the confirmed change. */
  async function run(a: Action, reauthToken: string, name: string) {
    setAction(null);
    try {
      switch (a.kind) {
        case "totp":
          setSetup(await api.post<TotpSetup>("/api/account/2fa/totp/begin", { reauthToken }));
          break;
        case "passkey": {
          const begun = await api.post<{ token: string; publicKey: Record<string, unknown> }>("/api/account/2fa/passkeys/begin", { reauthToken, name });
          const credential = await createPasskey(begun.publicKey);
          changed(await api.post<Changed>("/api/account/2fa/passkeys/finish", { token: begun.token, credential }), t("tfa.passkeyAdded"));
          break;
        }
        case "removeTotp":
          setData(await api.post<TwoFactor>("/api/account/2fa/totp/remove", { reauthToken }));
          toast(t("tfa.totpRemoved"));
          break;
        case "removePasskey":
          setData(await api.post<TwoFactor>(`/api/account/2fa/passkeys/${a.passkey.id}/remove`, { reauthToken }));
          toast(t("tfa.passkeyRemoved"));
          break;
        case "codes":
          changed(await api.post<Changed>("/api/account/2fa/recovery-codes", { reauthToken }), t("tfa.codesCreated"));
          break;
        case "disable":
          setData(await api.post<TwoFactor>("/api/account/2fa/disable", { reauthToken }));
          toast(t("tfa.disabled"));
          break;
      }
    } catch (e) {
      if (e instanceof DOMException) {
        const problem = passkeyProblem(e);
        if (problem) toast(problem, "error");
      } else {
        toast.error(e);
      }
      void reload();
    }
  }

  async function setPolicy(requireAdmins: boolean) {
    try {
      await api.put("/api/admin/2fa/settings", { requireAdmins });
      toast(requireAdmins ? t("tfa.policyOn") : t("tfa.policyOff"));
      void refresh().catch(() => undefined);
    } catch (e) {
      toast.error(e);
    }
    void reload();
  }

  const title = t("tfa.title");
  const intro = t("tfa.intro");
  if (!status) return <Section title={title} icon="shield" text={intro}><Loading error={error} /></Section>;

  const methods = (status.totp ? 1 : 0) + status.passkeys.length;
  const last = methods === 1;
  // Only passkeys of the former web address work here: suggest a new one.
  const oldHost = status.passkeys.some(p => p.usableHere && !p.legacy) ? undefined : status.passkeys.find(p => p.legacy)?.host;
  return (
    <Section title={title} icon="shield" text={intro}>
      {status.requiredForAdmins && !status.enabled && (
        <Alert tone="warn">{t("tfa.requiredWarn")}</Alert>
      )}
      {oldHost && status.passkeysAvailable && (
        <Alert tone="info" icon="key">{t("tfa.legacyHint", { old: oldHost, host: location.hostname })}</Alert>
      )}
      <Rows>
        <Row icon="phone" title={t("tfa.app")}
          sub={status.totp ? t("tfa.appSince", { when: formatDate(status.totpSince) }) : t("tfa.appText")}
          aside={status.totp ? <Chip tone="ok">{t("tfa.chipOn")}</Chip> : undefined}
          actions={status.totp
            ? <Button size="sm" onClick={() => setAction({ kind: "removeTotp" })}>{t("action.remove")}</Button>
            : <Button size="sm" variant="primary" onClick={() => setAction({ kind: "totp" })}>{t("tfa.setUp")}</Button>} />
        {status.passkeys.map(p => (
          <Row key={p.id} icon="key" title={p.name}
            sub={p.lastUsedAt ? t("tfa.passkeyUsed", { host: p.host, added: formatDate(p.createdAt), last: formatDate(p.lastUsedAt) }) : t("tfa.passkeyUnused", { host: p.host, added: formatDate(p.createdAt) })}
            aside={p.legacy ? <Chip>{t("tfa.chipOldAddress")}</Chip> : p.usableHere ? <Chip tone="ok">{t("tfa.chipPasskey")}</Chip> : <Chip>{t("tfa.chipOtherAddress")}</Chip>}
            actions={<>
              <Button square size="sm" icon="edit" aria-label={t("action.rename")} tooltip={t("action.rename")} onClick={() => setRenaming(p)} />
              <Button square size="sm" icon="trash" aria-label={t("action.remove")} tooltip={t("action.remove")} onClick={() => setAction({ kind: "removePasskey", passkey: p })} />
            </>} />
        ))}
        {status.enabled && (
          <Row icon="file" title={t("tfa.codes")}
            sub={t("tfa.codesLeft", { left: status.recoveryCodesLeft })}
            aside={status.recoveryCodesLeft <= 2 ? <Chip tone="expiring">{t("tfa.codesLow")}</Chip> : undefined}
            actions={<Button size="sm" onClick={() => setAction({ kind: "codes" })}>{t("tfa.newCodes")}</Button>} />
        )}
      </Rows>
      <ButtonRow>
        <Button icon="plus" disabled={!supported || !status.passkeysAvailable} onClick={() => setAction({ kind: "passkey" })}>{t("tfa.addPasskey")}</Button>
        {status.enabled && <Button variant="danger-ghost" onClick={() => setAction({ kind: "disable" })}>{t("tfa.turnOff")}</Button>}
      </ButtonRow>
      {!supported ? <p className="muted">{t("tfa.noPasskeys")}</p>
        : !status.passkeysAvailable ? <p className="muted">{t("tfa.passkeysUnavailable")}</p>
          : <p className="muted">{t.rich("tfa.passkeyHelp", { host: <b>{location.hostname}</b> })}</p>}
      {status.enabled && (
        <Alert tone="info">{t("tfa.appPasswordInfo")}</Alert>
      )}
      {user.isAdmin && (
        <Switch label={t("tfa.requireAdmins")}
          description={t("tfa.requireAdminsText")}
          checked={status.requiredForAdmins} onChange={e => void setPolicy(e.target.checked)} />
      )}

      {action && (
        <ConfirmDialog key={action.kind} action={action} status={status} last={last} email={user.email}
          onClose={() => setAction(null)} onToken={(token, name) => void run(action, token, name)} />
      )}
      {setup && (
        <TotpDialog setup={setup} onClose={() => setSetup(null)}
          onDone={r => { setSetup(null); changed(r, t("tfa.totpAdded")); }} />
      )}
      {renaming && <RenameDialog passkey={renaming} onClose={() => setRenaming(null)} onDone={s => { setRenaming(null); setStatus(s); }} />}
      {codes && <RecoveryCodesDialog codes={codes} onClose={() => setCodes(null)} />}
    </Section>
  );
}

// ---------------------------------------------------------------- confirm

function describe(t: Translator, a: Action, last: boolean): { title: string; text: ReactNode; ok: string; danger?: boolean } {
  switch (a.kind) {
    case "totp":
      return { title: t("tfa.do.totp"), text: t("tfa.do.totpText"), ok: t("action.continue") };
    case "passkey":
      return { title: t("tfa.addPasskey"), text: t("tfa.do.passkeyText"), ok: t("action.continue") };
    case "removeTotp":
      return { title: t("tfa.do.removeTotp"), text: last ? t("tfa.do.removeTotpLast") : t("tfa.do.removeTotpText"), ok: t("action.remove"), danger: true };
    case "removePasskey":
      return { title: t("tfa.do.removePasskey", { name: a.passkey.name }), text: last ? t("tfa.do.removePasskeyLast") : t("tfa.do.removePasskeyText"), ok: t("action.remove"), danger: true };
    case "codes":
      return { title: t("tfa.do.codes"), text: t("tfa.do.codesText"), ok: t("tfa.do.codesOk") };
    case "disable":
      return { title: t("tfa.do.disable"), text: t("tfa.do.disableText"), ok: t("tfa.turnOff"), danger: true };
  }
}

/** Asks for the password (and a second factor while 2FA is on) and hands back the token for one change. */
function ConfirmDialog({ action, status, last, email, onClose, onToken }: {
  action: Action; status: TwoFactor; last: boolean; email: string;
  onClose: () => void; onToken: (reauthToken: string, name: string) => void;
}) {
  const t = useT();
  const d = describe(t, action, last);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState<"code" | "passkey" | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const wantsName = action.kind === "passkey";
  const hasCodes = status.totp || status.recoveryCodesLeft > 0;
  const canPasskey = status.enabled && passkeysSupported() && status.passkeys.some(p => p.usableHere);

  async function confirm(body: Record<string, unknown>) {
    const r = await api.post<{ reauthToken: string }>("/api/account/2fa/reauth", body);
    onToken(r.reauthToken, name.trim());
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy("code");
    setErr(null);
    try { await confirm({ ...(await passwordProof(password)), code: code.trim() }); } catch (e2) { setErr(e2); setBusy(null); }
  }
  async function withPasskey() {
    setBusy("passkey");
    setErr(null);
    try {
      const begun = await api.post<{ token: string; publicKey: Record<string, unknown> }>("/api/account/2fa/reauth/passkey", {});
      const credential = await getPasskey(begun.publicKey);
      await confirm({ ...(await passwordProof(password)), passkeyToken: begun.token, credential });
    } catch (e2) {
      setErr(e2 instanceof DOMException ? (passkeyProblem(e2) ? new Error(passkeyProblem(e2)!) : null) : e2);
      setBusy(null);
    }
  }

  const general = err && !fieldError(err, "password") && !fieldError(err, "code")
    ? (isApiError(err, "rate_limited") ? t("tfa.tooManyTries") : errorMessage(err)) : null;
  const ready = !!password && (!wantsName || !!name.trim());
  return (
    <Dialog open onClose={onClose} title={d.title} className="tfa-dialog">
      <p>{d.text}</p>
      <form className="stack" onSubmit={submit}>
        {general && <Alert tone="error">{general}</Alert>}
        <input type="text" name="username" autoComplete="username" value={email} readOnly hidden />
        {wantsName && (
          <Field label={t("tfa.name")}>
            <Input value={name} maxLength={60} placeholder={t("tfa.namePlaceholder")} autoFocus onChange={e => setName(e.target.value)} />
          </Field>
        )}
        <Field label={t("tfa.yourPassword")} hint={fieldError(err, "password")}>
          <PasswordInput autoComplete="current-password" required autoFocus={!wantsName} value={password} onChange={e => setPassword(e.target.value)} />
        </Field>
        {status.enabled && hasCodes && (
          <Field label={status.totp ? t("tfa.appCode") : t("tfa.recoveryCode")}
            hint={fieldError(err, "code") ?? (status.totp ? t("tfa.orRecoveryCode") : undefined)}>
            <Input code autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} maxLength={24} value={code} onChange={e => setCode(e.target.value)} />
          </Field>
        )}
        {status.enabled && !hasCodes && fieldError(err, "code") && <Alert tone="error">{fieldError(err, "code")}</Alert>}
        {status.enabled && !hasCodes && !canPasskey && (
          <Alert tone="warn">{t("tfa.needsPasskey", { hosts: [...new Set(status.passkeys.map(p => p.host))].join(", ") })}</Alert>
        )}
        <div className="btn-row">
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          {status.enabled && hasCodes && (
            <Button type="submit" variant={d.danger ? "danger" : "primary"} loading={busy === "code"} disabled={!ready || !code.trim() || busy === "passkey"}>{d.ok}</Button>
          )}
          {!status.enabled && (
            <Button type="submit" variant={d.danger ? "danger" : "primary"} loading={busy === "code"} disabled={!ready}>{d.ok}</Button>
          )}
          {canPasskey && (
            <Button icon="key" variant={hasCodes ? undefined : (d.danger ? "danger" : "primary")} loading={busy === "passkey"} disabled={!ready || busy === "code"} onClick={() => void withPasskey()}>
              {hasCodes ? t("tfa.passkeyInstead") : t("tfa.withPasskey", { action: d.ok })}
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- authenticator app

function TotpDialog({ setup, onClose, onDone }: { setup: TotpSetup; onClose: () => void; onDone: (r: Changed) => void }) {
  const toast = useToast();
  const t = useT();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const key = setup.secret.replace(/(.{4})/g, "$1 ").trim();
  // The dialog focuses its first control (the copy button) when it opens; the code field is what the user needs.
  const codeRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const timer = setTimeout(() => codeRef.current?.focus(), 0);
    return () => clearTimeout(timer);
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      onDone(await api.post<Changed>("/api/account/2fa/totp/confirm", { code: code.trim() }));
    } catch (e2) {
      setErr(e2);
      setCode("");
      setBusy(false);
    }
  }

  const general = err && !fieldError(err, "code") ? (isApiError(err, "rate_limited") ? t("tfa.tooManyTries") : errorMessage(err)) : null;
  return (
    <Dialog open onClose={onClose} title={t("tfa.scanTitle")} className="tfa-dialog">
      <p>{t("tfa.scanText")}</p>
      <form className="stack" onSubmit={submit}>
        <div className="tfa-qr"><img src={setup.qr} alt={t("tfa.qrAlt")} width={184} height={184} /></div>
        <Field label={t("tfa.cantScan")}>
          <Secret value={key}>
            <Button square size="sm" icon="copy" aria-label={t("action.copy")} tooltip={t("action.copy")} onClick={() => copyText(setup.secret, toast)} />
          </Secret>
        </Field>
        {general && <Alert tone="error">{general}</Alert>}
        <Field label={t("tfa.codeFromApp")} hint={fieldError(err, "code")}>
          <Input code ref={codeRef} name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]*" maxLength={7} placeholder="123 456"
            required value={code} onChange={e => setCode(e.target.value)} />
        </Field>
        <div className="btn-row">
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button type="submit" variant="primary" loading={busy} disabled={code.replace(/\s/g, "").length < 6}>{t("tfa.turnOn")}</Button>
        </div>
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- passkey name

function RenameDialog({ passkey, onClose, onDone }: { passkey: Passkey; onClose: () => void; onDone: (s: TwoFactor) => void }) {
  const t = useT();
  const [name, setName] = useState(passkey.name);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      onDone(await api.patch<TwoFactor>(`/api/account/2fa/passkeys/${passkey.id}`, { name: name.trim() }));
    } catch (e2) {
      setErr(e2);
      setBusy(false);
    }
  }
  return (
    <Dialog open onClose={onClose} title={t("tfa.rename")}>
      <form className="stack" onSubmit={submit}>
        <Field label={t("tfa.name")} hint={fieldError(err, "name") ?? (err ? errorMessage(err) : undefined)}>
          <Input value={name} maxLength={60} autoFocus onChange={e => setName(e.target.value)} />
        </Field>
        <div className="btn-row">
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!name.trim() || name.trim() === passkey.name}>{t("action.save")}</Button>
        </div>
      </form>
    </Dialog>
  );
}

// ---------------------------------------------------------------- recovery codes

function RecoveryCodesDialog({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  const toast = useToast();
  const t = useT();
  const text = codes.join("\n");
  function download() {
    const url = URL.createObjectURL(new Blob([`${t("tfa.codesFile", { host: location.hostname })}\n\n${text}\n`], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "recovery-codes.txt";
    document.body.appendChild(a);
    a.click();
    a.remove();
    // Revoked a moment later: some browsers start the download after click() returns.
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <Dialog open onClose={onClose} title={t("tfa.saveCodes")} className="tfa-dialog">
      <p>{t("tfa.saveCodesText")}</p>
      <ol className="tfa-codes">{codes.map(c => <li key={c}>{c}</li>)}</ol>
      <div className="btn-row">
        <Button icon="copy" onClick={() => copyText(text, toast)}>{t("action.copy")}</Button>
        <Button icon="download" onClick={download}>{t("tfa.download")}</Button>
        <Button variant="primary" onClick={onClose}>{t("tfa.savedThem")}</Button>
      </div>
    </Dialog>
  );
}

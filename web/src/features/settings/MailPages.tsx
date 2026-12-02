import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError, useUser } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, ButtonRow, Chip, Dialog, Field, Input, PasswordInput, Row, Rows, Section, Select, Switch, Textarea,
} from "@/components/ui";
import { credential as passwordProof } from "@/crypto/unlock";
import { getPasskey, passkeyProblem, passkeysSupported } from "@/features/auth/webauthn";
import { RichTextField } from "@/features/mail/RichText";
import { textToHtml } from "@/features/mail/util";
import { Loading, SettingsPage, fieldError, useLoad } from "./common";
import { useT } from "./i18n";
import { useT as useAliasT } from "./i18nAliases";
import { useT as use2faT } from "./i18n2fa";
import type { TwoFactor } from "./TwoFactorSection";
import type { Forwarding, Identity, SendAs, Signature, Vacation } from "./types";

// ---------------------------------------------------------------- addresses & identities

type IdentityDraft = Omit<Identity, "id"> & { id: number };
const EMPTY_IDENTITY: IdentityDraft = { id: 0, email: "", displayName: "", replyTo: "", signatureId: 0, isDefault: false };

export function AddressesPage() {
  const t = useT();
  const ta = useAliasT();
  const toast = useToast();
  const confirm = useConfirm();
  const ids = useLoad<Identity[]>("/api/settings/identities");
  const sendAs = useLoad<SendAs>("/api/settings/addresses");
  const sigs = useLoad<Signature[]>("/api/settings/signatures");
  const [draft, setDraft] = useState<IdentityDraft | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!draft) return;
    setBusy(true);
    setErr(null);
    try {
      if (draft.id) await api.put(`/api/settings/identities/${draft.id}`, draft);
      else await api.post("/api/settings/identities", draft);
      setDraft(null);
      await ids.reload();
      toast(t("toast.saved"));
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  }
  async function remove(i: Identity) {
    if (!(await confirm({ title: t("addresses.removeTitle", { email: i.email }), body: t("addresses.removeBody"), ok: t("action.remove") }))) return;
    try { await api.delete(`/api/settings/identities/${i.id}`); await ids.reload(); } catch (e) { toast.error(e); }
  }

  const options = sendAs.data ? sendAs.data.addresses.map(a => ({ value: a.email, label: a.kind === "alias" ? t("addresses.aliasOption", { email: a.email }) : a.email })) : [];
  const ownDomains = sendAs.data?.domains ?? [];
  const hiddenCount = sendAs.data?.addresses.filter(a => a.hidden).length ?? 0;
  const sigName = (id: number) => sigs.data?.find(s => s.id === id)?.name;
  // A hide-my-email alias with a name, Reply-To or signature: these go out
  // with every mail from the alias and can tie it to the account.
  const hiddenEmails = new Set(sendAs.data?.addresses.filter(a => a.hidden).map(a => a.email.toLowerCase()) ?? []);
  const linksAlias = (i: Pick<Identity, "email" | "displayName" | "replyTo" | "signatureId">) =>
    hiddenEmails.has(i.email.trim().toLowerCase()) && (!!i.displayName.trim() || !!i.replyTo.trim() || i.signatureId > 0);
  const linkingAliases = ids.data?.filter(linksAlias) ?? [];

  return (
    <SettingsPage title={t("home.addresses")} text={t("addresses.text")}>
      <Section title={t("addresses.identities")} text={t("addresses.identitiesText")}>
        {!ids.data ? <Loading error={ids.error} /> : (
          <Rows>
            {ids.data.map(i => (
              <Row key={i.id} className="row-wrap" icon="at-sign" title={i.displayName ? `${i.displayName} <${i.email}>` : i.email}
                sub={[i.replyTo && t("addresses.repliesTo", { address: i.replyTo }), i.signatureId ? t("addresses.signature", { name: sigName(i.signatureId) ?? "…" }) : t("addresses.noSignature")].filter(Boolean).join(" · ")}
                aside={i.isDefault ? <Chip>{t("chip.default")}</Chip> : undefined}
                actions={<>
                  <Button square size="sm" icon="edit" aria-label={t("action.edit")} tooltip={t("action.edit")} onClick={() => { setErr(null); setDraft({ ...i }); }} />
                  {!i.isDefault && <Button square size="sm" icon="trash" aria-label={t("action.remove")} tooltip={t("action.remove")} onClick={() => remove(i)} />}
                </>} />
            ))}
          </Rows>
        )}
        {linkingAliases.length > 0 && (
          <Alert tone="warn" icon="eye-off">{t("addresses.aliasLinks", { emails: linkingAliases.map(i => i.email).join(", ") })}</Alert>
        )}
        <ButtonRow><Button icon="plus" onClick={() => { setErr(null); setDraft({ ...EMPTY_IDENTITY, email: options[0]?.value ?? "" }); }}>{t("addresses.add")}</Button></ButtonRow>
      </Section>
      <Section title={t("addresses.yours")} text={t("addresses.yoursText")}>
        {!sendAs.data ? <Loading error={sendAs.error} /> : (
          <Rows>
            {sendAs.data.addresses.filter(a => !a.hidden).map(a => <Row key={a.email} className="row-wrap" icon="mail" title={a.email} aside={<Chip>{a.kind === "mailbox" ? t("addresses.kind.mailbox") : a.kind === "alias" ? t("addresses.kind.alias") : a.kind}</Chip>} />)}
            {hiddenCount > 0 && (
              <Row icon="eye-off" title={<Link to="/settings/aliases">{ta("aliases.onAddresses")}</Link>} sub={ta("aliases.onAddressesText", { count: hiddenCount })} />
            )}
            {ownDomains.map(d => <Row key={d} icon="globe" title={`*@${d}`} sub={t("addresses.anyOnDomain")} />)}
          </Rows>
        )}
      </Section>

      <Dialog open={!!draft} onClose={() => setDraft(null)} title={draft?.id ? t("addresses.edit") : t("addresses.new")}>
        {draft && (
          <form className="stack" onSubmit={save}>
            {err && !fieldError(err, "email") ? <Alert tone="error">{errorMessage(err)}</Alert> : null}
            <Field label={t("settings.address")} hint={fieldError(err, "email") ?? (ownDomains.length ? t("addresses.orAny", { domains: `@${ownDomains.join(", @")}` }) : undefined)}>
              {ownDomains.length ? (
                <Input value={draft.email} onChange={e => setDraft({ ...draft, email: e.target.value })} list="sendas-options" />
              ) : (
                <Select value={draft.email} onChange={e => setDraft({ ...draft, email: e.target.value })} options={options} />
              )}
            </Field>
            <datalist id="sendas-options">{options.map(o => <option key={o.value} value={o.value} />)}</datalist>
            <Field label={t("settings.name")} hint={fieldError(err, "displayName")}>
              <Input value={draft.displayName} maxLength={200} onChange={e => setDraft({ ...draft, displayName: e.target.value })} />
            </Field>
            <Field label={t("addresses.replyTo")} hint={fieldError(err, "replyTo")}>
              <Input type="email" value={draft.replyTo} onChange={e => setDraft({ ...draft, replyTo: e.target.value })} />
            </Field>
            <Field label={t("home.signature")}>
              <Select value={String(draft.signatureId)} onChange={e => setDraft({ ...draft, signatureId: Number(e.target.value) })}
                options={[{ value: "0", label: t("word.none") }, ...(sigs.data ?? []).map(s => ({ value: String(s.id), label: s.name }))]} />
            </Field>
            {linksAlias(draft) && <Alert tone="warn" icon="eye-off">{t("addresses.aliasLinksDraft")}</Alert>}
            {!(draft.id && ids.data?.find(i => i.id === draft.id)?.isDefault) && (
              <Switch label={t("addresses.useDefault")} checked={draft.isDefault} onChange={e => setDraft({ ...draft, isDefault: e.target.checked })} />
            )}
            <div className="btn-row">
              <Button onClick={() => setDraft(null)}>{t("action.cancel")}</Button>
              <Button type="submit" variant="primary" loading={busy} disabled={!draft.email}>{t("action.save")}</Button>
            </div>
          </form>
        )}
      </Dialog>
    </SettingsPage>
  );
}

// ---------------------------------------------------------------- signatures

export function SignaturePage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, error, reload } = useLoad<Signature[]>("/api/settings/signatures");
  const [edit, setEdit] = useState<{ id: number; name: string; html: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!edit) return;
    setBusy(true);
    try {
      // The server sanitizes the HTML (no images) and derives the plain-text version.
      const body = { name: edit.name.trim(), html: edit.html, text: "" };
      if (edit.id) await api.put(`/api/settings/signatures/${edit.id}`, body);
      else await api.post("/api/settings/signatures", body);
      setEdit(null);
      await reload();
      toast(t("signature.saved"));
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  }
  async function remove(s: Signature) {
    if (!(await confirm({ title: t("signature.deleteTitle", { name: s.name }), body: t("signature.deleteBody"), ok: t("action.delete") }))) return;
    try { await api.delete(`/api/settings/signatures/${s.id}`); await reload(); } catch (e) { toast.error(e); }
  }

  return (
    <SettingsPage title={t("home.signature")} text={t("signature.text")}>
      {!data ? <Loading error={error} /> : (
        <Section title={t("signature.yours")} text={t("signature.yoursText")}>
          {data.length === 0 ? <p className="muted">{t("signature.empty")}</p> : (
            <Rows>
              {data.map(s => (
                <Row key={s.id} icon="pen-square" title={s.name} sub={s.text.split("\n").slice(0, 2).join(" · ") || t("signature.blank")}
                  actions={<>
                    <Button square size="sm" icon="edit" aria-label={t("action.edit")} tooltip={t("action.edit")} onClick={() => setEdit({ id: s.id, name: s.name, html: s.html || textToHtml(s.text) })} />
                    <Button square size="sm" icon="trash" aria-label={t("action.delete")} tooltip={t("action.delete")} onClick={() => remove(s)} />
                  </>} />
              ))}
            </Rows>
          )}
          <ButtonRow><Button icon="plus" onClick={() => setEdit({ id: 0, name: data.length ? "" : t("word.default"), html: "" })}>{t("signature.new")}</Button></ButtonRow>
        </Section>
      )}
      <Dialog open={!!edit} onClose={() => setEdit(null)} title={edit?.id ? t("signature.edit") : t("signature.new")}>
        {edit && (
          <form className="stack" onSubmit={save}>
            <Field label={t("settings.name")}><Input value={edit.name} maxLength={100} onChange={e => setEdit({ ...edit, name: e.target.value })} placeholder={t("signature.namePlaceholder")} /></Field>
            <Field label={t("home.signature")} hint={t("signature.noImages")}>
              <RichTextField key={edit.id} label={t("home.signature")} value={edit.html} placeholder="Maria Weber · Uplance"
                onChange={html => setEdit(e2 => (e2 ? { ...e2, html } : e2))} />
            </Field>
            <div className="btn-row">
              <Button onClick={() => setEdit(null)}>{t("action.cancel")}</Button>
              <Button type="submit" variant="primary" loading={busy} disabled={!edit.name.trim()}>{t("action.save")}</Button>
            </div>
          </form>
        )}
      </Dialog>
    </SettingsPage>
  );
}

// ---------------------------------------------------------------- vacation

/** ISO <-> the value of an <input type="date"> (local midnight). */
const toDateInput = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString("sv-SE") : "");
const fromDateInput = (v: string, endOfDay = false) => (v ? new Date(`${v}T${endOfDay ? "23:59:59" : "00:00:00"}`).toISOString() : null);

export function VacationPage() {
  const t = useT();
  const toast = useToast();
  const { data, error } = useLoad<Vacation>("/api/settings/vacation");
  const [v, setV] = useState<Vacation | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => { if (data) setV(data); }, [data]);

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!v) return;
    setBusy(true);
    setErr(null);
    try {
      setV(await api.put<Vacation>("/api/settings/vacation", { ...v, bodyHtml: "" }));
      toast(v.enabled ? t("vacation.on") : t("toast.saved"));
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  }

  if (!v) return <SettingsPage title={t("home.vacation")}><Loading error={error} /></SettingsPage>;
  return (
    <SettingsPage title={t("home.vacation")} text={t("vacation.text")}>
      <form onSubmit={save}>
        <Section title={t("vacation.section")} text={t("vacation.sectionText")}>
          {err && !fieldError(err, "bodyText") && !fieldError(err, "endsAt") ? <Alert tone="error">{errorMessage(err)}</Alert> : null}
          <Switch label={t("vacation.switch")} description={v.enabled ? t("word.on") : t("word.off")} checked={v.enabled} onChange={e => setV({ ...v, enabled: e.target.checked })} />
          <div className="two">
            <Field label={t("vacation.firstDay")}><Input type="date" value={toDateInput(v.startsAt)} onChange={e => setV({ ...v, startsAt: fromDateInput(e.target.value) })} /></Field>
            <Field label={t("vacation.lastDay")} hint={fieldError(err, "endsAt")}><Input type="date" value={toDateInput(v.endsAt)} onChange={e => setV({ ...v, endsAt: fromDateInput(e.target.value, true) })} /></Field>
          </div>
          <Field label={t("vacation.subject")} hint={fieldError(err, "subject")}><Input value={v.subject} maxLength={500} onChange={e => setV({ ...v, subject: e.target.value })} placeholder={t("vacation.subjectPlaceholder")} /></Field>
          <Field label={t("vacation.message")} hint={fieldError(err, "bodyText")}>
            <Textarea rows={7} value={v.bodyText} onChange={e => setV({ ...v, bodyText: e.target.value })} placeholder={t("vacation.messagePlaceholder")} />
          </Field>
          <Field label={t("vacation.interval")} hint={fieldError(err, "intervalDays")}>
            <Select value={String(v.intervalDays)} onChange={e => setV({ ...v, intervalDays: Number(e.target.value) })} className="max-xs"
              options={[1, 3, 7, 14, 30].map(d => ({ value: String(d), label: t("vacation.days", { count: d }) }))} />
          </Field>
          <ButtonRow end><Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button></ButtonRow>
        </Section>
      </form>
    </SettingsPage>
  );
}

// ---------------------------------------------------------------- forwarding

export function ForwardingPage() {
  const t = useT();
  const toast = useToast();
  const { data, setData, error } = useLoad<Forwarding>("/api/settings/forwarding");
  const [adding, setAdding] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);

  async function put(next: { enabled: boolean; keepCopy: boolean; targets: string[] }, msg?: string) {
    setBusy(true);
    setErr(null);
    try {
      setData(await api.put<Forwarding>("/api/settings/forwarding", next));
      if (msg) toast(msg);
      return true;
    } catch (e) {
      setErr(fieldError(e, "targets") ?? errorMessage(e));
      return false;
    } finally {
      setBusy(false);
    }
  }
  if (!data) return <SettingsPage title={t("home.forwarding")}><Loading error={error} /></SettingsPage>;
  const targets = data.targets.map(x => x.address);
  const verified = data.targets.filter(x => x.verified).length;

  // A new address is confirmed with the password (and the second factor): see ConfirmForwardDialog.
  function add(e: FormEvent) {
    e.preventDefault();
    if (adding.trim()) setConfirming(adding.trim());
  }
  async function resend(address: string) {
    try { await api.post("/api/settings/forwarding/resend", { address }); toast(t("forwarding.resent")); } catch (e) { toast.error(e); }
  }

  return (
    <SettingsPage title={t("home.forwarding")} text={t("forwarding.text")}>
      <Section title={t("forwarding.section")} text={t("forwarding.sectionText")}>
        {err && <Alert tone="error">{err}</Alert>}
        <Switch label={t("forwarding.switch")} description={verified ? t("forwarding.toConfirmed", { count: verified }) : t("forwarding.addFirst")}
          checked={data.enabled} disabled={busy} onChange={e => put({ ...data, targets, enabled: e.target.checked })} />
        <Switch label={t("forwarding.keepCopy")} description={t("forwarding.keepCopyText")}
          checked={data.keepCopy} disabled={busy} onChange={e => put({ ...data, targets, keepCopy: e.target.checked })} />
      </Section>
      <Section title={t("forwarding.addresses")} text={t("forwarding.upTo")}>
        {data.targets.length > 0 && (
          <Rows>
            {data.targets.map(tg => (
              <Row key={tg.address} icon="forward" title={tg.address}
                sub={tg.verified ? t("forwarding.accepted") : t("forwarding.waiting")}
                aside={tg.verified ? <Chip>{t("chip.confirmed")}</Chip> : <Chip>{t("chip.pending")}</Chip>}
                actions={<>
                  {!tg.verified && <Button square size="sm" icon="refresh" aria-label={t("forwarding.resend")} tooltip={t("forwarding.resend")} onClick={() => resend(tg.address)} />}
                  <Button square size="sm" icon="trash" aria-label={t("action.remove")} tooltip={t("action.remove")} onClick={() => put({ ...data, targets: targets.filter(x => x !== tg.address) }, t("forwarding.removed"))} />
                </>} />
            ))}
          </Rows>
        )}
        <form className="inline-form" onSubmit={add}>
          <Input type="email" value={adding} onChange={e => setAdding(e.target.value)} placeholder="name@example.com" aria-label={t("forwarding.to")} />
          <Button type="submit" icon="plus" loading={busy} disabled={!adding.trim() || targets.length >= 10}>{t("action.add")}</Button>
        </form>
      </Section>
      {confirming && (
        <ConfirmForwardDialog address={confirming} next={{ enabled: data.enabled, keepCopy: data.keepCopy, targets: [...targets, confirming] }}
          onClose={() => setConfirming(null)}
          onDone={f => { setData(f); setConfirming(null); setAdding(""); setErr(null); toast(t("forwarding.linkSent")); }} />
      )}
    </SettingsPage>
  );
}

/**
 * Adding a forwarding address asks for the password and, while two-factor
 * authentication is on, a second factor: a stolen session alone must not
 * redirect the mail. Removing one needs neither.
 */
function ConfirmForwardDialog({ address, next, onClose, onDone }: {
  address: string; next: { enabled: boolean; keepCopy: boolean; targets: string[] };
  onClose: () => void; onDone: (f: Forwarding) => void;
}) {
  const t = useT();
  const tf = use2faT();
  const user = useUser();
  const { data: status, error: loadError } = useLoad<TwoFactor>("/api/account/2fa");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState<"code" | "passkey" | null>(null);
  const [err, setErr] = useState<unknown>(null);

  async function save(proof: Record<string, unknown>) {
    onDone(await api.put<Forwarding>("/api/settings/forwarding", { ...next, ...(await passwordProof(password)), ...proof }));
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy("code");
    setErr(null);
    try { await save(code.trim() ? { code: code.trim() } : {}); } catch (e2) { setErr(e2); setBusy(null); }
  }
  async function withPasskey() {
    if (busy) return;
    setBusy("passkey");
    setErr(null);
    try {
      const begun = await api.post<{ token: string; publicKey: Record<string, unknown> }>("/api/account/2fa/reauth/passkey", {});
      const credential = await getPasskey(begun.publicKey);
      await save({ passkeyToken: begun.token, credential });
    } catch (e2) {
      setErr(e2 instanceof DOMException ? (passkeyProblem(e2) ? new Error(passkeyProblem(e2)!) : null) : e2);
      setBusy(null);
    }
  }

  const enabled = !!status?.enabled;
  const hasCodes = !!status && (status.totp || status.recoveryCodesLeft > 0);
  const canPasskey = enabled && passkeysSupported() && !!status?.passkeys.some(p => p.usableHere);
  const general = err && !fieldError(err, "password") && !fieldError(err, "code")
    ? (isApiError(err, "rate_limited") ? tf("tfa.tooManyTries") : fieldError(err, "targets") ?? errorMessage(err)) : null;
  return (
    <Dialog open onClose={onClose} title={t("forwarding.confirmTitle")}>
      <p>{t("forwarding.confirmText", { address })}</p>
      {!status ? <Loading error={loadError} /> : (
        <form className="stack" onSubmit={submit}>
          {general && <Alert tone="error">{general}</Alert>}
          <input type="text" name="username" autoComplete="username" value={user.email} readOnly hidden />
          <Field label={t("settings.yourPassword")} hint={fieldError(err, "password")}>
            <PasswordInput autoComplete="current-password" required autoFocus value={password} onChange={e => setPassword(e.target.value)} />
          </Field>
          {enabled && hasCodes && (
            <Field label={status.totp ? tf("tfa.appCode") : tf("tfa.recoveryCode")}
              hint={fieldError(err, "code") ?? (status.totp ? tf("tfa.orRecoveryCode") : undefined)}>
              <Input code autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} maxLength={24} value={code} onChange={e => setCode(e.target.value)} />
            </Field>
          )}
          {enabled && !hasCodes && fieldError(err, "code") && <Alert tone="error">{fieldError(err, "code")}</Alert>}
          {enabled && !hasCodes && !canPasskey && (
            <Alert tone="warn">{tf("tfa.needsPasskey", { hosts: [...new Set(status.passkeys.map(p => p.host))].join(", ") })}</Alert>
          )}
          <div className="btn-row">
            <Button onClick={onClose}>{t("action.cancel")}</Button>
            {(!enabled || hasCodes) && (
              <Button type="submit" variant="primary" loading={busy === "code"} disabled={!password || (enabled && !code.trim()) || busy === "passkey"}>{t("action.add")}</Button>
            )}
            {canPasskey && (
              <Button icon="key" variant={hasCodes ? undefined : "primary"} loading={busy === "passkey"} disabled={!password || busy === "code"} onClick={() => void withPasskey()}>
                {hasCodes ? tf("tfa.passkeyInstead") : tf("tfa.withPasskey", { action: t("action.add") })}
              </Button>
            )}
          </div>
        </form>
      )}
    </Dialog>
  );
}

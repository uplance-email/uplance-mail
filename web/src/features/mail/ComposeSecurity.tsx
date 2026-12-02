// The lock state of the compose window (docs/E2EE.md, stage C): whether
// every recipient has a key (end-to-end), some do (the user must choose:
// password, normal send, or remove them; never a silent downgrade), or
// none do (normal send, or protect with a password). From a hide-my-email
// alias the end-to-end part is encrypted but not signed, and says so. A
// reply to mail that reached an alias, sent from another address, is
// warned about (fromIdentity.ts revealsAlias), and so is a reply to mail on
// an alias that is no longer active (fromIdentity.ts lostAlias).

import { Button, Icon, PasswordInput, Spinner } from "@/components/ui";
import { passwordStrength } from "@/crypto/pgpmime";
import { formatFingerprint, type KeyLookup } from "./keylookup";
import { useT } from "./i18nE2ee";
import { useConfirmKey } from "./KeyConfirm";
import type { Address } from "./types";
import { addressName } from "./util";

export type KeyState = "loading" | "error" | KeyLookup;
/** How recipients without a key get the message: null = not chosen yet. */
export type MissingChoice = null | "password" | "plain";
export type SecureForm = { password: string; again: string; hint: string; days: number };

export const EXPIRY_DAYS = [1, 3, 7, 14, 28];

export const hasKey = (s: KeyState | undefined): s is KeyLookup => !!s && typeof s === "object" && s.found && s.usable && !!s.publicKey;

/** The state of a set of recipients. */
export function securityOf(recipients: Address[], states: Map<string, KeyState>) {
  const st = (a: Address) => states.get(a.email.toLowerCase());
  const loading = recipients.some(a => st(a) === undefined || st(a) === "loading");
  const keyed = recipients.filter(a => hasKey(st(a)));
  const missing = recipients.filter(a => !hasKey(st(a)));
  return { loading, keyed, missing, all: recipients.length > 0 && missing.length === 0 && !loading };
}

/** Problems of the password form, or null when it can be used. */
export function secureFormError(f: SecureForm): "weak" | "mismatch" | null {
  if (!passwordStrength(f.password).ok) return "weak";
  if (f.password !== f.again) return "mismatch";
  return null;
}

export function ComposeSecurity({ recipients, states, alias, revealsAlias, lostAlias, noFrom, choice, onChoice, onRemoveMissing, form, onForm, onKeyConfirmed }: {
  recipients: Address[];
  /** The user confirmed the key of this address (lowercase): look it up again. */
  onKeyConfirmed: (email: string) => void;
  /** From a hide-my-email alias: end-to-end mail is encrypted but not signed (e2ee.ts). */
  alias: boolean;
  /** A reply to mail that reached an alias, from an address that is not one: it names the account. */
  revealsAlias?: boolean;
  /** The message reached (or, own Sent mail, went out from) an alias that is disabled or deleted: no identity any more. */
  lostAlias?: "disabled" | "deleted";
  /** No From chosen yet: a lost alias never preselects one (fromIdentity.ts defaultFrom). */
  noFrom?: boolean;
  states: Map<string, KeyState>;
  choice: MissingChoice;
  onChoice: (c: MissingChoice) => void;
  onRemoveMissing: () => void;
  form: SecureForm;
  onForm: (f: SecureForm) => void;
}) {
  const t = useT();
  const reveal = lostAlias ? (
    <div className="mc-e2e is-mixed is-pinwarn mc-aliasreveal" role="alert">
      <div className="mc-e2e-row">
        <Icon name="alert" />
        <span><b>{t("e2e.aliasGone")}</b><small>{t("e2e.aliasGoneText")}{noFrom && <> {t("e2e.aliasGoneChoose")}</>}</small></span>
      </div>
      {lostAlias === "disabled" && (
        <div className="mc-e2e-choices">
          {/* A new tab: the compose window and its text stay here. */}
          <a href="/settings/aliases" target="_blank" rel="noopener"><Icon name="eye-off" />{t("e2e.aliasReactivate")}</a>
        </div>
      )}
    </div>
  ) : revealsAlias && (
    <div className="mc-e2e is-mixed is-pinwarn mc-aliasreveal" role="alert">
      <div className="mc-e2e-row">
        <Icon name="alert" />
        <span><b>{t("e2e.aliasReveal")}</b><small>{t("e2e.aliasRevealText")}</small></span>
      </div>
    </div>
  );
  if (!recipients.length) return reveal || null;
  const s = securityOf(recipients, states);
  if (s.loading) {
    return <>{reveal}<div className="mc-e2e" role="status"><Spinner /><span>{t("e2e.looking")}</span></div></>;
  }
  const warning = (
    <>
      {reveal}
      <PinnedMismatch recipients={s.keyed} states={states} />
      <RefusedKeys recipients={s.missing} states={states} />
      <PinProblems recipients={s.missing} states={states} onConfirmed={onKeyConfirmed} />
      <UnconfirmedKeys recipients={s.keyed} states={states} onConfirmed={onKeyConfirmed} />
    </>
  );
  if (s.all) {
    return (
      <>
        {warning}
        <div className="mc-e2e is-locked" role="status">
          <Icon name="lock" />
          <span><b>{t("e2e.locked")}</b><small>{alias ? t("e2e.lockedAlias") : t("e2e.lockedText")}</small></span>
        </div>
      </>
    );
  }
  const names = s.missing.map(a => addressName(a) || a.email).join(", ");
  const mixed = s.keyed.length > 0;
  return (
    <>
    {warning}
    <div className={"mc-e2e " + (mixed ? "is-mixed" : "is-plain")}>
      <div className="mc-e2e-row" role="status">
        <Icon name={mixed ? "alert" : "eye"} />
        {mixed
          ? <span><b>{t("e2e.missing", { count: s.missing.length, names })}</b><small>{t("e2e.choose")}{alias && choice === "password" && <> {t("e2e.lockedAlias")}</>}</small></span>
          : <span><b>{t("e2e.notEncrypted")}</b><small>{t("e2e.notEncryptedText")}</small></span>}
      </div>
      <div className="mc-e2e-choices" role="group" aria-label={t("e2e.choice")}>
        {mixed ? (
          <>
            <button type="button" aria-pressed={choice === "password"} onClick={() => onChoice("password")}><Icon name="key" />{t("e2e.password")}</button>
            <button type="button" aria-pressed={choice === "plain"} onClick={() => onChoice("plain")} title={t("e2e.plainText")}><Icon name="send" />{t("e2e.plain")}</button>
            <button type="button" onClick={onRemoveMissing}><Icon name="x" />{t("e2e.remove")}</button>
          </>
        ) : (
          <button type="button" aria-pressed={choice === "password"} onClick={() => onChoice(choice === "password" ? null : "password")}>
            <Icon name="key" />{choice === "password" ? t("e2e.protectOff") : t("e2e.protect")}
          </button>
        )}
      </div>
      {choice === "password" && <PasswordForm form={form} onForm={onForm} count={s.missing.length} />}
    </div>
    </>
  );
}

/**
 * A warning when the key used for a recipient is not the one the user
 * pinned for the address, or another source offers a different one
 * (keylookup: mismatch).
 */
function PinnedMismatch({ recipients, states }: { recipients: Address[]; states: Map<string, KeyState> }) {
  const t = useT();
  const hits = recipients.flatMap(a => {
    const st = states.get(a.email.toLowerCase());
    return hasKey(st) && st.mismatch ? [{ a, expired: st.mismatch.source === "contact" }] : [];
  });
  if (!hits.length) return null;
  const names = hits.map(h => addressName(h.a) || h.a.email).join(", ");
  return (
    <div className="mc-e2e is-mixed is-pinwarn" role="alert">
      <div className="mc-e2e-row">
        <Icon name="alert" />
        <span><b>{t("e2e.mismatch", { count: hits.length, names })}</b><small>{hits.some(h => h.expired) ? t("e2e.mismatchExpired") : t("e2e.mismatchText")}</small></span>
      </div>
    </div>
  );
}

/** Recipients whose key the browser refused (not for their address, keylookup.ts checkLookup). */
function RefusedKeys({ recipients, states }: { recipients: Address[]; states: Map<string, KeyState> }) {
  const t = useT();
  const hits = recipients.filter(a => {
    const st = states.get(a.email.toLowerCase());
    return !!st && typeof st === "object" && st.refused;
  });
  if (!hits.length) return null;
  const names = hits.map(a => addressName(a) || a.email).join(", ");
  return (
    <div className="mc-e2e is-mixed is-pinwarn" role="alert">
      <div className="mc-e2e-row">
        <Icon name="alert-octagon" />
        <span><b>{t("e2e.refused", { count: hits.length, names })}</b><small>{t("e2e.refusedText")}</small></span>
      </div>
    </div>
  );
}

/**
 * Recipients whose confirmed key cannot be used (keylookup.ts pinProblem):
 * nothing is encrypted to them until the user compares and confirms the key
 * offered now (shown with its fingerprint).
 */
function PinProblems({ recipients, states, onConfirmed }: { recipients: Address[]; states: Map<string, KeyState>; onConfirmed: (email: string) => void }) {
  const t = useT();
  const confirmKey = useConfirmKey();
  const hits = recipients.flatMap(a => {
    const st = states.get(a.email.toLowerCase());
    return st && typeof st === "object" && st.pinProblem ? [{ a, st }] : [];
  });
  if (!hits.length) return null;
  const changed = hits.filter(h => h.st.pinProblem === "changed");
  const unusable = hits.filter(h => h.st.pinProblem === "unusable");
  const names = (l: typeof hits) => l.map(h => addressName(h.a) || h.a.email).join(", ");
  return (
    <div className="mc-e2e is-mixed is-pinwarn" role="alert">
      {changed.length > 0 && (
        <div className="mc-e2e-row">
          <Icon name="alert-octagon" />
          <span><b>{t("e2e.pinChanged", { count: changed.length, names: names(changed) })}</b><small>{t("e2e.pinChangedText")}</small></span>
        </div>
      )}
      {unusable.length > 0 && (
        <div className="mc-e2e-row">
          <Icon name="alert-octagon" />
          <span><b>{t("e2e.pinUnusable", { count: unusable.length, names: names(unusable) })}</b><small>{t("e2e.pinUnusableText")}</small></span>
        </div>
      )}
      <ul className="mc-e2e-fps">
        {hits.filter(h => h.st.offered).map(({ a, st }) => (
          <li key={a.email}>
            <span>{a.email}</span>
            <code className="mc-fp">{formatFingerprint(st.offered!.fingerprint)}</code>
            <Button size="sm" icon="key" onClick={() => void confirmKey(a.email, st.offered!.publicKey, st.offered!.fingerprint, true).then(ok => ok && onConfirmed(a.email.toLowerCase()))}>
              {t("badge.confirm")}
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * Recipients whose key only the server vouches for (first contact): their
 * fingerprints, and a way to confirm each one (KeyConfirm.tsx).
 */
function UnconfirmedKeys({ recipients, states, onConfirmed }: { recipients: Address[]; states: Map<string, KeyState>; onConfirmed: (email: string) => void }) {
  const t = useT();
  const confirmKey = useConfirmKey();
  const hits = recipients.flatMap(a => {
    const st = states.get(a.email.toLowerCase());
    return hasKey(st) && st.trust === "unconfirmed" && st.fingerprint ? [{ a, st }] : [];
  });
  if (!hits.length) return null;
  const names = hits.map(h => addressName(h.a) || h.a.email).join(", ");
  return (
    <div className="mc-e2e" role="status">
      <div className="mc-e2e-row">
        <Icon name="shield" />
        <span><b>{t("e2e.unconfirmed", { count: hits.length, names })}</b><small>{t("e2e.unconfirmedText")}</small></span>
      </div>
      <ul className="mc-e2e-fps">
        {hits.map(({ a, st }) => (
          <li key={a.email}>
            <span>{a.email}</span>
            <code className="mc-fp">{formatFingerprint(st.fingerprint ?? "")}</code>
            <Button size="sm" icon="key" onClick={() => void confirmKey(a.email, st.publicKey!, st.fingerprint!).then(ok => ok && onConfirmed(a.email.toLowerCase()))}>
              {t("badge.confirm")}
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}

function PasswordForm({ form, onForm, count }: { form: SecureForm; onForm: (f: SecureForm) => void; count: number }) {
  const t = useT();
  const strength = passwordStrength(form.password);
  const mismatch = form.again !== "" && form.again !== form.password;
  return (
    <div className="mc-e2e-form">
      <p className="mc-e2e-for">{t("e2e.pwFor", { count })}</p>
      <label className="mc-e2e-field">
        <span>{t("e2e.pw")}</span>
        <PasswordInput autoComplete="new-password" value={form.password} onChange={e => onForm({ ...form, password: e.target.value })} />
        {form.password && <small className={strength.ok ? "is-ok" : "is-bad"}>{strength.ok ? t("e2e.pwStrong") : t("e2e.pwWeak")}</small>}
      </label>
      <label className="mc-e2e-field">
        <span>{t("e2e.pwAgain")}</span>
        <PasswordInput autoComplete="new-password" value={form.again} onChange={e => onForm({ ...form, again: e.target.value })} />
        {mismatch && <small className="is-bad">{t("e2e.pwMismatch")}</small>}
      </label>
      <label className="mc-e2e-field">
        <span>{t("e2e.pwHint")}</span>
        <input className="input" maxLength={200} value={form.hint} onChange={e => onForm({ ...form, hint: e.target.value })} />
        <small>{t("e2e.pwHintText")}</small>
      </label>
      <label className="mc-e2e-field">
        <span>{t("e2e.expires")}</span>
        <select className="input" value={form.days} onChange={e => onForm({ ...form, days: Number(e.target.value) })}>
          {EXPIRY_DAYS.map(d => <option key={d} value={d}>{t("e2e.days", { count: d })}</option>)}
        </select>
      </label>
      <p className="mc-e2e-note"><Icon name="alert" />{t("e2e.pwShare")}</p>
    </div>
  );
}

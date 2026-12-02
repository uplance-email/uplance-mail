// The reader's end-to-end state (docs/E2EE.md, stage C): encrypted (lock),
// signature verified for the sender shown (green, only for the whole
// message and only by a key this browser vouches for: the user's own or a
// pin the user signed; with "subject not signed" beside it when the
// signature does not cover the Subject and Date shown), signed by a key only
// the server offered (first contact: the fingerprint and a way to confirm
// it), only partly protected and not verified
// (neutral), a sender that
// differs inside the message, bad and made with a revoked key (red); and the
// sender's view of a password-protected message they sent (revoke).

import { useEffect, useState } from "react";
import { isApiError } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Button, Icon, Spinner } from "@/components/ui";
import { verifiedUnconfirmed, verifiedWhole, type Security } from "@/crypto/pgpmime";
import { secureApi, type SecureStatus } from "./e2ee";
import { useT } from "./i18nE2ee";
import { useConfirmKey } from "./KeyConfirm";
import { formatFingerprint, signerKeys } from "./keylookup";
import { longDate } from "./util";

/** headersSigned: false when the signature does not cover the Subject and Date shown (no protected headers). */
export function SecurityBadges({ security: given, headersSigned }: { security?: Security; headersSigned?: boolean }) {
  const t = useT();
  const confirmKey = useConfirmKey();
  // Confirmed here (the user just signed the pin): green from now on.
  const [confirmedFP, setConfirmedFP] = useState("");
  const security = given && confirmedFP && given.signer === confirmedFP ? { ...given, signerTrust: "confirmed" as const } : given;
  if (!security) return null;
  const sig = security.signature;
  const who = security.signerAddress ?? "";
  // Green only for the whole message as shown, signed for the sender shown,
  // by a key this browser vouches for (pre-audit M1).
  const whole = verifiedWhole(security);
  const firstContact = verifiedUnconfirmed(security);
  const bareHeaders = whole && headersSigned === false;
  const check = async () => {
    const fp = security.signer ?? "";
    const key = (await signerKeys(who).catch(() => [])).find(k => k.getFingerprint().toUpperCase() === fp.toUpperCase());
    if (!key) return;
    if (await confirmKey(who, key.armor(), fp)) setConfirmedFP(fp);
  };
  return (
    <div className="mc-badges" role="group">
      {security.encrypted && (
        <span className="mc-badge is-lock" title={t("badge.encryptedTip")}><Icon name="lock" />{t("badge.encrypted")}</span>
      )}
      {whole && (
        <span className="mc-badge is-ok" title={t("badge.verifiedTip", { address: who, fingerprint: formatFingerprint(security.signer ?? "") }) + (bareHeaders ? " " + t("badge.headersUnsignedTip") : "")}>
          <Icon name="circle-check" />{who ? t("badge.verifiedBy", { address: who }) : t("badge.verified")}
        </span>
      )}
      {firstContact && (
        <>
          <span className="mc-badge">
            <Icon name="shield" />{t("badge.unconfirmed")}
          </span>
          <Button size="sm" icon="key" onClick={() => void check()}>{t("badge.confirm")}</Button>
          <p className="mc-badge-note">{t("badge.unconfirmedTip", { address: who, fingerprint: formatFingerprint(security.signer ?? "") })}</p>
        </>
      )}
      {bareHeaders && <span className="mc-badge" title={t("badge.headersUnsignedTip")}><Icon name="alert" />{t("badge.headersUnsigned")}</span>}
      {security.partial && <span className="mc-badge" title={t("badge.partialTip")}><Icon name="shield" />{t("badge.partial")}</span>}
      {sig === "unverified" && !security.fromMismatch && <span className="mc-badge" title={t("badge.unverifiedTip")}><Icon name="shield" />{t("badge.unverified")}</span>}
      {security.fromMismatch !== undefined && (
        <span className="mc-badge is-bad" role="alert" title={t("badge.mismatchTip", { address: security.fromMismatch })}><Icon name="alert-octagon" />{t("badge.mismatch")}</span>
      )}
      {security.fromMismatch !== undefined && <p className="mc-badge-text">{t("badge.mismatchTip", { address: security.fromMismatch })}</p>}
      {sig === "bad" && (security.signerRevoked
        ? <span className="mc-badge is-bad" role="alert" title={t("badge.revokedTip")}><Icon name="alert-octagon" />{t("badge.revoked")}</span>
        : <span className="mc-badge is-bad" role="alert" title={t("badge.badTip")}><Icon name="alert-octagon" />{t("badge.bad")}</span>)}
      {sig === "bad" && <p className="mc-badge-text">{t(security.signerRevoked ? "badge.revokedTip" : "badge.badTip")}</p>}
    </div>
  );
}

/** A reply through a password link: the sender the server recorded, and a different From inside as not verified. */
export function SecureReplyNotice({ reply }: { reply: { via: string; claimed?: string } }) {
  const t = useT();
  return (
    <div className="mc-badges" role="group">
      <span className="mc-badge"><Icon name="key" />{t("secureReply.via", { address: reply.via })}</span>
      {reply.claimed && (
        <span className="mc-badge is-bad" role="alert"><Icon name="alert-octagon" />{t("secureReply.claimed", { address: reply.claimed })}</span>
      )}
    </div>
  );
}

/** The links of a password-protected message the user sent, and revoke. */
export function SecureStatusPanel({ id }: { id: string }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [status, setStatus] = useState<SecureStatus | "gone" | "error" | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const ctl = new AbortController();
    secureApi.status(id, ctl.signal).then(setStatus, e => {
      if (!ctl.signal.aborted) setStatus(isApiError(e) && e.status === 404 ? "gone" : "error");
    });
    return () => ctl.abort();
  }, [id]);
  if (status === "error") return null;
  if (status === null) return <div className="mc-secure"><Spinner /></div>;
  if (status === "gone") return <div className="mc-secure"><Icon name="key" /><span>{t("secure.gone")}</span></div>;

  const revoke = async () => {
    if (!(await confirm({ title: t("secure.revoke"), body: t("secure.revokeConfirm"), ok: t("secure.revoke") }))) return;
    setBusy(true);
    try {
      await secureApi.revoke(id);
      setStatus("gone");
      toast(t("secure.revoked"));
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="mc-secure">
      <div className="mc-secure-head">
        <Icon name="key" />
        <b>{t("secure.title")}</b>
        <small>{t("secure.expires", { date: longDate(status.expiresAt) })}</small>
      </div>
      <ul>
        {status.links.map(l => (
          <li key={l.recipient}>
            <span className="mc-secure-who">{l.recipient}</span>
            <small>
              {l.burned ? t("secure.burned")
                : l.repliedAt ? t("secure.replied", { date: longDate(l.repliedAt) })
                  : l.openedAt ? t("secure.opened", { date: longDate(l.openedAt) })
                    : t("secure.notOpened")}
            </small>
          </li>
        ))}
      </ul>
      <Button size="sm" variant="danger" icon="x" loading={busy} onClick={() => void revoke()}>{t("secure.revoke")}</Button>
    </div>
  );
}

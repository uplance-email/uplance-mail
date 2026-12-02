// After a password reset by someone else (docs/E2EE.md, "Reset by someone
// else"): whoever set the password knows it and could sign in as the user
// until the user changes it. At every sign-in until the user answers, this
// page shows when it happened and everything made or changed for the
// account since (app passwords, recovery keys, signed-in browsers, passkeys,
// the recovery email, forwarding, filters that forward, the authenticator
// app), with "Revoke all" (GET/POST /api/keys/reset-notice). An
// authenticator app removed that way (or at the user's own password change)
// is announced once, so the user sets it up again.

import { useEffect, useState, type ReactNode } from "react";
import { api, useSession } from "@/api";
import { useToast } from "@/components/providers";
import { AuthCard, AuthLayout } from "@/components/shell";
import { Alert, Button, ButtonLink } from "@/components/ui";
import { BRAND } from "@/lib/brand";
import { useT } from "./i18n";
import "./keys.css";

type Item = { name: string; createdAt: string; current?: boolean; pending?: boolean };
type Notice = {
  at: string; initial?: boolean; appPasswords: Item[]; recoveryKeys: Item[]; sessions: Item[]; passkeys: Item[];
  recoveryEmail: Item[]; forwarding: Item[]; filters: Item[]; twoFactor: Item[];
};
type Answer = { notice: Notice | null; totpRemoved?: boolean };

/** "Chrome on Windows" from a user agent, roughly. */
function agent(ua: string, fallback: string): string {
  if (!ua) return fallback;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : fallback;
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} · ${os}` : browser;
}

/** Shows the notice, when there is one, before anything else. Rendered once around the routes (App.tsx). */
export function ResetNoticeGate({ children }: { children: ReactNode }) {
  const session = useSession();
  // Not while the password set by the administrator must still be replaced
  // (the server refuses the notice then, PasswordChangeGate shows the
  // change): right after the change it comes, with what the cleanup removed.
  const userId = session.status === "authenticated" && !session.user.passwordChangeRequired ? session.user.id : null;
  const [notice, setNotice] = useState<{ userId: number; notice: Notice | null; totp: boolean } | null>(null);
  const [revoked, setRevoked] = useState(false);

  useEffect(() => {
    setNotice(null);
    setRevoked(false);
    if (userId === null) return;
    let live = true;
    api.get<Answer>("/api/keys/reset-notice")
      .then(r => { if (live) setNotice({ userId, notice: r.notice, totp: !!r.totpRemoved }); })
      .catch(() => undefined); // shown at the next sign-in instead
    return () => { live = false; };
  }, [userId]);

  if (userId === null || !notice || notice.userId !== userId || (!notice.notice && !revoked && !notice.totp)) return <>{children}</>;
  const close = () => { setRevoked(false); setNotice({ userId, notice: null, totp: false }); };
  // The request to set up the app again is answered once it has led there.
  const seen = () => { void api.post("/api/keys/reset-notice", { totpSeen: true }).catch(() => undefined); close(); };
  return (
    <ResetNoticePage notice={notice.notice} revoked={revoked} totp={notice.totp}
      onAnswered={(revoke, totp) => {
        setRevoked(revoke);
        setNotice({ userId, notice: null, totp });
        // The authenticator app went: a team role may wait for two-factor sign-in now.
        if (totp) void session.refresh().catch(() => undefined);
      }}
      onDone={close} onSeen={seen} />
  );
}

function ResetNoticePage({ notice, revoked, totp, onAnswered, onDone, onSeen }: {
  notice: Notice | null; revoked: boolean; totp: boolean; onAnswered: (revoked: boolean, totp: boolean) => void; onDone: () => void; onSeen: () => void;
}) {
  const t = useT();
  // Why this sign-in made no account key (the address confirmation was
  // cancelled, ...): said here, the first screen after it (keyFailure.ts).
  const { keyProblem } = useSession();
  const problem = keyProblem && <Alert tone="warn" icon="key">{keyProblem}</Alert>;
  const toast = useToast();
  const [busy, setBusy] = useState<"revoke" | "ok" | null>(null);

  async function answer(revoke: boolean) {
    setBusy(revoke ? "revoke" : "ok");
    try {
      const r = await api.post<{ totpRemoved?: boolean } | undefined>("/api/keys/reset-notice", { revoke });
      if (revoke || r?.totpRemoved) onAnswered(revoke, !!r?.totpRemoved);
      else onDone();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  }

  if (!revoked && !notice) {
    // Only the authenticator app to set up again (removed at a password
    // change, or the notice was answered with "Got it" meanwhile).
    return (
      <AuthLayout>
        <title>{`${t("rn.totpTitle")} · ${BRAND}`}</title>
        <AuthCard title={t("rn.totpTitle")}>
          <div className="stack rn">
            {problem}
            <Alert tone="warn" icon="lock">{t("rn.totpRemoved")}</Alert>
            <div className="rn-actions">
              <ButtonLink to="/settings/security" variant="primary" block onClick={onSeen}>{t("rn.totpSetUp")}</ButtonLink>
              <Button block onClick={onDone}>{t("rn.later")}</Button>
            </div>
          </div>
        </AuthCard>
      </AuthLayout>
    );
  }

  const title = t(notice?.initial ? "rn.titleInitial" : "rn.title");
  if (revoked || !notice) {
    return (
      <AuthLayout>
        <title>{`${title} · ${BRAND}`}</title>
        <AuthCard title={title}>
          <div className="stack rn">
            {problem}
            <Alert tone="info">{t("rn.revoked")}</Alert>
            {totp && <Alert tone="warn" icon="lock">{t("rn.totpRemoved")}</Alert>}
            <div className="rn-actions">
              <ButtonLink to="/settings/security" variant="primary" block onClick={totp ? onSeen : onDone}>{t("rn.changePassword")}</ButtonLink>
              <Button block onClick={onDone}>{t("rn.later")}</Button>
            </div>
          </div>
        </AuthCard>
      </AuthLayout>
    );
  }

  const date = (iso: string) => t.date(iso, "dateTime");
  const address = (i: Item) => ({ label: i.pending ? `${i.name} (${t("rn.pending")})` : i.name, at: i.createdAt });
  const groups: { title: string; items: { label: string; at: string; current?: boolean }[] }[] = [
    { title: t("rn.appPasswords"), items: notice.appPasswords.map(i => ({ label: i.name, at: i.createdAt })) },
    { title: t("rn.recoveryKeys"), items: notice.recoveryKeys.map(i => ({ label: t("rn.recoveryKey", { gen: i.name }), at: i.createdAt })) },
    { title: t("rn.sessions"), items: notice.sessions.map(i => ({ label: agent(i.name, t("rn.browser")), at: i.createdAt, current: i.current })) },
    { title: t("rn.passkeys"), items: notice.passkeys.map(i => ({ label: i.name, at: i.createdAt })) },
    { title: t("rn.recoveryEmail"), items: (notice.recoveryEmail ?? []).map(address) },
    { title: t("rn.forwarding"), items: (notice.forwarding ?? []).map(address) },
    { title: t("rn.filters"), items: (notice.filters ?? []).map(i => ({ label: i.name || "—", at: i.createdAt })) },
    { title: t("rn.twoFactor"), items: (notice.twoFactor ?? []).map(i => ({ label: t("rn.totp"), at: i.createdAt })) },
  ].filter(g => g.items.length > 0);

  return (
    <AuthLayout>
      <title>{`${title} · ${BRAND}`}</title>
      <AuthCard title={title} text={t(notice.initial ? "rn.textInitial" : "rn.text", { date: date(notice.at) })}>
        <div className="stack rn">
          {problem}
          <Alert tone="warn" icon="lock">{t("rn.why")}</Alert>
          {groups.length === 0 ? <p className="rn-none">{t("rn.nothing")}</p> : groups.map(g => (
            <section key={g.title} className="rn-group">
              <h2>{g.title}</h2>
              <ul>
                {g.items.map((it, i) => (
                  <li key={i}>
                    <span className="rn-label">{it.label}{it.current && <em> ({t("rn.current")})</em>}</span>
                    <time dateTime={it.at}>{date(it.at)}</time>
                  </li>
                ))}
              </ul>
            </section>
          ))}
          {groups.length > 0 && <p className="rn-none">{t("rn.revokeWhat")}</p>}
          <div className="rn-actions">
            {/* With something to revoke, revoking is the suggested answer: whoever set the
                password could have made it. With nothing listed, "Got it" is. */}
            <Button variant={groups.length > 0 ? "primary" : undefined} block loading={busy === "revoke"} disabled={busy !== null} onClick={() => void answer(true)}>{t("rn.revokeAll")}</Button>
            <Button variant={groups.length > 0 ? undefined : "primary"} block loading={busy === "ok"} disabled={busy !== null} onClick={() => void answer(false)}>{t("rn.ok")}</Button>
          </div>
        </div>
      </AuthCard>
    </AuthLayout>
  );
}

// Invite friends: the user's personal invite link and the counts of the
// referral program (internal/referral). Counts only: who signed up with the
// link is never shown. Backend: GET /api/referral, POST /api/referral/code.

import { useEffect, useRef, useState } from "react";
import { api } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, Secret, Section, Stat, Stats } from "@/components/ui";
import { rememberOwnCode } from "@/features/auth/referral";
import { Loading, SettingsPage, copyText, useLoad } from "./common";
import { useT } from "./i18nInvite";
import type { Referral } from "./types";
import "./invite.css";

export function InvitePage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, setData, error } = useLoad<Referral>("/api/referral");
  const [busy, setBusy] = useState(false);
  const made = useRef(false);

  // The link is made on the first visit (a POST: GET never changes state).
  useEffect(() => {
    if (!data || !data.available || data.code || made.current) return;
    made.current = true;
    void api.post<Referral>("/api/referral/code").then(setData, () => undefined);
  }, [data, setData]);

  useEffect(() => { if (data?.code) rememberOwnCode(data.code); }, [data?.code]);

  const link = data?.code ? (data.link || `${window.location.origin}/r/${data.code}`) : "";

  async function renew() {
    if (!(await confirm({ title: t("invite.renewTitle"), body: t("invite.renewBody"), ok: t("invite.renew") }))) return;
    setBusy(true);
    try {
      setData(await api.post<Referral>("/api/referral/code"));
      toast(t("invite.renewed"));
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  }

  if (!data) return <SettingsPage title={t("invite.title")}><Loading error={error} /></SettingsPage>;
  const bytes = (n: number) => t.bytes(n);
  if (data.reason === "domain_mailbox") {
    return <SettingsPage title={t("invite.title")}><Alert>{t("invite.domainMailbox")}</Alert></SettingsPage>;
  }
  return (
    <SettingsPage title={t("invite.title")} text={t("invite.text")}>
      {!data.available ? <Alert>{t("invite.unavailable")}</Alert> : (
        <Section title={t("invite.link")} icon="link" text={t("invite.linkText")}>
          {link ? (
            <div className="stack invite-link">
              <Secret value={link}>
                <Button icon="copy" variant="primary" onClick={() => void copyText(link, toast)}>{t("invite.copy")}</Button>
              </Secret>
              <div className="btn-row">
                <Button icon="refresh" size="sm" loading={busy} onClick={() => void renew()}>{t("invite.renew")}</Button>
              </div>
            </div>
          ) : (
            <Button icon="link" variant="primary" loading={busy}
              onClick={() => { setBusy(true); void api.post<Referral>("/api/referral/code").then(setData, e => toast.error(e)).finally(() => setBusy(false)); }}>
              {t("invite.create")}
            </Button>
          )}
        </Section>
      )}

      <Section title={t("invite.stats")} icon="users" text={t("invite.statsText")}>
        <Stats>
          <Stat label={t("invite.pending")} icon="clock" value={t.number(data.pending)} hint={t("invite.pendingHint")} />
          <Stat label={t("invite.qualified")} icon="circle-check" value={t.number(data.qualified)} hint={t("invite.qualifiedHint")} />
          <Stat label={t("invite.earned")} icon="drive" value={bytes(data.earnedBytes)} hint={t("invite.earnedOf", { cap: bytes(data.capBytes) })} />
        </Stats>
        {data.receivedBytes > 0 && <Alert tone="info" icon="sparkles">{t("invite.received", { bytes: bytes(data.receivedBytes) })}</Alert>}
      </Section>

      <Section title={t("invite.rules")} icon="file">
        <ul className="invite-rules">
          <li>{t("invite.rule.bonus", { referrer: bytes(data.referrerBytes), referred: bytes(data.referredBytes) })}</li>
          <li>{t("invite.rule.cap", { cap: bytes(data.capBytes) })}</li>
          <li>{t("invite.rule.qualify", { count: data.qualifyDays })}</li>
          <li>{t("invite.rule.fair")}</li>
        </ul>
      </Section>
    </SettingsPage>
  );
}

// The user page's "Invite friends" panel (GET /api/admin/users/{id}/referral,
// internal/referral): who invited the account and how that stands, and the
// counts of its own invitations, never the accounts it invited.
// Administrators revoke the account's own bonus (both sides) or take it out
// of the program as referrer; the server checks rank and permission too.

import { useState } from "react";
import { Link } from "react-router";
import { api, isApiError, useCan } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Facts, Panel, PanelHead, Row, Rows, Status } from "@/components/ui";
import { formatBytes, useLoad } from "@/features/domains/util";
import { useT } from "./i18n";
import type { ReferralRow, ReferralStatus, UserReferral } from "./types";

const REASONS = ["same_browser", "same_recovery", "rate", "expired", "deleted", "referrer_deleted", "blocked", "suspended", "admin", "domain_mailbox"] as const;
const TONE: Record<Exclude<ReferralStatus, "">, "warn" | "ok" | "danger" | "neutral"> = {
  pending: "warn", qualified: "ok", refused: "neutral", revoked: "danger",
};

export function UserReferralPanel({ userId }: { userId: number }) {
  const t = useT();
  const can = useCan();
  const toast = useToast();
  const confirm = useConfirm();
  const [hidden, setHidden] = useState(false);
  const [busy, setBusy] = useState(false);
  const { data, error, reload } = useLoad(signal => api.get<UserReferral>(`/api/admin/users/${userId}/referral`, { signal }).catch(e => {
    if (isApiError(e) && (e.status === 403 || e.status === 404)) { setHidden(true); return null; }
    throw e;
  }), [userId]);
  if (hidden) return null;

  const reason = (r: string) => ((REASONS as readonly string[]).includes(r) ? t(`reason.${r as (typeof REASONS)[number]}`) : r);
  const c = data?.asReferrer;

  async function run(fn: () => Promise<unknown>, done: string) {
    setBusy(true);
    try {
      await fn();
      toast(done);
      await reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  }

  async function revoke() {
    if (!(await confirm({ title: t("user.revokeTitle"), body: t("user.revokeBody"), ok: t("user.revoke"), danger: true }))) return;
    await run(() => api.post(`/api/admin/users/${userId}/referral/revoke`), t("user.revoked"));
  }

  async function revokeRow(row: ReferralRow) {
    if (!(await confirm({ title: t("user.revokeRowTitle"), body: t("user.revokeRowBody"), ok: t("user.revoke"), danger: true }))) return;
    await run(() => api.post(`/api/admin/referrals/${row.id}/revoke`), t("user.revoked"));
  }

  async function block(on: boolean) {
    if (on && !(await confirm({ title: t("user.blockTitle"), body: t("user.blockBody"), ok: t("user.block"), danger: true }))) return;
    await run(() => api.put(`/api/admin/users/${userId}/referral/blocked`, { blocked: on }), on ? t("user.blockedDone") : t("user.unblockedDone"));
  }

  return (
    <Panel>
      <PanelHead title={t("user.title")} icon="users" aside={data?.blocked && <Status tone="danger">{t("user.blocked")}</Status>} />
      {error && <Alert tone="error">{error}</Alert>}
      {data && c && (
        <>
          <Facts items={[
            {
              label: t("user.referredBy"),
              value: data.referredBy ? <Link to={`/admin/users/${data.referredBy.id}`}>{data.referredBy.email}</Link>
                : data.status ? t("user.referredGone") : t("user.notReferred"),
            },
            ...(data.status ? [{
              label: t("user.status"),
              value: <><Status tone={TONE[data.status]}>{t(`status.${data.status}`)}</Status>{data.reason && <span className="muted"> {reason(data.reason)}</span>}</>,
            }] : []),
            ...(data.receivedBytes > 0 ? [{ label: t("user.received"), value: formatBytes(data.receivedBytes) }] : []),
            { label: t("user.asReferrer"), value: t("user.asReferrerValue", { pending: c.pending, qualified: c.qualified, refused: c.refused, revoked: c.revoked }) },
            { label: t("user.earned"), value: formatBytes(c.earnedBytes) },
            { label: t("user.bonusTotal"), value: formatBytes(data.bonusBytes) },
          ]} />
          {data.referrals.length > 0 && (
            <Rows>
              {data.referrals.map(row => (
                <Row key={row.id} icon="users"
                  title={<><Status tone={TONE[row.status]}>{t(`status.${row.status}`)}</Status>{row.reason && <span className="muted"> {reason(row.reason)}</span>}</>}
                  sub={[
                    t("user.rowSignedUp", { date: t.date(row.createdAt, "date") }),
                    row.status === "qualified" && t("user.rowBonus", { referrer: formatBytes(row.referrerBytes), referred: formatBytes(row.referredBytes) }),
                    row.referredDeleted && t("user.rowDeleted"),
                  ].filter(Boolean).join(" · ")}
                  actions={can("admin") && (row.status === "qualified" || row.status === "pending") &&
                    <Button size="sm" icon="x" loading={busy} onClick={() => void revokeRow(row)}>{t("user.revoke")}</Button>} />
              ))}
            </Rows>
          )}
          {can("admin") && (
            <ButtonRow>
              {(data.status === "qualified" || data.status === "pending") && <Button size="sm" icon="x" loading={busy} onClick={() => void revoke()}>{t("user.revoke")}</Button>}
              {data.blocked
                ? <Button size="sm" icon="check" loading={busy} onClick={() => void block(false)}>{t("user.unblock")}</Button>
                : <Button size="sm" icon="lock" loading={busy} onClick={() => void block(true)}>{t("user.block")}</Button>}
            </ButtonRow>
          )}
        </>
      )}
    </Panel>
  );
}

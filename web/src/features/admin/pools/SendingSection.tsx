// The user page's "Sending" panel: sending pool, trusted-sender flag, the
// limits of pool mail next to the normal ones, and the suppression list
// (counts, taking one address off it). docs/BULK.md. The server checks the
// same rules (internal/admin updateUser: an administrator, a rank above the
// account, the owner for team accounts and for their own).

import { useState, type FormEvent } from "react";
import { api, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, Facts, Field, Input, Panel, PanelHead, Select, Status, Switch } from "@/components/ui";
import { useT } from "./i18n";
import type { Sending } from "./types";
import "./pools.css";

type Limits = { sendPerHour: number; sendPerDay: number; maxRcpts: number };

// The select's values: "tier" = null (the tier's), "main" = "" (the main address).
const TIER = "\u0000tier";
const MAIN = "\u0000main";

const optNum = (s: string) => (s.trim() === "" ? null : Number(s));

export function SendingSection({ userId, sending, limits, canEdit, canRemove, onChanged }: {
  userId: number; sending: Sending; limits: Limits; canEdit: boolean; canRemove: boolean; onChanged: () => void;
}) {
  const t = useT();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [perHour, setPerHour] = useState(sending.poolLimits.ownSendPerHour === null ? "" : String(sending.poolLimits.ownSendPerHour));
  const [perDay, setPerDay] = useState(sending.poolLimits.ownSendPerDay === null ? "" : String(sending.poolLimits.ownSendPerDay));
  const [address, setAddress] = useState("");
  const lim = (n: number) => (n < 0 ? t("sending.unlimited") : t.number(n));
  const poolName = (p: string) => (p === "" ? t("sending.main") : p);
  const value = sending.pool === null ? TIER : sending.pool === "" ? MAIN : sending.pool;
  // A pool that is no longer configured still shows as the current value.
  const names = sending.pool && !sending.pools.includes(sending.pool) ? [...sending.pools, sending.pool] : sending.pools;
  const hasPools = sending.pools.length > 0 || sending.effectivePool !== "";

  const save = async (body: object) => {
    setBusy(true);
    try {
      await api.patch(`/api/admin/users/${userId}`, body);
      toast(t("sending.saved"));
      onChanged();
    } catch (e) { toast.error(e); } finally { setBusy(false); }
  };
  const savePoolLimits = (e: FormEvent) => {
    e.preventDefault();
    void save({ poolSendLimits: { perHour: optNum(perHour), perDay: optNum(perDay) } });
  };
  const remove = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.post<{ source: string }>("/api/admin/outbound/suppressions/remove", { userId, address });
      toast(t("sending.removed", { source: res.source === "bounce" ? t("sending.sourceBounce") : t("sending.sourceUnsubscribe") }));
      setAddress("");
      onChanged();
    } catch (err) {
      if (isApiError(err, "not_found")) toast.error(t("sending.notListed"));
      else toast.error(err);
    } finally { setBusy(false); }
  };

  return (
    <Panel>
      <PanelHead title={t("sending.title")} icon="send" />
      <div className="stack">
        {sending.ownerOnly && <Alert>{t("sending.ownerOnly")}</Alert>}
        {!hasPools ? (
          <p className="muted">{t("sending.noPools")}</p>
        ) : (
          <Field label={t("sending.pool")} hint={t("sending.poolHint")}>
            <Select value={value} disabled={!canEdit || busy}
              onChange={e => void save({ sendPool: e.target.value === TIER ? null : e.target.value === MAIN ? "" : e.target.value })}
              options={[
                { value: TIER, label: t("sending.tierChoice", { pool: poolName(sending.tierPool) }) },
                { value: MAIN, label: t("sending.main") },
                ...names.map(n => ({ value: n, label: n })),
              ]} />
          </Field>
        )}
        <Switch label={t("sending.trusted")} description={t("sending.trustedHint")} checked={sending.trusted} disabled={!canEdit || busy}
          onChange={e => void save({ trustedSender: e.target.checked })} />
        {sending.paidBy && <Alert>{t("sending.paidBy", { email: sending.paidBy })}</Alert>}
        {sending.effectivePool !== "" && !sending.trusted && <Alert tone="warn">{t("sending.poolNotTrusted")}</Alert>}
        <Facts items={[
          { label: t("sending.effective"), value: <Status tone={sending.effectivePool ? "ok" : "neutral"}>{poolName(sending.effectivePool)}</Status> },
          { label: t("sending.limits"), value: <span className="sending-limits">{t("sending.limitsValue", { hour: lim(limits.sendPerHour), day: lim(limits.sendPerDay), rcpts: lim(limits.maxRcpts) })}</span> },
          { label: t("sending.poolLimits"), value: <span className="sending-limits">{t("sending.limitsValue", { hour: lim(sending.poolLimits.sendPerHour), day: lim(sending.poolLimits.sendPerDay), rcpts: lim(limits.maxRcpts) })}</span> },
          { label: t("sending.unsubscribed"), value: t.number(sending.unsubscribed) },
          { label: t("sending.undeliverable"), value: t.number(sending.undeliverable) },
        ]} />
        {canEdit && hasPools && (
          <form className="stack" onSubmit={savePoolLimits}>
            <div className="two pool-limits">
              <Field label={t("sending.poolPerHour")} hint={t("sending.poolLimitsHint")}>
                <Input type="number" min="-1" value={perHour} onChange={e => setPerHour(e.target.value)} />
              </Field>
              <Field label={t("sending.poolPerDay")}>
                <Input type="number" min="-1" value={perDay} onChange={e => setPerDay(e.target.value)} />
              </Field>
            </div>
            <div className="btn-row"><Button type="submit" loading={busy}>{t("sending.savePoolLimits")}</Button></div>
          </form>
        )}
        {canEdit && <p className="faint">{t("sending.limitsHint")}</p>}
        {canRemove && sending.unsubscribed + sending.undeliverable > 0 && (
          <form className="stack" onSubmit={e => void remove(e)}>
            <Field label={t("sending.remove")} hint={t("sending.removeHint")}>
              <Input type="email" required value={address} onChange={e => setAddress(e.target.value)} autoComplete="off" />
            </Field>
            <div className="btn-row"><Button type="submit" variant="danger-ghost" loading={busy}>{t("sending.removeButton")}</Button></div>
          </form>
        )}
      </div>
    </Panel>
  );
}

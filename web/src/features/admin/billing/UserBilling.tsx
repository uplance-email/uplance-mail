// The user page's "Billing" panel (GET /api/admin/users/{id}/billing): the
// Stripe customer with a link to Stripe's dashboard, the subscriptions,
// payment risks (chargebacks, refunds, fraud warnings) and whether the tier
// follows the subscription ("managed"; administrators switch it), and for
// administrators "Widerruf erfassen": a withdrawal that came by e-mail or
// letter (POST …/billing/withdraw: the subscription ends at once and the
// share for the unused days is refunded). Hidden
// when billing is off (404) or the account ranks too high (403); the server
// applies the same rules.

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Dialog, Facts, Field, Input, Panel, PanelHead, Row, Rows, Status, Switch, Textarea } from "@/components/ui";
import { STATUS_TONE, intervalWord, money, planName, statusWord } from "@/features/pricing/billing";
import type { SubscriptionStatus } from "@/features/pricing/types";
import { useT } from "./i18n";
import type { AdminSubscription, BillingRisk, UserBilling } from "./types";
import "./billing.css";

const DASHBOARD_PREFIX = "https://dashboard.stripe.com/";

export type UserBillingState = {
  data: UserBilling | null;
  /** Billing is off, or the viewer may not see it: no panel. */
  hidden: boolean;
  error: string | null;
  reload: () => Promise<void>;
  setData: (b: UserBilling) => void;
};

export function useUserBilling(userId: number): UserBillingState {
  const [data, setData] = useState<UserBilling | null>(null);
  const [hidden, setHidden] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fetchIt = useCallback(async (signal?: AbortSignal) => {
    try {
      const b = await api.get<UserBilling>(`/api/admin/users/${userId}/billing`, { signal });
      setData(b);
      setHidden(false);
      setError(null);
    } catch (e) {
      if (signal?.aborted) return;
      if (isApiError(e) && (e.status === 403 || e.status === 404)) setHidden(true);
      else setError(errorMessage(e));
    }
  }, [userId]);
  useEffect(() => {
    const ctl = new AbortController();
    setData(null);
    setHidden(false);
    setError(null);
    void fetchIt(ctl.signal);
    return () => ctl.abort();
  }, [fetchIt]);
  const reload = useCallback(() => fetchIt(), [fetchIt]);
  return { data, hidden, error, reload, setData };
}

/** Stripe's dashboard only; anything else is not linked. */
function dashboardHref(url: string): string | undefined {
  return url.startsWith(DASHBOARD_PREFIX) ? url : undefined;
}

export function UserBillingPanel({ state, userId, onChanged }: { state: UserBillingState; userId: number; onChanged: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [busy, setBusy] = useState(false);
  const [withdrawing, setWithdrawing] = useState(false);
  if (state.hidden || (!state.data && !state.error)) return null;
  const head = <PanelHead title={t("user.title")} icon="package" />;
  if (!state.data) return <Panel>{head}<Alert tone="error">{state.error}</Alert></Panel>;
  const b = state.data;
  const dash = dashboardHref(b.dashboardUrl);
  const running = b.subscriptions.some(s => RUNNING.includes(s.status));

  const setManaged = async (managed: boolean) => {
    if (managed && !(await confirm({ title: t("user.managedConfirm"), body: t("user.managedConfirmBody"), ok: t("user.managedConfirmOk") }))) return;
    setBusy(true);
    try {
      state.setData(await api.put<UserBilling>(`/api/admin/users/${userId}/billing`, { managed }));
      toast(t("toast.saved"));
      onChanged();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel>
      <PanelHead title={t("user.title")} icon="package"
        aside={dash && <a href={dash} target="_blank" rel="noopener noreferrer">{t("user.openDashboard")}</a>} />
      <div className="stack">
        <Facts items={[
          {
            label: t("user.customer"),
            value: !b.customerId ? <span className="muted">{t("user.noCustomer")}</span>
              : dash ? <a className="bl-link" href={dash} target="_blank" rel="noopener noreferrer">{b.customerId}</a> : b.customerId,
            mono: !!b.customerId,
          },
          { label: t("user.appliedTier"), value: b.appliedTier || "–" },
          { label: t("user.control"), value: <Status tone={b.managed ? "ok" : "neutral"}>{b.managed ? t("user.managedOn") : t("user.managedOff")}</Status> },
        ]} />
        {b.canManage && (
          <Switch label={t("user.managed")} description={t("user.managedText")} checked={b.managed} disabled={busy}
            onChange={e => void setManaged(e.target.checked)} />
        )}
        {/* canManage comes with a Stripe customer only: without one there is nothing to change, for anyone. */}
        {b.customerId && !b.canManage && <p className="muted">{t("user.readOnly")}</p>}
        <span className="label">{t("user.subscriptions")}</span>
        {b.subscriptions.length === 0
          ? <p className="muted">{t("user.noSubscriptions")}</p>
          : <Rows>{b.subscriptions.map(s => <SubscriptionRow key={s.id} s={s} />)}</Rows>}
        {b.canManage && running && (
          <ButtonRow>
            <Button icon="arrow-left" onClick={() => setWithdrawing(true)}>{t("wd.open")}</Button>
          </ButtonRow>
        )}
        {b.risks.length > 0 && (
          <>
            <span className="label">{t("user.risks")}</span>
            <Rows>{b.risks.map((r, i) => <RiskRow key={`${r.objectId}:${i}`} r={r} />)}</Rows>
          </>
        )}
      </div>
      {withdrawing && (
        <WithdrawDialog userId={userId} onClose={() => setWithdrawing(false)}
          onDone={next => { state.setData(next); setWithdrawing(false); toast(t("wd.done")); onChanged(); }} />
      )}
    </Panel>
  );
}

/** States in which a subscription still runs (a withdrawal can end it). */
const RUNNING = ["active", "trialing", "past_due", "unpaid"];

/** The local day, "YYYY-MM-DD". */
function today(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/**
 * "Widerruf erfassen": the day the withdrawal arrived (default today, never
 * in the future) and an optional note. The server checks the 14 days against
 * that day, ends the subscription and refunds the unused share.
 */
function WithdrawDialog({ userId, onClose, onDone }: { userId: number; onClose: () => void; onDone: (b: UserBilling) => void }) {
  const t = useT();
  const [receivedAt, setReceivedAt] = useState(today);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const max = today();
  const valid = /^\d{4}-\d{2}-\d{2}$/.test(receivedAt) && receivedAt <= max;
  const submit = async (e?: FormEvent) => {
    e?.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    setError(null);
    try {
      onDone(await api.post<UserBilling>(`/api/admin/users/${userId}/billing/withdraw`, { receivedAt, note: note.trim() }));
    } catch (err) {
      setError(isApiError(err, "withdrawal_period_over") ? t("wd.periodOver")
        : isApiError(err, "no_subscription") ? t("wd.noSubscription")
        : isApiError(err, "validation_failed") ? t("wd.invalid")
        : errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={() => { if (!busy) onClose(); }} title={t("wd.title")}
      actions={<>
        <Button disabled={busy} onClick={onClose}>{t("action.cancel")}</Button>
        <Button variant="danger" loading={busy} disabled={!valid} onClick={() => void submit()}>{t("wd.confirm")}</Button>
      </>}>
      <form className="stack" onSubmit={e => void submit(e)}>
        <p className="muted">{t("wd.text")}</p>
        <Field label={t("wd.receivedAt")} hint={!valid ? t("wd.invalid") : undefined}>
          <Input type="date" value={receivedAt} max={max} required onChange={e => setReceivedAt(e.target.value)} />
        </Field>
        <Field label={t("wd.note")} hint={t("wd.noteHint")}>
          <Textarea rows={3} maxLength={500} value={note} onChange={e => setNote(e.target.value)} />
        </Field>
        {error && <Alert tone="error">{error}</Alert>}
      </form>
    </Dialog>
  );
}

function SubscriptionRow({ s }: { s: AdminSubscription }) {
  const t = useT();
  const parts = [
    s.interval ? intervalWord(s.interval) : "",
    s.cancelAt ? t("user.cancelsOn", { date: t.date(s.cancelAt, "date") })
      : s.cancelAtPeriodEnd ? t("user.cancelsAtEnd")
      : s.currentPeriodEnd ? t("user.until", { date: t.date(s.currentPeriodEnd, "date") }) : "",
    s.updatedAt ? t("user.updated", { date: t.date(s.updatedAt, "dateTime") }) : "",
  ].filter(Boolean);
  const tone = STATUS_TONE[s.status as SubscriptionStatus] ?? "neutral";
  return (
    <Row icon="package" title={planName(s.plan)} sub={`${parts.join(" · ")} · ${s.id}`}
      aside={<Status tone={tone}>{statusWord(s.status)}</Status>} />
  );
}

function RiskRow({ r }: { r: BillingRisk }) {
  const t = useT();
  const kind = r.kind === "dispute" || r.kind === "refund" || r.kind === "fraud_warning" ? t(`risk.${r.kind}`) : r.kind;
  const sub = [t.date(r.at, "dateTime"), r.reason, r.objectId].filter(Boolean).join(" · ");
  return <Row icon="alert" title={r.amount ? `${kind} · ${money(t, r.amount, r.currency)}` : kind} sub={sub} />;
}

// Settings → Plan & billing: change the plan or billing period of a running
// subscription. The cost comes from the server first (POST
// /api/billing/preview: an upgrade is charged now and pro rata, a smaller
// plan or shorter period starts at the period's end); "Confirm" sends POST
// /api/billing/change. No payment page: Stripe charges the saved method.

import { useEffect, useState } from "react";
import { api } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Section, Segmented } from "@/components/ui";
import { Loading } from "@/features/settings/common";
import { billingError, intervalWord, money, planName, priceFor, pricesOfSub, termText, useBillingPlans } from "./billing";
import { useT } from "./i18n";
import type { BillingState, ChangePreview, Interval, Subscription } from "./types";

type Preview = { key: string; preview: ChangePreview } | { key: string; error: string };

export function ChangePlanSection({ sub, onState }: { sub: Subscription; onState: (b: BillingState) => void }) {
  const t = useT();
  const toast = useToast();
  const plans = useBillingPlans();
  const [planId, setPlanId] = useState(sub.plan);
  const [period, setPeriod] = useState<Interval>(sub.interval || "month");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const data = plans.state === "ok" ? plans.data : null;
  const paid = data?.enabled ? data.plans.filter(p => p.paid && p.prices.length > 0) : [];
  const plan = paid.find(p => p.id === planId) ?? paid.find(p => p.id === sub.plan) ?? paid[0];
  const intervals = plan ? (["month", "year"] as const).filter(i => priceFor(plan, i)) : [];
  const chosen: Interval = intervals.includes(period) ? period : intervals[0] ?? "month";
  const same = !!plan && plan.id === sub.plan && chosen === sub.interval;
  const key = plan ? `${plan.id}:${chosen}` : "";

  // Ask what the choice costs whenever it changes (not for the current plan).
  useEffect(() => {
    if (!key || same) return;
    let stale = false;
    const [p, i] = key.split(":");
    setPreview(null);
    api.post<ChangePreview>("/api/billing/preview", { plan: p, interval: i }).then(
      r => { if (!stale) setPreview({ key, preview: r }); },
      e => { if (!stale) setPreview({ key, error: billingError(e) }); },
    );
    return () => { stale = true; };
  }, [key, same]);

  if (plans.state === "ok" && paid.length === 0) return null;
  const current = preview && preview.key === key ? preview : null;

  const confirm = async () => {
    if (!plan || !current || !("preview" in current)) return;
    setBusy(true);
    setError(null);
    try {
      const next = await api.post<BillingState>("/api/billing/change", { plan: plan.id, interval: chosen });
      onState(next);
      const s = next.subscription;
      if (s) { setPlanId(s.plan); if (s.interval) setPeriod(s.interval); }
      setPreview(null);
      const at = s?.scheduled?.at ?? current.preview.effectiveAt;
      toast(current.preview.when === "period_end" && at ? t("change.scheduledDone", { date: t.date(at, "longDate") }) : t("change.done"));
    } catch (e) {
      setError(billingError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title={t("change.title")} icon="refresh" text={t("change.text")}>
      {plans.state === "loading" && <Loading error={null} />}
      {plans.state === "error" && <Alert tone="error">{t("page.loadError")}</Alert>}
      {plan && (
        <>
          <div className="field pl-choice">
            <span className="label">{t("settings.plan")}</span>
            <Segmented name="pl-change-plan" label={t("settings.plan")} value={plan.id} onChange={setPlanId}
              options={paid.map(p => ({ value: p.id, label: planName(p.id, p.tierName) }))} />
          </div>
          {intervals.length > 1 && (
            <div className="field pl-choice">
              <span className="label">{t("interval.label")}</span>
              <Segmented<Interval> name="pl-change-period" label={t("interval.label")} value={chosen} onChange={setPeriod}
                options={intervals.map(i => ({ value: i, label: intervalWord(i) }))} />
            </div>
          )}
          {priceFor(plan, chosen) && <p className="pl-term">{termText(t, pricesOfSub(data, plan, sub), chosen)}</p>}
          <p className="pl-preview" aria-live="polite">
            {same ? <span className="muted">{t("change.same")}</span>
              : !current ? <span className="muted">{t("change.loading")}</span>
              : "error" in current ? null
              : <PreviewText p={current.preview} />}
          </p>
          {current && "error" in current && <Alert tone="error">{current.error}</Alert>}
          {error && <Alert tone="error">{error}</Alert>}
          <ButtonRow>
            <Button variant="primary" icon="check" loading={busy} disabled={same || !current || "error" in current}
              onClick={() => void confirm()}>
              {/* § 312j Abs. 3 BGB: a change that charges now is ordered with an unambiguous button. */}
              {current && !("error" in current) && current.preview.when === "now" && current.preview.amountDue > 0 ? t("change.confirmPay") : t("change.confirm")}
            </Button>
          </ButtonRow>
        </>
      )}
    </Section>
  );
}

function PreviewText({ p }: { p: ChangePreview }) {
  const t = useT();
  const price = money(t, p.amount, p.currency);
  const per = p.interval === "year" ? t("price.perYear") : t("price.perMonth");
  if (p.when === "now") return <>{t("change.now", { amount: money(t, p.amountDue, p.currency), price, per })}</>;
  return <>{t("change.later", { date: p.effectiveAt ? t.date(p.effectiveAt, "longDate") : "–", price, per })}</>;
}

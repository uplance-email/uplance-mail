// The Stripe box on the tiers page (GET /api/admin/billing, administrators):
// configured or not, test or live mode, each plan's product, prices and
// whether its tier exists, subscription counts, the last webhook and what
// needs attention. Hidden when billing is off (404) or not allowed (403).

import { Fragment, useEffect, useState } from "react";
import { api, isApiError } from "@/api";
import { Alert, Chip, Facts, Panel, PanelHead, Row, Rows, Status, Switch } from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { intervalWord, money, planName } from "@/features/pricing/billing";
import { useT } from "./i18n";
import type { BillingOverview } from "./types";

export function StripePanel() {
  const t = useT();
  const { data, error } = useLoad(signal => api.get<BillingOverview>("/api/admin/billing", { signal }).catch(e => {
    if (isApiError(e) && (e.status === 403 || e.status === 404)) return null;
    throw e;
  }), []);
  const [trialOn, setTrialOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [trialError, setTrialError] = useState<string | null>(null);
  useEffect(() => { if (data?.trial) setTrialOn(data.trial.enabled); }, [data]);
  async function switchTrial(on: boolean) {
    setBusy(true);
    setTrialError(null);
    try {
      const r = await api.put<{ enabled: boolean }>("/api/admin/billing/trial", { enabled: on });
      setTrialOn(r.enabled);
    } catch {
      setTrialError(t("stripe.trialFailed"));
    } finally {
      setBusy(false);
    }
  }
  if (!data) {
    return error ? <Panel><PanelHead title={t("stripe.title")} icon="package" /><Alert tone="error">{error}</Alert></Panel> : null;
  }
  const s = data.subscriptions;
  const mode = data.mode === "live" ? <Chip tone="ok">{t("stripe.live")}</Chip> : data.mode === "test" ? <Chip tone="pending">{t("stripe.test")}</Chip> : null;
  return (
    <Panel>
      <PanelHead title={t("stripe.title")} icon="package" aside={mode} />
      <div className="stack">
        <p className="muted">{t("stripe.text")}</p>
        {data.problems.length > 0 && (
          <Alert tone="warn" stack>
            <b>{t("stripe.problems")}</b>
            {data.problems.map((p, i) => <Fragment key={i}><br />{p}</Fragment>)}
          </Alert>
        )}
        <Facts items={[
          { label: t("stripe.status"), value: <Status tone={data.configured ? "ok" : "warn"}>{data.configured ? t("stripe.configured") : t("stripe.notConfigured")}</Status> },
          { label: t("stripe.lastEvent"), value: data.lastEventAt ? formatDate(data.lastEventAt) : t("stripe.noEvent") },
        ]} />
        <p className="muted">{t("stripe.subsValue", {
          active: t.number(s.active), trialing: t.number(s.trialing), pastDue: t.number(s.pastDue), unpaid: t.number(s.unpaid), canceled: t.number(s.canceled),
        })}</p>
        {data.support && (
          <p className="muted">{data.support.available || data.support.count > 0
            ? t("stripe.supportValue", { count: t.number(data.support.count), sum: money(t, data.support.sum, data.support.currency || "eur") })
            : t("stripe.supportOff")}</p>
        )}
        {data.founding && (
          <p className="muted">{t("stripe.founding", {
            used: t.number(data.founding.limit - data.founding.left), limit: t.number(data.founding.limit),
            consumed: t.number(data.founding.consumed), pending: t.number(data.founding.reserved + data.founding.held),
            ended: t.number(data.founding.ended), left: t.number(data.founding.left),
          })}<br />{data.foundingPrices && data.foundingPrices.length
            ? t("stripe.foundingPrices", { prices: data.foundingPrices.map(pr => `${intervalWord(pr.interval)} ${money(t, pr.amount, pr.currency)}`).join(" · ") })
            : t("stripe.foundingNoPrices")}</p>
        )}
        {data.trial && (
          <>
            <Switch label={t("stripe.trial")} description={t("stripe.trialText", { active: t.number(data.trial.active), total: t.number(data.trial.total) })}
              checked={trialOn} disabled={busy} onChange={e => void switchTrial(e.target.checked)} />
            {trialError && <Alert tone="error">{trialError}</Alert>}
          </>
        )}
        {data.plans.length > 0 && (
          <Rows>
            {data.plans.map(p => (
              <Row key={p.plan} icon="package" title={planName(p.plan)}
                sub={[
                  p.productId || t("stripe.noProduct"),
                  p.prices.length ? p.prices.map(pr => `${intervalWord(pr.interval)} ${money(t, pr.amount, pr.currency)}`).join(" · ") : t("stripe.noPrices"),
                ].join(" · ")}
                aside={<Status tone={p.tierExists ? "ok" : "danger"}>{p.tierExists ? t("stripe.tierOk") : t("stripe.tierMissing")}</Status>} />
            ))}
          </Rows>
        )}
      </div>
    </Panel>
  );
}

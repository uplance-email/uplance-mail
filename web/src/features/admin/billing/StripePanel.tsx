// The Stripe box on the tiers page (GET /api/admin/billing, administrators):
// configured or not, test or live mode, each plan's product, prices and
// whether its tier exists, subscription counts, the last webhook and what
// needs attention. Hidden when billing is off (404) or not allowed (403).

import { Fragment } from "react";
import { api, isApiError } from "@/api";
import { Alert, Chip, Facts, Panel, PanelHead, Row, Rows, Status } from "@/components/ui";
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

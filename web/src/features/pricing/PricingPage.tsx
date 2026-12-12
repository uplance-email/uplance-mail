import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api, HOME_PATH, isApiError, useSession } from "@/api";
import { Brand } from "@/components/shell";
import { Alert, Button, ButtonLink, ButtonRow, Icon, Segmented, Spinner } from "@/components/ui";
import { ContractLinks } from "@/features/contract/ContractLinks";
import { cancelPath, termsPath, withdrawalInfoPath } from "@/features/contract/paths";
import { ClearnetLink, useLegalHref } from "@/features/legal/clearnet";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { useLocale } from "@/i18n";
import { BRAND } from "@/lib/brand";
import { cx } from "@/lib/cx";
import { isOnion } from "@/lib/env";
import {
  billingError, foundingPriceFor, money, percent, planName, planText, priceFor, startCheckout, termText, useBillingPlans, useResetOnReturn,
  yearlySaving,
} from "./billing";
import { guidePath } from "@/features/guides/paths";
import { CustomPlanBlock } from "./CustomPlan";
import { useT } from "./i18n";
import { pricingPath } from "./paths";
import type { BillingPlans, BillingState, Interval, Plan } from "./types";
// The black page of the homepage and /status (stars, grid, centred column).
import "@/features/home/home.css";
import "./pricing.css";

/** Voluntary support on Plan & billing (PlanPage, #support). */
const SUPPORT_PATH = "/settings/plan#support";

/** The signed-in visitor's billing: null while loading or signed out; "off" when billing is not configured. */
type Mine = BillingState | "off" | "error" | null;

/**
 * /preise and /pricing — the plans side by side, for everyone. The words
 * follow the app's language (the DE/EN switch under the page), like the
 * legal pages. Prices, savings and limits all come from GET
 * /api/billing/plans; nothing here is hard-coded. Signed out, the buttons
 * lead to sign-up; signed in, Upgrade goes to the payment page (payOrigin,
 * billing.ts) and a subscriber manages the plan in Settings → Plan & billing.
 * On the Tor onion host the prices show, but nothing can be bought there
 * (the server refuses, onion_not_supported): no buttons on the paid plans,
 * a link to this page on the clearnet site instead.
 */
export function PricingPage() {
  const t = useT();
  const locale = useLocale();
  const session = useSession();
  const signedIn = session.status === "authenticated";
  const plans = useBillingPlans();
  const mine = useMyBilling(signedIn);
  const [period, setPeriod] = useState<Interval>("month");
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ text: string; manage: boolean } | null>(null);
  useResetOnReturn(useCallback(() => setBusy(null), []));
  const here = pricingPath(locale);
  const onion = isOnion();
  const legalHref = useLegalHref();

  const data = plans.state === "ok" ? plans.data : null;
  const list = data ? (data.enabled ? data.plans : data.plans.filter(p => !p.paid)) : [];
  const showPrices = !!data && data.enabled && data.pricesAvailable;
  // Buying needs the payment pages; "" means it is off on this server.
  const payOrigin = (mine && typeof mine === "object" && mine.payOrigin) || data?.payOrigin || "";
  const paid = list.filter(p => p.paid);
  const hasMonth = showPrices && paid.some(p => priceFor(p, "month"));
  const hasYear = showPrices && paid.some(p => priceFor(p, "year"));
  const toggle = hasMonth && hasYear;
  const shown: Interval = toggle ? period : hasYear ? "year" : "month";
  const bestShare = Math.max(0, ...paid.map(p => yearlySaving(p)?.share ?? 0));

  // Goes to the payment page; the button stays busy while the browser leaves.
  const run = async (key: string, action: () => Promise<void>) => {
    setBusy(key);
    setNotice(null);
    try {
      await action();
    } catch (e) {
      setBusy(null);
      setNotice({ text: billingError(e), manage: isApiError(e, "already_subscribed") });
    }
  };
  const manage = () => <ButtonLink to="/settings/plan" size="lg" icon="settings">{t("cta.manage")}</ButtonLink>;
  const current = (p: Plan) => !!mine && typeof mine === "object" && (mine.plan === p.id || (!!p.tierName && mine.tierName === p.tierName));

  const actionsFor = (p: Plan): ReactNode => {
    if (session.status === "loading") return null;
    if (onion && p.paid) return null;
    if (!signedIn) {
      return (
        <ButtonLink to={p.paid ? `/signup?next=${encodeURIComponent(here)}` : "/signup"} variant={p.paid ? "primary" : "ghost"} size="lg" block>
          {t("cta.signup")}
        </ButtonLink>
      );
    }
    // Signed in: Upgrade on the plans one can buy; the subscription itself is
    // managed in Settings (the one button under the cards).
    if (!data?.enabled || !payOrigin || !mine || typeof mine !== "object" || !p.paid || current(p)) return null;
    if (mine.canCheckout) {
      // The price the card shows: the chosen period's, else the only one there is.
      const price = showPrices ? priceFor(p, shown) ?? p.prices[0] : undefined;
      return (
        <Button variant="primary" size="lg" block disabled={!price || (!!busy && busy !== p.id)} loading={busy === p.id}
          aria-label={t("cta.upgradeTo", { plan: planName(p.id, p.tierName) })}
          onClick={() => { if (price) void run(p.id, () => startCheckout(p.id, price.interval, payOrigin)); }}>
          {t("cta.upgrade")}
        </Button>
      );
    }
    return null;
  };
  const customer = !!mine && typeof mine === "object" && mine.hasCustomer && !!data?.enabled;

  const pct = percent(t, bestShare);
  return (
    <main className="home home-ready pr-page">
      <title>{t("page.metaTitle", { brand: BRAND })}</title>
      <div className="home-rest pr-rest">
        <header className="st-head pr-head">
          <Brand />
          <h1 className="st-title">{t("page.title")}</h1>
          <p className="home-lead">{t("page.lead")}</p>
          {signedIn && (
            // Signed in: the way back into the app, not only to the homepage.
            <ButtonRow style={{ justifyContent: "center", marginTop: "1.25rem" }}>
              <ButtonLink to={HOME_PATH} icon="mail">{t("page.toMail")}</ButtonLink>
              <ButtonLink to="/settings/plan" icon="star">{t("page.toPlan")}</ButtonLink>
            </ButtonRow>
          )}
        </header>

        {plans.state === "loading" && <div className="pr-loading"><Spinner label={t("word.loading")} /></div>}
        {plans.state === "error" && <p className="pr-note" role="alert">{t("page.loadError")}</p>}
        {data && (
          <>
            {toggle && (
              <div className="pr-toggle">
                <Segmented<Interval> name="pr-period" label={t("interval.label")} value={period} onChange={setPeriod}
                  options={[
                    { value: "month", label: t("interval.month") },
                    {
                      value: "year",
                      label: bestShare > 0
                        ? <>{t("interval.year")}<small className="pr-save" aria-hidden>{t("interval.save", { pct })}</small><span className="sr-only">{t("interval.saveLabel", { pct })}</span></>
                        : t("interval.year"),
                    },
                  ]} />
              </div>
            )}
            {data.enabled && !data.pricesAvailable && <p className="pr-note" role="status">{t("page.pricesUnavailable")}</p>}
            {notice && (
              <div className="pr-notice">
                <Alert tone="error">{notice.text}</Alert>
                {notice.manage && !customer && <div className="pr-notice-action">{manage()}</div>}
              </div>
            )}

            {showPrices && <FoundingBanner data={data} />}
            <div className={cx("pr-grid", `pr-grid-${Math.min(Math.max(list.length, 1), 3)}`)}>
              {list.map(p => (
                <PlanCard key={p.id} plan={p} period={shown} showPrices={showPrices} currency={data.currency}
                  current={current(p)} actions={actionsFor(p)} data={data} />
              ))}
            </div>
            {data.enabled && <p className="pr-note">{t("page.perAccount")}</p>}
            {data.enabled && data.trial?.enabled && !onion && (
              // The 14-day Business trial starts under Plan & billing (signed in).
              <p className="pr-note pr-trial">
                {t("trial.pricing", { days: data.trial.days })}{" "}
                <Link to={signedIn ? "/settings/plan#trial" : `/signup?next=${encodeURIComponent("/settings/plan#trial")}`}>{t("trial.pricingLink")}</Link>
              </p>
            )}
            {!onion && <CustomPlanBlock sales={data.sales} signedIn={signedIn} />}
            {onion && data.enabled && <OnionBuy href={legalHref(here)} />}

            {data.enabled && (
              // What Art. 246a EGBGB asks for next to the prices: final prices,
              // the term, renewal and cancellation, the right of withdrawal.
              <section className="home-card pr-terms" aria-labelledby="pr-terms-title">
                <h2 id="pr-terms-title">{t("terms.title")}</h2>
                <ul>
                  <li>{t("terms.final")}</li>
                  <li>{t("terms.month")}</li>
                  <li>{t("terms.year")}</li>
                  <li>{t("terms.withdrawal")}</li>
                  {data.founding && data.founding.prices.length === 2 && (
                    <li>{t("terms.founding", {
                      limit: data.founding.limit,
                      month: money(t, data.founding.prices[0].amount, data.founding.prices[0].currency),
                      year: money(t, data.founding.prices[1].amount, data.founding.prices[1].currency),
                    })}</li>
                  )}
                </ul>
                <p className="pr-terms-links">
                  <ClearnetLink to={withdrawalInfoPath(locale)}>{t("legal.withdrawalInfo")}</ClearnetLink>
                  <ClearnetLink to={termsPath(locale)}>{t("legal.terms")}</ClearnetLink>
                  <ClearnetLink to={cancelPath(locale)}>{t("legal.cancelHere")}</ClearnetLink>
                </p>
                <p className="pr-terms-note">{t("note.stripe")}</p>
              </section>
            )}
            {!data.enabled && <p className="pr-note">{t("page.soon")}</p>}
            {customer && (
              <div className="pr-manage">
                <p className="pr-note">{t("page.manageText")}</p>
                {manage()}
              </div>
            )}
            {session.status === "anonymous" && (
              <p className="pr-login">{t("page.haveAccount")} <Link to={`/login?next=${encodeURIComponent(here)}`}>{t("cta.login")}</Link></p>
            )}
            {data.enabled && !onion && session.status !== "loading" && (
              // Voluntary support lives under Plan & billing (signed in only).
              <p className="pr-login pr-support">
                {t("page.support")}{" "}
                <Link to={signedIn ? SUPPORT_PATH : `/login?next=${encodeURIComponent(SUPPORT_PATH)}`}>{t("page.supportLink")}</Link>
              </p>
            )}

            <section className="home-card pr-all" aria-labelledby="pr-all-title">
              <h2 id="pr-all-title">{t("all.title")}</h2>
              <ul>
                {(["all.sealed", "all.browser", "all.number", "all.domains", "all.apps", "all.twoFactor"] as const).map(k => (
                  <li key={k}><Icon name="check" />{t(k)}</li>
                ))}
              </ul>
              <p className="pr-all-more">
                <Link to="/whitepaper#wp-9">{t("all.limits")}</Link>
                <Link to={guidePath("ownDomain", locale)}>{t("all.ownDomain")}</Link>
                <Link to={guidePath("compare", locale)}>{t("all.compare")}</Link>
              </p>
            </section>

          </>
        )}

        <footer className="home-end st-end pr-end">
          <Link className="home-transparency" to="/">{t("page.home")}</Link>
          <LegalLinks />
          <ContractLinks />
        </footer>
      </div>
    </main>
  );
}

/** The founding offer above the cards while places are left (GET /api/billing/plans founding). */
function FoundingBanner({ data }: { data: BillingPlans }) {
  const t = useT();
  const f = data.founding;
  if (!f || f.prices.length < 2) return null;
  const [m, y] = f.prices;
  return (
    <section className="home-card pr-founding" aria-labelledby="pr-founding-title">
      <h2 id="pr-founding-title"><Icon name="star" /> {t("founding.title")}</h2>
      <p>{t("founding.banner", { limit: f.limit, month: money(t, m.amount, m.currency), year: money(t, y.amount, y.currency) })}</p>
      <p className="pr-founding-left"><b>{f.left > 0 ? t("founding.left", { left: f.left, limit: f.limit }) : t("founding.none")}</b></p>
    </section>
  );
}

function PlanCard({ plan, period, showPrices, currency, current, actions, data }: {
  plan: Plan; period: Interval; showPrices: boolean; currency: string; current: boolean; actions: ReactNode; data: BillingPlans;
}) {
  const t = useT();
  const id = `pr-plan-${plan.id}`;
  const text = planText(plan.id);
  return (
    <article className={cx("home-card pr-card", current && "pr-card-current")} aria-labelledby={id}>
      <div className="pr-card-head">
        <h2 id={id}>{planName(plan.id, plan.tierName)}</h2>
        {current && <span className="pr-badge">{t("cta.current")}</span>}
      </div>
      {/* Always five parts: on wide screens they line up across the cards (pricing.css). */}
      <p className="pr-tagline">{text}</p>
      <PriceBlock plan={plan} period={period} showPrices={showPrices} currency={currency} data={data} />
      <ul className="pr-features">
        {features(t, plan).map((f, i) => (
          <li key={i} className={f.pro ? "pr-feature-pro" : undefined}><Icon name={f.pro ? "zap" : "check"} />{f.text}</li>
        ))}
      </ul>
      <div className="pr-actions">{actions}</div>
    </article>
  );
}

function PriceBlock({ plan, period, showPrices, currency, data }: {
  plan: Plan; period: Interval; showPrices: boolean; currency: string; data: BillingPlans;
}) {
  const t = useT();
  const founding = showPrices && plan.paid ? foundingPriceFor(data, plan.id, period) : undefined;
  if (founding && data.founding) {
    // The founding price while places are left: the normal price struck through.
    const normal = priceFor(plan, period);
    return (
      <div className="pr-price-wrap">
        <p className="pr-price">
          <span className="pr-amount">{money(t, founding.amount, founding.currency)}</span>
          <span className="pr-per">{founding.interval === "year" ? t("price.perYear") : t("price.perMonth")}</span>
        </p>
        <p className="pr-price-sub">
          {normal && <s className="pr-regular">{t("founding.regular", { amount: money(t, normal.amount, normal.currency) })}</s>}{" "}
          {t("founding.card", { left: data.founding.left, limit: data.founding.limit })}
        </p>
        {/* A founding year continues monthly at the founding monthly price. */}
        <p className="pr-price-term">{termText(t, { ...plan, prices: data.founding.prices }, founding.interval)}</p>
      </div>
    );
  }
  let amount: string;
  let per = "";
  let sub: string;
  let term = "";
  if (!plan.paid) {
    amount = money(t, 0, currency);
    sub = t("price.free");
  } else {
    const price = showPrices ? priceFor(plan, period) ?? plan.prices[0] : undefined;
    if (!price) {
      return (
        <div className="pr-price-wrap">
          <p className="pr-price"><span className="pr-amount pr-amount-none" aria-hidden>–</span></p>
          <p className="pr-price-sub">{t("price.unknown")}</p>
        </div>
      );
    }
    amount = money(t, price.amount, price.currency);
    per = price.interval === "year" ? t("price.perYear") : t("price.perMonth");
    term = termText(t, plan, price.interval);
    if (price.interval !== period) {
      sub = price.interval === "month" ? t("price.onlyMonth") : t("price.onlyYear");
    } else if (price.interval === "year") {
      const monthly = money(t, Math.round(price.amount / 12), price.currency);
      const saving = yearlySaving(plan);
      sub = saving ? t("price.monthly", { amount: monthly, saving: money(t, saving.amount, saving.currency) }) : t("price.monthlyOnly", { amount: monthly });
    } else {
      // Monthly: the term takes the line under the price.
      sub = term;
      term = "";
    }
  }
  return (
    <div className="pr-price-wrap">
      <p className="pr-price"><span className="pr-amount">{amount}</span>{per && <span className="pr-per">{per}</span>}</p>
      <p className="pr-price-sub">{sub || " "}</p>
      {term && <p className="pr-price-term">{term}</p>}
    </div>
  );
}

type Feature = { text: string; pro?: boolean };

/** What a plan includes, from its limits (-1 unlimited; quota 0 unlimited). */
function features(t: ReturnType<typeof useT>, p: Plan): Feature[] {
  const l = p.limits;
  const out: Feature[] = [
    { text: l.quotaBytes > 0 ? t("limit.storage", { size: size(t, l.quotaBytes) }) : t("limit.storageUnlimited") },
    { text: l.sendPerHour < 0 ? t("limit.perHourUnlimited") : t("limit.perHour", { count: l.sendPerHour }) },
    { text: l.sendPerDay < 0 ? t("limit.perDayUnlimited") : t("limit.perDay", { count: l.sendPerDay }) },
    { text: l.maxRcpts < 0 ? t("limit.rcptsUnlimited") : t("limit.rcpts", { count: l.maxRcpts }) },
    { text: l.maxDomains < 0 ? t("limit.domainsUnlimited") : t("limit.domains", { count: l.maxDomains }) },
    { text: l.maxAliases < 0 ? t("limit.aliasesUnlimited") : t("limit.aliases", { count: l.maxAliases }) },
  ];
  // Team mailboxes live on own domains: nothing to say without any.
  if (l.maxDomains !== 0) {
    out.splice(5, 0, { text: l.maxMailboxes < 0 ? t("limit.mailboxesUnlimited") : t("limit.mailboxes", { count: l.maxMailboxes }) });
  }
  // Booking pages right after the team mailboxes (or the domains when there are none).
  if (typeof l.maxBookingPages === "number") {
    out.splice(l.maxDomains !== 0 ? 6 : 5, 0, {
      text: l.maxBookingPages < 0 ? t("limit.bookingPagesUnlimited") : t("limit.bookingPages", { count: l.maxBookingPages }),
    });
  }
  if (p.bulkEligible) out.push({ text: t("limit.bulk"), pro: true });
  return out;
}

/** "1 GB" for a whole number of units (binary, as the server counts), else t.bytes ("1,5 GB"). */
function size(t: ReturnType<typeof useT>, n: number): string {
  for (const [unit, f] of [["TB", 1024 ** 4], ["GB", 1024 ** 3], ["MB", 1024 ** 2]] as const) {
    if (n >= f && n % f === 0) return `${t.number(n / f)} ${unit}`;
  }
  return t.bytes(n);
}

/** GET /api/billing for a signed-in visitor (which plan is theirs, may they buy). */
function useMyBilling(signedIn: boolean): Mine {
  const [s, setS] = useState<Mine>(null);
  useEffect(() => {
    setS(null);
    if (!signedIn) return;
    const ctl = new AbortController();
    api.get<BillingState>("/api/billing", { signal: ctl.signal }).then(
      setS,
      e => { if (!ctl.signal.aborted) setS(isApiError(e, "billing_not_configured") ? "off" : "error"); },
    );
    return () => ctl.abort();
  }, [signedIn]);
  return s;
}

/** The onion host's stand-in for the buy buttons: "Nur über uplance.email buchbar: <link>". */
function OnionBuy({ href }: { href: string }) {
  const t = useT();
  return (
    <p className="pr-note pr-onion" role="note">
      {t("onion.buy", { host: new URL(href).host })} <a href={href}>{href}</a>
    </p>
  );
}

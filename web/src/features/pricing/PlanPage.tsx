import { useCallback, useEffect, useRef, useState } from "react";
import { useLocation, useSearchParams } from "react-router";
import { api, errorMessage, isApiError, useServerEvents, useSession } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonLink, ButtonRow, Facts, Field, Input, Section, Segmented, Status } from "@/components/ui";
import { cancelPath, privacyPath, termsPath, withdrawPath, withdrawalInfoPath } from "@/features/contract/paths";
import { ClearnetLink, useLegalHref } from "@/features/legal/clearnet";
import { Loading, SettingsPage, useLoad } from "@/features/settings/common";
import type { Account } from "@/features/settings/types";
import { useLocale } from "@/i18n";
import { isOnion } from "@/lib/env";
import {
  STATUS_TONE, SUPPORT_MAX_EUR, SUPPORT_MIN_EUR, SUPPORT_PRESETS_EUR, billingError, changePaymentMethod, daysUntil, foundingPriceFor, intervalInline,
  intervalWord, money, planName, priceFor, pricesOfSub, startCheckout, startSupport, statusWord, termText, useBillingPlans, useResetOnReturn, validSupportEuros,
  yearlySaving,
} from "./billing";
import { useT } from "./i18n";
import { pricingPath } from "./paths";
import { NeedMore } from "./CustomPlan";
import { ChangePlanSection } from "./PlanChange";
import { DeclarationsSection } from "./PlanDeclarations";
import { BillingDetailsSection } from "./PlanCustomer";
import { InvoicesSection, PaymentMethodSection } from "./PlanPayment";
import type { BillingState, Interval, PlanGrant, Subscription, WithdrawalInfo } from "./types";
import "./plan.css";

/** This page's path, also on the clearnet site. */
const PLAN_PATH = "/settings/plan";

/** After the payment page: confirming (polling), confirmed, or still waiting after a minute. */
type Flow = "none" | "confirming" | "success" | "slow";

const POLL_MS = 2000;
const POLL_FOR_MS = 60_000;
const EVENTS = ["billing.changed"];

/** The server says the payment went through: never the ?checkout=success in the URL. */
function confirmed(b: BillingState): boolean {
  const s = b.subscription;
  if (s && (s.status === "active" || s.status === "trialing")) return true;
  return b.checkout?.state === "completed" && b.plan === b.checkout.plan;
}

/** A subscription that runs (it can be changed, cancelled, resumed). */
function running(s: Subscription | null): s is Subscription {
  return !!s && (s.status === "active" || s.status === "trialing" || s.status === "past_due" || s.status === "unpaid");
}

/**
 * /settings/plan — Plan & billing: the current plan and subscription,
 * upgrade (on the payment page, billing.ts), change plan or period with the
 * cost shown first, cancel and resume, the payment method, invoices and the
 * billing details. The payment page sends the visitor back to
 * ?checkout=success (then this page asks the server every 2 s for up to a
 * minute, and on every billing.changed event, until the subscription is
 * active) or ?payment_method=updated. On the Tor onion host the page only
 * shows the plan (nothing is bought or changed over Tor, the server refuses
 * it: onion_not_supported) and links to it on the clearnet site.
 */
export function PlanPage() {
  const t = useT();
  const { refresh } = useSession();
  const [params, setParams] = useSearchParams();
  const [flow, setFlow] = useState<Flow>(() => (params.get("checkout") === "success" ? "confirming" : "none"));
  const [pmUpdated] = useState(() => params.get("payment_method") === "updated");
  const [supported] = useState(() => params.get("support") === "thanks");
  // The outcome is read once; the address bar goes back to /settings/plan.
  useEffect(() => {
    if (!params.has("checkout") && !params.has("payment_method") && !params.has("support")) return;
    const next = new URLSearchParams(params);
    next.delete("checkout");
    next.delete("payment_method");
    next.delete("support");
    setParams(next, { replace: true });
  }, [params, setParams]);

  const [billing, setBilling] = useState<BillingState | null>(null);
  const [off, setOff] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // One request at a time; a call while one runs asks again once it is done.
  const loading = useRef({ running: false, again: false });
  const load = useCallback(async () => {
    const l = loading.current;
    if (l.running) { l.again = true; return; }
    l.running = true;
    try {
      do {
        l.again = false;
        try {
          setBilling(await api.get<BillingState>("/api/billing"));
          setError(null);
        } catch (e) {
          if (isApiError(e, "billing_not_configured")) setOff(true);
          else setError(errorMessage(e));
        }
      } while (l.again);
    } finally {
      l.running = false;
    }
  }, []);
  useEffect(() => { void load(); }, [load]);
  useServerEvents(() => { void load(); }, EVENTS);

  useEffect(() => {
    if (flow !== "confirming") return;
    const until = Date.now() + POLL_FOR_MS;
    const id = window.setInterval(() => {
      if (Date.now() >= until) setFlow(f => (f === "confirming" ? "slow" : f));
      else void load();
    }, POLL_MS);
    return () => window.clearInterval(id);
  }, [flow, load]);

  useEffect(() => {
    if ((flow === "confirming" || flow === "slow") && billing && confirmed(billing)) {
      setFlow("success");
      // The plan's quota is part of the session (GET /api/me).
      void refresh().catch(() => undefined);
    }
  }, [billing, flow, refresh]);

  // A change, cancel or resume answers with the new state; the quota may follow.
  const onState = useCallback((b: BillingState) => {
    setBilling(b);
    void refresh().catch(() => undefined);
  }, [refresh]);

  const title = t("settings.title");
  if (off) return <SettingsPage title={title}><PlanOff /></SettingsPage>;
  if (!billing) return <SettingsPage title={title}><Loading error={error} /></SettingsPage>;
  const sub = billing.subscription;
  if (isOnion()) {
    return (
      <SettingsPage title={title}>
        <DeclarationsSection items={billing.declarations ?? []} onChanged={() => void load()} />
        <CurrentPlan billing={billing} onState={onState} readOnly />
      </SettingsPage>
    );
  }
  return (
    <SettingsPage title={title}>
      <div aria-live="polite"><FlowNotice flow={flow} billing={billing} /></div>
      <DeclarationsSection items={billing.declarations ?? []} onChanged={() => { void load(); void refresh().catch(() => undefined); }} />
      <CurrentPlan billing={billing} onState={onState} />
      {!billing.grant && billing.trial?.enabled && billing.trial.eligible && <TrialSection days={billing.trial.days} onState={onState} />}
      {running(sub) && <WithdrawalSection sub={sub} />}
      {running(sub) && <ChangePlanSection sub={sub} onState={onState} />}
      {!running(sub) && !billing.teamSet && billing.canCheckout && billing.payOrigin && <Upgrade payOrigin={billing.payOrigin} foundingPrice={billing.foundingPrice === true} foundingLater={billing.foundingLater === true} />}
      {billing.hasCustomer && <PaymentMethodSection payOrigin={billing.payOrigin} updated={pmUpdated} />}
      {billing.hasCustomer && <InvoicesSection />}
      {billing.hasCustomer && <BillingDetailsSection />}
      {billing.payOrigin && <SupportSection payOrigin={billing.payOrigin} thanks={supported} />}
    </SettingsPage>
  );
}

function FlowNotice({ flow, billing }: { flow: Flow; billing: BillingState }) {
  const t = useT();
  switch (flow) {
    case "confirming":
      return (
        <Alert tone="info" icon="clock" className="pl-flow">
          <b>{t("checkout.confirming")}</b> {t("checkout.confirmingText")}
        </Alert>
      );
    case "success":
      return <Alert tone="info" icon="circle-check" className="pl-flow">{t("checkout.success", { plan: planName(billing.plan, billing.tierName) })}</Alert>;
    case "slow":
      return <Alert tone="warn" icon="clock" className="pl-flow">{t("checkout.slow")}</Alert>;
    default:
      return null;
  }
}

/** Runs one action at a time: busy and an error line for its section. */
function useAction() {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  useResetOnReturn(useCallback(() => setBusy(null), []));
  // keepBusy: the action leaves the page (payment page), the button stays busy.
  const run = async (key: string, fn: () => Promise<void>, keepBusy = false) => {
    setBusy(key);
    setError(null);
    try {
      await fn();
      if (!keepBusy) setBusy(null);
    } catch (e) {
      setBusy(null);
      setError(billingError(e));
    }
  };
  return { busy, error, run };
}

/** readOnly (the onion host): the plan and its dates, no buttons, the way to the clearnet site. */
function CurrentPlan({ billing, onState, readOnly = false }: { billing: BillingState; onState: (b: BillingState) => void; readOnly?: boolean }) {
  const t = useT();
  const locale = useLocale();
  const legalHref = useLegalHref();
  const toast = useToast();
  const confirm = useConfirm();
  const { busy, error, run } = useAction();
  const sub = billing.subscription;
  const live = running(sub);
  // Ends: a set end (cancel_at), or the period's end once cancelled for then.
  const ends = live ? (sub.cancelAt ?? (sub.cancelAtPeriodEnd ? sub.currentPeriodEnd : null)) : null;
  const renews = live && !ends ? sub.currentPeriodEnd : null;
  const per = sub?.interval === "year" ? t("price.perYear") : sub?.interval === "month" ? t("price.perMonth") : "";
  const payOrigin = readOnly ? "" : billing.payOrigin;
  // A yearly plan continues monthly after its first year: Stripe shows that as
  // a change to the same plan, monthly, at the period's end; it is not a downgrade.
  const tail = !!sub?.scheduled && sub.interval === "year" && sub.scheduled.interval === "month" && sub.scheduled.plan === sub.plan;

  const post = (key: string, path: string, body: object, done: (b: BillingState) => string) => run(key, async () => {
    const next = await api.post<BillingState>(path, body);
    onState(next);
    toast(done(next));
  });
  const endOf = (b: BillingState) => {
    const at = b.subscription?.cancelAt ?? b.subscription?.currentPeriodEnd;
    return at ? t.date(at, "longDate") : "";
  };
  const cancel = async () => {
    if (!live) return;
    const at = sub.currentPeriodEnd ? t.date(sub.currentPeriodEnd, "longDate") : "";
    if (!(await confirm({ title: t("settings.cancelTitle", { date: at }), body: t("settings.cancelBody"), ok: t("settings.cancelOk"), danger: true }))) return;
    void post("cancel", "/api/billing/cancel", {}, b => t("settings.canceled", { date: endOf(b) }));
  };
  const methodButton = payOrigin ? (
    <Button size="sm" icon="external" loading={busy === "pm"} disabled={!!busy && busy !== "pm"}
      onClick={() => void run("pm", () => changePaymentMethod(payOrigin), true)}>{t("pm.change")}</Button>
  ) : null;

  return (
    <Section title={t("settings.current")} icon="star" text={t("settings.currentText")}>
      <div className="pl-name">
        <b>{planName(billing.plan, billing.tierName)}</b>
        {sub && <Status tone={STATUS_TONE[sub.status] ?? "neutral"}>{statusWord(sub.status)}</Status>}
      </div>
      {sub ? (
        <Facts items={[
          ...(sub.amount > 0 ? [{ label: t("settings.price"), value: `${money(t, sub.amount, sub.currency)} ${per}${sub.founding ? ` · ${t("founding.title")}` : ""}`.trim() }] : []),
          ...(sub.interval && !(sub.amount > 0) ? [{ label: t("settings.interval"), value: intervalWord(sub.interval) }] : []),
          ...(renews && sub.status !== "past_due" ? [{ label: t("settings.renews"), value: t.date(renews, "longDate") }] : []),
          ...(ends ? [{ label: t("settings.ends"), value: t.date(ends, "longDate") }] : []),
        ]} />
      ) : billing.teamSet ? (
        <Alert icon="users">{t("settings.teamPlan")}</Alert>
      ) : (
        <p className="muted">{t("settings.free")}</p>
      )}
      {billing.grant && <GrantNotice grant={billing.grant} />}
      {sub && tail && <YearlyTail sub={sub} />}
      {sub?.scheduled && !tail && (
        <Alert tone="info" icon="calendar" stack className="pl-alert-actions">
          {t("settings.scheduled", { date: t.date(sub.scheduled.at, "longDate"), plan: planName(sub.scheduled.plan), interval: intervalInline(sub.scheduled.interval) })}
          {live && sub.interval && !readOnly && (
            <span className="pl-alert-btn">
              <Button size="sm" loading={busy === "undo"} disabled={!!busy && busy !== "undo"}
                onClick={() => void post("undo", "/api/billing/change", { plan: sub.plan, interval: sub.interval }, () => t("settings.undone"))}>
                {t("settings.undoScheduled")}
              </Button>
            </span>
          )}
        </Alert>
      )}
      {sub?.status === "past_due" && <Alert tone="warn" stack className="pl-alert-actions">{t("settings.pastDue")}{methodButton && <span className="pl-alert-btn">{methodButton}</span>}</Alert>}
      {sub?.status === "unpaid" && <Alert tone="error" stack className="pl-alert-actions">{t("settings.unpaid")}{methodButton && <span className="pl-alert-btn">{methodButton}</span>}</Alert>}
      {sub?.pendingUpdate && sub.status !== "past_due" && sub.status !== "unpaid" && (
        <Alert tone="warn" icon="clock" stack className="pl-alert-actions">{t("settings.pending")}{methodButton && <span className="pl-alert-btn">{methodButton}</span>}</Alert>
      )}
      {sub?.status === "incomplete" && <Alert tone="info">{t("settings.incomplete")}</Alert>}
      {sub && !billing.managed && <Alert icon="users">{t("settings.teamSet")}</Alert>}
      {error && <Alert tone="error">{error}</Alert>}
      {/* The largest plan, or one the team set: more only as a custom plan. */}
      {(billing.plan === "business_pro" || billing.teamSet) && <NeedMore />}
      {readOnly && (
        <p className="pl-onion">
          {t("onion.manage", { host: new URL(legalHref(PLAN_PATH)).host })}{" "}
          <a href={legalHref(PLAN_PATH)}>{legalHref(PLAN_PATH)}</a>
        </p>
      )}
      {!readOnly && <ButtonRow>
        {live && (ends
          ? <Button variant="primary" icon="refresh" loading={busy === "resume"} disabled={!!busy && busy !== "resume"}
              onClick={() => void post("resume", "/api/billing/resume", {}, () => t("settings.resumed"))}>{t("settings.resume")}</Button>
          : <Button variant="danger-ghost" loading={busy === "cancel"} disabled={!!busy && busy !== "cancel"} onClick={() => void cancel()}>{t("settings.cancel")}</Button>)}
        <ButtonLink to={pricingPath(locale)}>{t("settings.compare")}</ButtonLink>
      </ButtonRow>}
      <p className="pl-legal">
        <ClearnetLink to={cancelPath(locale)}>{t("legal.cancelHere")}</ClearnetLink>
        <ClearnetLink to={withdrawalInfoPath(locale)}>{t("legal.withdrawalInfo")}</ClearnetLink>
        <ClearnetLink to={termsPath(locale)}>{t("legal.terms")}</ClearnetLink>
      </p>
    </Section>
  );
}

/** A time-limited plan that applies now (the trial, a referral month): the days left and what follows. */
function GrantNotice({ grant }: { grant: PlanGrant }) {
  const t = useT();
  const vars = { days: t.number(daysUntil(grant.endsAt)), date: t.date(grant.endsAt, "longDate"), plan: planName(grant.plan) };
  const text = grant.source === "trial" ? t("grant.trial", vars) : grant.source === "referral" ? t("grant.referral", vars) : t("grant.admin", vars);
  return (
    <Alert tone="info" icon="clock" stack>
      <b>{text}</b> {t("grant.after")}
    </Alert>
  );
}

/** The 14-day Business trial (POST /api/billing/trial): no card, once per account. */
function TrialSection({ days, onState }: { days: number; onState: (b: BillingState) => void }) {
  const t = useT();
  const toast = useToast();
  const { busy, error, run } = useAction();
  return (
    <div id="trial">
      <Section title={t("trial.title", { days })} icon="zap" text={t("trial.text", { days })}>
        <p className="faint pl-notes">{t("trial.after")}</p>
        {error && <Alert tone="error">{error}</Alert>}
        <ButtonRow>
          <Button variant="primary" icon="zap" loading={busy === "trial"} disabled={!!busy}
            onClick={() => void run("trial", async () => {
              onState(await api.post<BillingState>("/api/billing/trial", {}));
              toast(t("trial.started"));
            })}>
            {t("trial.start", { days })}
          </Button>
        </ButtonRow>
      </Section>
    </div>
  );
}

/** "Ab 1. Dezember 2027 monatlich zu 25 €, monatlich kündbar." (the monthly price from the plans). */
function YearlyTail({ sub }: { sub: Subscription }) {
  const t = useT();
  const plans = useBillingPlans();
  const at = sub.scheduled ? t.date(sub.scheduled.at, "longDate") : "";
  const data = plans.state === "ok" ? plans.data : null;
  const plan = data?.plans.find(p => p.id === sub.plan);
  const monthly = plan ? priceFor(pricesOfSub(data, plan, sub), "month") : undefined;
  return (
    <Alert tone="info" icon="calendar">
      {monthly ? t("settings.yearlyTail", { date: at, price: money(t, monthly.amount, monthly.currency) }) : t("settings.yearlyTailNoPrice", { date: at })}
    </Alert>
  );
}

/**
 * The 14 days of the right of withdrawal (GET /api/billing/withdrawal): while
 * it is possible, the date it ends, the server's estimate of the refund and
 * the way to the public withdrawal function (/widerrufen, § 356a BGB).
 * Nothing shows when it is not possible or cannot be asked.
 */
function WithdrawalSection({ sub }: { sub: Subscription }) {
  const t = useT();
  const locale = useLocale();
  const [info, setInfo] = useState<WithdrawalInfo | null>(null);
  // Asked again when the subscription changes (a change, cancel, renewal).
  const key = [sub.plan, sub.interval, sub.status, sub.currentPeriodEnd ?? ""].join(":");
  useEffect(() => {
    const ctl = new AbortController();
    api.get<WithdrawalInfo>("/api/billing/withdrawal", { signal: ctl.signal }).then(
      setInfo,
      () => { if (!ctl.signal.aborted) setInfo(null); },
    );
    return () => ctl.abort();
  }, [key]);
  if (!info?.possible) return null;
  return (
    <Section title={t("wd.title")} icon="refresh" text={t("wd.text")}>
      <div className="pl-wd">
        {info.until && <p className="pl-wd-until"><b>{t("wd.until", { date: t.date(info.until, "longDate") })}</b></p>}
        <p>{t("wd.estimate", {
          refund: money(t, info.refund, info.currency), paid: money(t, info.paid, info.currency),
          daysUsed: t.number(info.daysUsed), daysInPeriod: t.number(info.daysInPeriod),
        })}</p>
        <p className="faint pl-notes">{t("wd.estimateNote")}</p>
      </div>
      <ButtonRow>
        <ButtonLink to={withdrawPath(locale)} variant="primary" icon="arrow-left">{t("wd.button")}</ButtonLink>
        <ButtonLink to={withdrawalInfoPath(locale)}>{t("legal.withdrawalInfo")}</ButtonLink>
      </ButtonRow>
    </Section>
  );
}

/** No subscription yet: choose a plan and period, then pay on the payment page. */
function Upgrade({ payOrigin, foundingPrice, foundingLater }: { payOrigin: string; foundingPrice: boolean; foundingLater: boolean }) {
  const t = useT();
  const plans = useBillingPlans();
  const [planId, setPlanId] = useState<string | null>(null);
  const [period, setPeriod] = useState<Interval>("month");
  const { busy, error, run } = useAction();

  const data = plans.state === "ok" ? plans.data : null;
  const paid = data?.enabled ? data.plans.filter(p => p.paid) : [];
  if (plans.state === "ok" && paid.length === 0) return null;
  const plan = paid.find(p => p.id === planId) ?? paid[0];
  const intervals = plan ? (["month", "year"] as const).filter(i => priceFor(plan, i)) : [];
  const chosen: Interval = intervals.includes(period) ? period : intervals[0] ?? "month";
  // While founding places are left, Business is bought at the founding price,
  // unless this account would not get it now (foundingPrice, from the server).
  const founding = plan && data?.pricesAvailable && foundingPrice ? foundingPriceFor(data, plan.id, chosen) : undefined;
  const price = founding ?? (plan && data?.pricesAvailable ? priceFor(plan, chosen) : undefined);
  const saving = plan && chosen === "year" && !founding ? yearlySaving(plan) : null;

  return (
    <Section title={t("settings.upgrade")} icon="zap" text={t("settings.upgradeText")}>
      {plans.state === "loading" && <Loading error={null} />}
      {plans.state === "error" && <Alert tone="error">{t("page.loadError")}</Alert>}
      {plan && (
        <>
          <div className="field pl-choice">
            <span className="label">{t("settings.plan")}</span>
            <Segmented name="pl-plan" label={t("settings.plan")} value={plan.id} onChange={setPlanId}
              options={paid.map(p => ({ value: p.id, label: planName(p.id, p.tierName) }))} />
          </div>
          {intervals.length > 1 && (
            <div className="field pl-choice">
              <span className="label">{t("interval.label")}</span>
              <Segmented<Interval> name="pl-period" label={t("interval.label")} value={chosen} onChange={setPeriod}
                options={intervals.map(i => ({ value: i, label: intervalWord(i) }))} />
            </div>
          )}
          <p className="pl-price">
            {price ? (
              <>
                <b>{money(t, price.amount, price.currency)}</b> {price.interval === "year" ? t("price.perYear") : t("price.perMonth")}
                {price.interval === "year" && (
                  <small>{saving
                    ? t("price.monthly", { amount: money(t, Math.round(price.amount / 12), price.currency), saving: money(t, saving.amount, saving.currency) })
                    : t("price.monthlyOnly", { amount: money(t, Math.round(price.amount / 12), price.currency) })}</small>
                )}
              </>
            ) : <span className="muted">{data?.pricesAvailable ? t("price.unknown") : t("page.pricesUnavailable")}</span>}
          </p>
          {plan && price && <p className="pl-term">{termText(t, founding && data?.founding ? { ...plan, prices: data.founding.prices } : plan, price.interval)}</p>}
          {founding && data?.founding && (
            <p className="pl-term"><b>{t("founding.card", { left: data.founding.left, limit: data.founding.limit })}</b> {t("founding.checkout")}</p>
          )}
          {!founding && foundingLater && plan && foundingPriceFor(data, plan.id, chosen) && <p className="pl-term faint">{t("founding.later")}</p>}
          {error && <Alert tone="error">{error}</Alert>}
          <ButtonRow>
            <Button variant="primary" icon="external" disabled={!price} loading={busy === "checkout"}
              onClick={() => { if (plan && price) void run("checkout", () => startCheckout(plan.id, price.interval, payOrigin), true); }}>
              {t("settings.continue")}
            </Button>
          </ButtonRow>
          <p className="faint pl-notes">{t("note.stripe")} {t("note.vat")} {t("terms.withdrawal")}</p>
        </>
      )}
    </Section>
  );
}

type SupportChoice = "5" | "10" | "25" | "other";

/** How long #support follows the sections loading above it, and what ends that early. */
const SUPPORT_FOLLOW_MS = 6000;
const USER_MOVES = ["wheel", "touchstart", "pointerdown", "keydown"] as const;

/**
 * Voluntary support (#support; the pricing page links here): a one-time
 * amount of whole euros, paid on the payment page. Nothing in return – no
 * plan, no limits, no perks – and not a donation (the words never say one).
 * The payment page sends the visitor back to ?support=thanks.
 */
function SupportSection({ payOrigin, thanks }: { payOrigin: string; thanks: boolean }) {
  const t = useT();
  const locale = useLocale();
  const { hash } = useLocation();
  const [choice, setChoice] = useState<SupportChoice>("10");
  const [other, setOther] = useState("");
  const { busy, error, run } = useAction();
  const anchor = useRef<HTMLDivElement>(null);
  // The sections above load their own data after this one mounts and push
  // it down (out of view, with the thanks): it stays at the top while they
  // settle, until the visitor scrolls, taps or types.
  useEffect(() => {
    const el = anchor.current;
    if (!el || (hash !== "#support" && !thanks)) return;
    const toIt = () => el.scrollIntoView({ block: "start" });
    toIt();
    const follow = new ResizeObserver(toIt);
    if (el.parentElement) follow.observe(el.parentElement);
    const stop = () => follow.disconnect();
    const timer = window.setTimeout(stop, SUPPORT_FOLLOW_MS);
    for (const e of USER_MOVES) window.addEventListener(e, stop, { passive: true });
    return () => {
      stop();
      window.clearTimeout(timer);
      for (const e of USER_MOVES) window.removeEventListener(e, stop);
    };
  }, [hash, thanks]);

  const typed = other.trim();
  const euros = choice === "other" ? (/^\d{1,3}$/.test(typed) ? Number(typed) : NaN) : Number(choice);
  const valid = validSupportEuros(euros);
  const amount = valid ? money(t, euros * 100, "eur") : "";

  return (
    <div id="support" ref={anchor} className="pl-support">
      <Section title={t("support.title")} icon="sparkles" text={t("support.text")}>
        {thanks && <Alert tone="info" icon="circle-check">{t("support.thanks")}</Alert>}
        <div className="field pl-choice">
          <span className="label">{t("support.amount")}</span>
          <Segmented<SupportChoice> name="pl-support" label={t("support.amount")} value={choice} onChange={setChoice}
            options={[
              ...SUPPORT_PRESETS_EUR.map(n => ({ value: String(n) as SupportChoice, label: money(t, n * 100, "eur") })),
              { value: "other", label: t("support.other") },
            ]} />
        </div>
        {choice === "other" && (
          <Field label={t("support.custom")} hint={typed && !valid ? t("support.invalid") : undefined} className="pl-support-other">
            <Input type="number" inputMode="numeric" min={SUPPORT_MIN_EUR} max={SUPPORT_MAX_EUR} step={1} value={other}
              onChange={e => setOther(e.target.value)} aria-invalid={!!typed && !valid} autoFocus />
          </Field>
        )}
        <p className="pl-term">{t("support.notice")}</p>
        {error && <Alert tone="error">{error}</Alert>}
        <ButtonRow>
          <Button variant="primary" icon="external" disabled={!valid} loading={busy === "support"}
            onClick={() => { if (valid) void run("support", () => startSupport(euros, payOrigin), true); }}>
            {valid ? t("support.button", { amount }) : t("support.buttonEmpty")}
          </Button>
        </ButtonRow>
        <p className="faint pl-notes">{t("support.refund")} {t("note.stripe")}</p>
        <p className="pl-legal">
          <ClearnetLink to={termsPath(locale)}>{t("legal.terms")}</ClearnetLink>
          <ClearnetLink to={privacyPath(locale)}>{t("legal.privacy")}</ClearnetLink>
        </p>
      </Section>
    </div>
  );
}

/** Billing is not configured on this server: only the plan's name (from /api/account). */
function PlanOff() {
  const t = useT();
  const { data, error } = useLoad<Account>("/api/account");
  if (!data) return <Loading error={error} />;
  return (
    <Section title={t("settings.current")} icon="star" text={t("settings.notConfigured")}>
      <div className="pl-name"><b>{data.tier.name}</b></div>
    </Section>
  );
}

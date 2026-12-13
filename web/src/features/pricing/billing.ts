// Shared helpers of paid plans: names, prices, the way to the payment pages
// and the errors of /api/billing/*. Used by the pricing page, Settings → Plan
// & billing and the admin's billing panels.
//
// Payments run on a separate origin (payOrigin, e.g. https://pay.uplance.email)
// that embeds Stripe; this app never loads Stripe.js (the CSP stays
// connect-src 'self'). The server hands out a single-use pay link, and the
// browser goes there only if it is on that origin.

import { useEffect, useState } from "react";
import { api, isApiError } from "@/api";
import type { Formatters } from "@/i18n";
import { t as liveT } from "./i18n";
import { payOriginOf } from "./payOrigin";
import type { BillingPlans, Interval, Plan, Price, Subscription, SubscriptionStatus } from "./types";
import type { StatusTone } from "@/components/ui";

/** Where Stripe shows an invoice (hosted page and PDF). */
const INVOICE_PREFIXES = ["https://invoice.stripe.com/", "https://pay.stripe.com/"];

const KNOWN_PLANS = ["free", "business", "business_pro"] as const;
type KnownPlan = (typeof KNOWN_PLANS)[number];
const isKnown = (id: string): id is KnownPlan => (KNOWN_PLANS as readonly string[]).includes(id);

/** "Free", "Business", "Business Pro"; any other plan by its tier name (else its key). */
export function planName(id: string, tierName?: string): string {
  return isKnown(id) ? liveT(`plan.${id}`) : tierName || id;
}

/** The plan's one-line description, if it is one of ours. */
export function planText(id: string): string | null {
  return isKnown(id) ? liveT(`plan.${id}.text`) : null;
}

export const STATUS_TONE: Record<SubscriptionStatus, StatusTone> = {
  active: "ok", trialing: "ok", past_due: "warn", unpaid: "danger", canceled: "neutral",
  incomplete: "warn", incomplete_expired: "neutral", paused: "neutral",
};

/** A subscription state in words; an unknown one as it came. */
export function statusWord(s: string): string {
  return s in STATUS_TONE ? liveT(`status.${s as SubscriptionStatus}`) : s;
}

export function intervalWord(i: string): string {
  return i === "month" ? liveT("interval.month") : i === "year" ? liveT("interval.year") : i;
}

/** The interval inside a sentence (lowercase in German). */
export function intervalInline(i: string): string {
  return i === "month" ? liveT("interval.monthIn") : i === "year" ? liveT("interval.yearIn") : i;
}

/** A field code of the server (tax_id_invalid, …) in words; never raw text from Stripe. */
export function fieldMessage(code: string): string {
  switch (code) {
    case "tax_id_invalid": return liveT("field.tax_id_invalid");
    case "address_invalid": return liveT("field.address_invalid");
    case "email_invalid": return liveT("field.email_invalid");
    case "country_invalid": return liveT("field.country_invalid");
    default: return liveT("field.value_invalid");
  }
}

// ---------------------------------------------------------------- money

/** The currency's minor-unit digits (2 for EUR, 0 for JPY). */
function digitsOf(currency: string): number {
  try {
    return new Intl.NumberFormat("en", { style: "currency", currency }).resolvedOptions().maximumFractionDigits ?? 2;
  } catch {
    return 2;
  }
}

/** 2500 "eur" → "25 €" (de) / "€25" (en); cents only when there are some. */
export function money(f: Pick<Formatters, "number">, amount: number, currency: string): string {
  const cur = (currency || "eur").toUpperCase();
  const digits = digitsOf(cur);
  const value = amount / 10 ** digits;
  const shown = Number.isInteger(value) ? 0 : digits;
  try {
    return f.number(value, { style: "currency", currency: cur, minimumFractionDigits: shown, maximumFractionDigits: shown });
  } catch {
    return `${f.number(value, { minimumFractionDigits: shown, maximumFractionDigits: shown })} ${cur}`;
  }
}

export function priceFor(plan: Plan, interval: Interval): Price | undefined {
  return plan.prices.find(p => p.interval === interval);
}

/** What paying yearly saves against twelve monthly payments; null without both prices. */
export function yearlySaving(plan: Plan): { amount: number; share: number; currency: string } | null {
  const m = priceFor(plan, "month");
  const y = priceFor(plan, "year");
  if (!m || !y || m.currency.toLowerCase() !== y.currency.toLowerCase() || m.amount <= 0) return null;
  const amount = m.amount * 12 - y.amount;
  return amount > 0 ? { amount, share: amount / (m.amount * 12), currency: y.currency } : null;
}

/**
 * The term of a price in words, as the payment page says it: a yearly price
 * runs one year, then the contract continues monthly at the monthly price
 * ("Erstes Jahr 250 €, danach monatlich 25 €, monatlich kündbar").
 */
export function termText(f: Pick<Formatters, "number">, plan: Plan, interval: Interval): string {
  if (interval === "month") return liveT("price.monthTerm");
  const y = priceFor(plan, "year");
  if (!y) return "";
  const m = priceFor(plan, "month");
  const yearly = money(f, y.amount, y.currency);
  return m ? liveT("price.yearTerm", { yearly, monthly: money(f, m.amount, m.currency) }) : liveT("price.yearTermNoMonthly", { yearly });
}

/**
 * plan with the founding prices when sub is a founding subscription staying
 * on that plan (its interval switches and yearly tail keep the founding
 * price), else plan itself.
 */
export function pricesOfSub(data: BillingPlans | null | undefined, plan: Plan, sub: Subscription | null | undefined): Plan {
  const f = data?.founding;
  return sub?.founding && f && f.plan === plan.id && sub.plan === plan.id && f.prices.length > 0 ? { ...plan, prices: f.prices } : plan;
}

/** "17 %" / "17%". */
export function percent(f: Pick<Formatters, "number">, share: number): string {
  return f.number(share, { style: "percent", maximumFractionDigits: 0 });
}

// ---------------------------------------------------------------- loading

export type PlansState = { state: "loading" } | { state: "error" } | { state: "ok"; data: BillingPlans };

/** GET /api/billing/plans (public). */
export function useBillingPlans(): PlansState {
  const [s, setS] = useState<PlansState>({ state: "loading" });
  useEffect(() => {
    const ctl = new AbortController();
    api.get<BillingPlans>("/api/billing/plans", { signal: ctl.signal }).then(
      data => setS(validPlans(data) ? { state: "ok", data } : { state: "error" }),
      () => { if (!ctl.signal.aborted) setS({ state: "error" }); },
    );
    return () => ctl.abort();
  }, []);
  return s;
}

function validPlans(x: unknown): x is BillingPlans {
  const b = x as BillingPlans;
  return !!b && typeof b === "object" && Array.isArray(b.plans) && b.plans.every(p => !!p && typeof p.id === "string" && !!p.limits && Array.isArray(p.prices));
}

// ---------------------------------------------------------------- payments

/** The pay link did not point to the payment origin: nothing was opened. */
export class RedirectRefused extends Error {}

/** The server's daily limit of support payments (429 for purpose "support"). */
export class SupportLimit extends Error {}

/** An https origin (http on a loopback host only while this app runs on http), or "" for anything else. */
function originOf(url: string): string {
  return payOriginOf(url, window.location.protocol);
}

type PayLink =
  | { purpose: "checkout"; plan: string; interval: Interval }
  | { purpose: "payment_method" }
  | { purpose: "support"; amount: number };

/** Voluntary support: whole euros from 3 to 500 (the server checks it again). */
export const SUPPORT_MIN_EUR = 3;
export const SUPPORT_MAX_EUR = 500;
export const SUPPORT_PRESETS_EUR = [5, 10, 25] as const;

export function validSupportEuros(n: number): boolean {
  return Number.isInteger(n) && n >= SUPPORT_MIN_EUR && n <= SUPPORT_MAX_EUR;
}

/** Asks for a single-use pay link and goes there, if it is on payOrigin. Throws ApiError or RedirectRefused. */
async function goPay(body: PayLink, payOrigin: string): Promise<void> {
  const want = originOf(payOrigin);
  if (!want) throw new RedirectRefused("no payment origin");
  const res = await api.post<{ url: string }>("/api/billing/pay-link", body);
  const url = typeof res?.url === "string" ? res.url : "";
  if (!url || originOf(url) !== want) throw new RedirectRefused("not the payment origin");
  window.location.assign(url);
}

/** Buys a plan on the payment page. */
export function startCheckout(plan: string, interval: Interval, payOrigin: string): Promise<void> {
  return goPay({ purpose: "checkout", plan, interval }, payOrigin);
}

/** A voluntary support payment of whole euros on the payment page (nothing in return). */
export function startSupport(euros: number, payOrigin: string): Promise<void> {
  if (!validSupportEuros(euros)) return Promise.reject(new RangeError("support amount"));
  return goPay({ purpose: "support", amount: euros * 100 }, payOrigin).catch((e: unknown) => {
    if (isApiError(e, "rate_limited")) throw new SupportLimit("support limit");
    throw e;
  });
}

/** Changes the saved payment method on the payment page. */
export function changePaymentMethod(payOrigin: string): Promise<void> {
  return goPay({ purpose: "payment_method" }, payOrigin);
}

/** An invoice link from Stripe, or undefined for anything else. */
export function invoiceHref(url: string): string | undefined {
  return INVOICE_PREFIXES.some(p => url.startsWith(p)) ? url : undefined;
}

/** internal/billing Trial*: why the trial cannot start (409 trial_<reason>). */
const TRIAL_REASONS = ["disabled", "used", "too_new", "paying", "paid_before", "team_set", "grant_active", "mailbox"] as const;
const ERROR_CODES = ["already_subscribed", "stripe_unavailable", "billing_not_configured", "no_customer", "no_subscription", "same_plan", "onion_not_supported", "billing_not_ready", "support_unavailable"] as const;

/** A sentence for an error of /api/billing/* in the current language. */
export function billingError(e: unknown): string {
  if (e instanceof RedirectRefused) return liveT("err.redirect");
  if (e instanceof SupportLimit) return liveT("err.supportLimit");
  for (const code of ERROR_CODES) if (isApiError(e, code)) return liveT(`err.${code}`);
  if (isApiError(e) && e.code.startsWith("trial_")) {
    const reason = e.code.slice(6);
    return (TRIAL_REASONS as readonly string[]).includes(reason) ? liveT(`err.trial.${reason as (typeof TRIAL_REASONS)[number]}`) : liveT("err.trial");
  }
  if (isApiError(e, "validation_failed")) {
    const text = Object.values(e.fields ?? {}).map(fieldMessage).join(" ");
    if (text) return text;
  }
  return liveT.error(e);
}

/**
 * A button that navigated to the payment page stays busy; when the browser brings the
 * page back from its back/forward cache, clear it.
 */
export function useResetOnReturn(reset: () => void) {
  useEffect(() => {
    const onShow = (e: PageTransitionEvent) => { if (e.persisted) reset(); };
    window.addEventListener("pageshow", onShow);
    return () => window.removeEventListener("pageshow", onShow);
  }, [reset]);
}

/**
 * The founding price of plan for interval while places are left (the
 * checkout then uses it by itself); undefined otherwise.
 */
export function foundingPriceFor(data: BillingPlans | null | undefined, planId: string, interval: Interval): Price | undefined {
  const f = data?.founding;
  if (!f || f.left <= 0 || f.plan !== planId) return undefined;
  return f.prices.find(p => p.interval === interval);
}

/** Whole days from now until at (at least 0), rounded up. */
export function daysUntil(at: string): number {
  return Math.max(0, Math.ceil((new Date(at).getTime() - Date.now()) / 86_400_000));
}

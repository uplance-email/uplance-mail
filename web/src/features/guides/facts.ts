// Uplance Mail's own numbers on the guides: the plans' limits and prices,
// live from GET /api/billing/plans (the same source as the pricing page), so
// a tier edited on /admin/tiers shows here too. Until the answer is there,
// or if it fails, the plans of docs/BILLING.md stand in, so the page (and a
// search engine's copy of it) is never empty.

import { money, priceFor, useBillingPlans } from "@/features/pricing/billing";
import type { Plan } from "@/features/pricing/types";
import type { Formatters } from "@/i18n";

const GiB = 1024 ** 3;

type Limits = { quotaBytes: number; maxDomains: number; maxAliases: number; maxMailboxes: number };
type Paid = Limits & { month: number | null; year: number | null; currency: string };

export type Facts = {
  free: Limits;
  /** null: this server sells no plans (billing off). */
  business: Paid | null;
  businessPro: Paid | null;
};

/** docs/BILLING.md "Plans" (minor units: 2500 = 25 €). */
export const FALLBACK: Facts = {
  free: { quotaBytes: 5 * GiB, maxDomains: 3, maxAliases: 20, maxMailboxes: 10 },
  business: { quotaBytes: 100 * GiB, maxDomains: 25, maxAliases: 500, maxMailboxes: 25, month: 2500, year: 25000, currency: "eur" },
  businessPro: { quotaBytes: 250 * GiB, maxDomains: 25, maxAliases: 500, maxMailboxes: -1, month: 6900, year: 69000, currency: "eur" },
};

export function useFacts(): Facts {
  const s = useBillingPlans();
  if (s.state !== "ok") return FALLBACK;
  const { data } = s;
  const find = (id: string) => data.plans.find(p => p.id === id);
  const limits = (p: Plan): Limits => ({ quotaBytes: p.limits.quotaBytes, maxDomains: p.limits.maxDomains, maxAliases: p.limits.maxAliases,
    maxMailboxes: p.limits.maxMailboxes });
  const paid = (id: string, fb: Paid | null): Paid | null => {
    if (!data.enabled) return null;
    const p = find(id);
    if (!p) return null;
    const live = data.pricesAvailable;
    const m = live ? priceFor(p, "month") : undefined;
    const y = live ? priceFor(p, "year") : undefined;
    return {
      ...limits(p),
      // Prices Stripe could not be asked for right now: the documented ones.
      month: live ? m?.amount ?? null : fb?.month ?? null,
      year: live ? y?.amount ?? null : fb?.year ?? null,
      currency: (live ? m?.currency ?? y?.currency : undefined) ?? fb?.currency ?? data.currency,
    };
  };
  const free = find("free");
  return {
    free: free ? limits(free) : FALLBACK.free,
    business: paid("business", FALLBACK.business),
    businessPro: paid("business_pro", FALLBACK.businessPro),
  };
}

/** "5 GB" for a whole number of units (binary, as the server counts; as on the pricing page), else f.bytes. */
export function size(f: Formatters, n: number, unlimited: string): string {
  if (n <= 0) return unlimited;
  for (const [unit, b] of [["TB", 1024 ** 4], ["GB", GiB], ["MB", 1024 ** 2]] as const) {
    if (n >= b && n % b === 0) return `${f.number(n / b)} ${unit}`;
  }
  return f.bytes(n);
}

/** A plan's price, or "–" when there is none. */
export function price(f: Pick<Formatters, "number">, amount: number | null, currency: string): string {
  return amount == null ? "–" : money(f, amount, currency);
}

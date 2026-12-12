// Mirrors the staff DTOs of internal/billing (paid plans through Stripe).
// Amounts in minor units (2500 = 25,00 €).

import type { Price } from "@/features/pricing/types";

export type AdminSubscription = {
  id: string;
  plan: string;
  status: string;
  interval: string;
  currentPeriodEnd: string | null;
  cancelAtPeriodEnd: boolean;
  cancelAt: string | null;
  updatedAt: string;
};

export type BillingRisk = {
  kind: "dispute" | "refund" | "fraud_warning";
  objectId: string;
  amount: number;
  currency: string;
  reason: string;
  at: string;
};

/** GET/PUT /api/admin/users/{id}/billing (team; 403 by rank, 404 when billing is off). */
export type UserBilling = {
  customerId: string;
  /** The customer in Stripe's dashboard; "" if none. */
  dashboardUrl: string;
  /** The plan follows the Stripe subscription (a manual tier change turns it off). */
  managed: boolean;
  appliedTier: string;
  /** The viewer may switch managed (administrators). */
  canManage: boolean;
  subscriptions: AdminSubscription[];
  risks: BillingRisk[];
};

/** GET /api/admin/billing (administrators; 404 when billing is off). */
export type BillingOverview = {
  configured: boolean;
  mode: "test" | "live" | "";
  lastEventAt: string | null;
  plans: { plan: string; productId: string; tierExists: boolean; prices: Price[] }[];
  subscriptions: { active: number; trialing: number; pastDue: number; unpaid: number; canceled: number };
  /** Voluntary support payments of the last 30 days (sum in minor units); missing from older servers. */
  support?: { available: boolean; productId: string; count: number; sum: number; currency: string };
  /** Founding price places (missing from older servers). */
  founding?: { limit: number; reserved: number; held: number; consumed: number; ended: number; left: number };
  foundingPrices?: Price[];
  /** The 14-day Business trial: the switch and how many ran. */
  trial?: { enabled: boolean; active: number; total: number };
  problems: string[];
};

// Mirrors the DTOs of internal/billing (paid plans through Stripe). Amounts
// are in minor units (2500 = 25,00 €); count limits: -1 = unlimited; quota
// 0 = unlimited.

export type Interval = "month" | "year";

export type Price = { interval: Interval; amount: number; currency: string };

export type PlanLimits = {
  quotaBytes: number;
  sendPerHour: number;
  sendPerDay: number;
  maxRcpts: number;
  maxDomains: number;
  maxAliases: number;
  /** Team mailboxes on the account's own domains; they share its storage. */
  maxMailboxes: number;
  /** Booking pages (internal/booking); missing on servers before booking pages. */
  maxBookingPages?: number;
};

/** One plan of GET /api/billing/plans. id is "free" for the default tier, else the plan key. */
export type Plan = {
  id: string;
  tierName: string;
  paid: boolean;
  /** May use a bulk sending pool after the owner's approval (docs/BULK.md). */
  bulkEligible: boolean;
  limits: PlanLimits;
  /** [] for free plans, and while prices are unknown. */
  prices: Price[];
};

/** GET /api/billing/plans (public). */
export type BillingPlans = {
  /** false: billing is not configured on this server; only the free plan is listed. */
  enabled: boolean;
  currency: string;
  /** false: the plans are listed but Stripe could not be asked for prices right now. */
  pricesAvailable: boolean;
  /** Where payments run (https://pay.uplance.email); "" when buying is off. */
  payOrigin: string;
  plans: Plan[];
  /** The contact for a custom plan (instance settings sales.*); missing on older servers. */
  sales?: Sales;
  /** The founding price for the first Business subscriptions; null/missing when there is none. */
  founding?: FoundingOffer | null;
  /** The 14-day Business trial; missing on older servers. */
  trial?: { enabled: boolean; days: number };
};

/** The founding offer (internal/billing/founding.go): kept while the subscription stays on Business. */
export type FoundingOffer = { plan: string; limit: number; left: number; prices: Price[] };

/** A time-limited plan that applies now (store/grants.go): the trial, a month for a paid referral. */
export type PlanGrant = { source: "trial" | "referral" | "admin"; plan: string; startsAt: string; endsAt: string };

/** Whether the account can start the 14-day Business trial; reason "" = it can. */
export type TrialInfo = {
  enabled: boolean;
  eligible: boolean;
  reason: "" | "disabled" | "used" | "too_new" | "paying" | "paid_before" | "team_set" | "grant_active" | "admin" | "unavailable";
  days: number;
};

/** "" = no booking page / no address. */
export type Sales = { bookingUrl: string; email: string };

export type SubscriptionStatus =
  | "active" | "trialing" | "past_due" | "unpaid" | "canceled" | "incomplete" | "incomplete_expired" | "paused";

export type Subscription = {
  plan: string;
  status: SubscriptionStatus;
  interval: Interval | "";
  /** What each period costs, in minor units. */
  amount: number;
  currency: string;
  currentPeriodEnd: string | null;
  cancelAtPeriodEnd: boolean;
  cancelAt: string | null;
  /** An upgrade waits for its payment. */
  pendingUpdate: boolean;
  /** A downgrade or shorter period that starts at the period's end. */
  scheduled: null | { plan: string; interval: Interval; at: string };
  /** Runs at the founding price, which a switch of interval and the monthly continuation after a year keep. */
  founding?: boolean;
};

/** GET /api/billing (the signed-in user). 404 billing_not_configured when billing is off. */
export type BillingState = {
  /** The plan key, or the tier name for a tier without a plan. */
  plan: string;
  tierName: string;
  /** false: the team set the plan by hand; the subscription does not change it. */
  managed: boolean;
  /**
   * A plan other than the default that no subscription pays for or that the
   * team set by hand (a custom plan, Business assigned on the admin page):
   * shown as set by the team, with the custom-plan contact, no checkout.
   */
  teamSet?: boolean;
  subscription: Subscription | null;
  hasCustomer: boolean;
  canCheckout: boolean;
  checkout: null | { state: "pending" | "completed"; plan: string; interval: string; startedAt: string };
  /** The payment pages' origin; pay links must point there. */
  payOrigin: string;
  /** Declarations made for this account without signing in, waiting for the holder. */
  declarations?: OpenDeclaration[];
  /** A time-limited plan that applies now; plan/tierName stay the account's own plan. */
  grant?: PlanGrant | null;
  /** The 14-day Business trial; missing on older servers. */
  trial?: TrialInfo | null;
  /** A Business checkout of this account would get the founding price now (the rule checkout applies). */
  foundingPrice?: boolean;
  /** Only the daily limit on unpaid founding checkouts keeps it from the founding price; lifted within 24 hours. */
  foundingLater?: boolean;
};

/** A withdrawal or cancellation from the public forms that waits for the account holder. */
export type OpenDeclaration = {
  reference: string;
  kind: "withdrawal" | "cancellation";
  receivedAt: string;
  declaration: string;
  /** Cancellation: goes through then unless rejected. */
  autoAt?: string;
  /** Withdrawal: lapses then without confirmation. */
  lapsesAt?: string;
};

/** POST /api/billing/preview: what a change costs and when it starts. */
export type ChangePreview = {
  /** now: an upgrade, charged at once (prorated); period_end: starts at effectiveAt. */
  when: "now" | "period_end";
  /** Charged now (when "now"), else the next renewal's amount. */
  amountDue: number;
  currency: string;
  effectiveAt: string | null;
  /** The new plan's price per period. */
  amount: number;
  interval: string;
};

/**
 * GET /api/billing/withdrawal: may the running subscription still be withdrawn
 * from (14 days from the conclusion), and the server's estimate of the refund
 * (what was paid minus the days used). Amounts in minor units.
 */
export type WithdrawalInfo = {
  possible: boolean;
  until: string | null;
  paid: number;
  refund: number;
  currency: string;
  daysUsed: number;
  daysInPeriod: number;
};

/** GET /api/billing/invoices. */
export type Invoice = {
  id: string;
  number: string;
  createdAt: string;
  total: number;
  amountPaid: number;
  currency: string;
  status: "paid" | "open" | "void" | "uncollectible" | "draft";
  hostedUrl: string;
  pdfUrl: string;
};

/** GET /api/billing/payment-method (live from Stripe, not stored). */
export type PaymentMethod = { type: string; brand: string; last4: string; expMonth: number; expYear: number };

/** GET/PUT /api/billing/customer: invoice details, sent to Stripe, never stored by us. */
export type CustomerDetails = {
  name: string;
  email: string;
  address: { line1: string; line2: string; postalCode: string; city: string; state: string; country: string };
  taxId: null | { type: string; value: string };
};

// Mirrors internal/referral/api.go.

export type ReferralCounts = { pending: number; qualified: number; refused: number; revoked: number; earnedBytes: number };

export type ReferralStatus = "" | "pending" | "qualified" | "refused" | "revoked";

/** GET /api/admin/users/{id}/referral: who invited the account, counts of its own invitations. */
export type UserReferral = {
  referredBy: { id: number; email: string } | null;
  status: ReferralStatus;
  reason: string;
  receivedBytes: number;
  signedUpAt: string | null;
  decidedAt: string | null;
  asReferrer: ReferralCounts;
  blocked: boolean;
  hasCode: boolean;
  bonusBytes: number;
  /** The account's own invitations, newest first (at most 100); they do not name the invited accounts. */
  referrals: ReferralRow[];
};

/** One invitation of a referrer; revocable by id (POST /api/admin/referrals/{id}/revoke). */
export type ReferralRow = {
  id: number;
  status: Exclude<ReferralStatus, "">;
  reason: string;
  createdAt: string;
  decidedAt: string | null;
  referrerBytes: number;
  referredBytes: number;
  referredDeleted: boolean;
};

/** GET /api/admin/referral. */
export type ReferralSettings = {
  enabled: boolean;
  referrerBytes: number;
  referredBytes: number;
  referrerCapBytes: number;
  qualifyDays: number;
  perReferrerDay: number;
  totals: ReferralCounts;
};

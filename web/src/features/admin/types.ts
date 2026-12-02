// Mirrors the DTOs of internal/admin. Count limits: -1 = unlimited; quota 0 = unlimited.

import type { StaffRole } from "@/api";
import type { Sending } from "./pools/types";

export type Stats = {
  users: number;
  admins: number;
  suspended: number;
  domains: number;
  platformDomains: number;
  userDomains: number;
  verifiedDomains: number;
  addresses: number;
  messages: number;
  storageBytes: number;
  blobBytes: number;
  signupsToday: number;
  signups7d: number;
  signupEnabled: boolean;
  /** Outside forwards kept at the upgrade that wait for a decision (ForwardReviewSection). */
  forwardReviews: number;
  /** Accounts still on sign-in v1 that switch at their next web sign-in (exempt ones left out; docs/E2EE.md, "Retiring v1"). */
  signInV1: number;
};

/** An outside forward kept at the upgrade without a confirmation (GET /api/admin/forward-reviews). */
export type ForwardReview = {
  addressId: number;
  address: string;
  domainId: number;
  target: string;
  /** Removing it deletes the address: no mailbox, no other forward. */
  lastDestination: boolean;
};

export type AdminUser = {
  id: number;
  email: string;
  displayName: string;
  /** Canonical account number (34 chars, no spaces). */
  accountNumber: string;
  accountNumberConfirmed: boolean;
  /** Admin or owner (kept for older readers; staffRole says which). */
  isAdmin: boolean;
  /** The team role ("" for customers; internal/store/staff.go). */
  staffRole: StaffRole;
  status: "active" | "suspended";
  quotaBytes: number;
  /** Bonus storage inside quotaBytes (referral program); a typed quota is the base. */
  quotaBonusBytes?: number;
  usedBytes: number;
  tierId: number;
  tierName: string;
  sendPerHour: number | null;
  sendPerDay: number | null;
  createdAt: string;
  lastLoginAt: string | null;
  /** Has an active key: the mail is stored encrypted (docs/E2EE.md). */
  encrypted: boolean;
  /** Made by someone else and still without a password (the setup link was not used yet). */
  setupPending: boolean;
  /** The latest accepted terms of use (detail only): version and time; "" / null when not recorded. */
  termsVersion?: string;
  termsAcceptedAt?: string | null;
};

export type UserLimits = { sendPerHour: number; sendPerDay: number; maxRcpts: number; maxDomains: number; maxAliases: number };

export type AdminAddress = { id: number; email: string; kind: string; forwards: string[]; enabled: boolean };

export type AdminDomain = {
  id: number;
  name: string;
  displayName: string;
  kind: "platform" | "user";
  ownerUserId: number;
  ownerEmail: string;
  signupOpen: boolean;
  verified: boolean;
  dkim: boolean;
  mailboxes: number;
  aliases: number;
  dnsStatus: string;
  createdAt: string;
  verifiedAt: string | null;
};

export type AuditEntry = {
  id: number;
  at: string;
  userId: number;
  userEmail: string;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
};

export type UserDetail = {
  user: AdminUser;
  limits: UserLimits;
  addresses: AdminAddress[];
  domains: AdminDomain[];
  mailboxes: number;
  messages: number;
  audit: AuditEntry[];
  /** Hide-my-email aliases: counts only (the addresses are not listed). limit -1 = unlimited. */
  hideAliases: { active: number; total: number; limit: number };
  /** Sending pool, trusted flag, suppression list (pools/types.ts, docs/BULK.md). */
  sending: Sending;
  /** Documents required before a team role without a countersigned signature of their current version ("Title (v2)"). */
  missingDocuments: string[];
};

export type Tier = {
  id: number;
  name: string;
  isDefault: boolean;
  quotaBytes: number;
  sendPerHour: number;
  sendPerDay: number;
  maxRcpts: number;
  maxDomains: number;
  maxAliases: number;
  maxMailboxes: number;
  /** Active hide-my-email aliases per user (internal/aliases); -1 = unlimited. */
  maxHideAliases: number;
  /** Booking pages per user (internal/booking); -1 = unlimited. */
  maxBookingPages: number;
  /** Sending pool of the tier's users ("" = the main address; docs/BULK.md). */
  sendPool: string;
  users: number;
  createdAt: string;
};

/** One person on the team (GET /api/admin/team). */
export type TeamMember = {
  id: number;
  email: string;
  displayName: string;
  role: Exclude<StaffRole, "">;
  status: "active" | "suspended";
  /** Two-factor sign-in is on (staff need it while the instance requires it). */
  twoFactor: boolean;
  lastLoginAt: string | null;
  /** Required documents without a countersigned signature of their current version (docs/TEAM.md). */
  missingDocuments?: string[];
};

export type ReservedName = { name: string; reason: string; createdAt: string };

export type InstanceSettings = {
  signupEnabled: boolean;
  /** The web sign-in still accepts email addresses besides account numbers. */
  webEmailLogin: boolean;
  /** Number of accounts. */
  users: number;
  /** Accounts that have not confirmed their account number yet. */
  unconfirmedNumbers: number;
  /** Where postmaster@ and abuse@ of the platform domains go (delivery.role_addresses). */
  roleAddresses: { mode: RoleAddressMode; addresses: string[] };
  /** The custom plan contact as stored (sales.booking_url, sales.email; "" = none / the default); missing on older servers. */
  sales?: { bookingUrl: string; email: string };
  /** What an empty sales.email stands for. */
  salesEmailDefault?: string;
};

export type RoleAddressMode = "admins" | "off" | "list";

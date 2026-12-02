// Mirrors of internal/accounts DTOs (/api/account/*, /api/settings/*).

export type Account = {
  id: number;
  email: string;
  /** Optional; "" = show only the address. */
  displayName: string;
  /** Canonical account number (34 chars, no spaces). */
  accountNumber: string;
  accountNumberConfirmed: boolean;
  isAdmin: boolean;
  createdAt: string;
  recoveryEmail: string;
  recoveryEmailPending: string;
  quotaBytes: number;
  usedBytes: number;
  tier: { name: string; sendPerHour: number; sendPerDay: number; maxRcpts: number };
};

export type SessionRow = { id: string; current: boolean; createdAt: string; lastSeenAt: string; userAgent: string };

/** What an app password signs in to. */
export type AppScope = "imap" | "smtp" | "dav";
export const APP_SCOPES: AppScope[] = ["imap", "smtp", "dav"];

export type AppPassword = { id: number; name: string; scopes?: AppScope[]; createdAt: string; lastUsedAt: string | null };

export type Storage = {
  usedBytes: number;
  quotaBytes: number;
  mailboxes: Array<{ id: number; name: string; specialUse: string; messages: number; bytes: number }>;
};

/** hidden: a hide-my-email alias (managed on /settings/aliases). */
export type SendAs = { addresses: Array<{ email: string; kind: string; hidden: boolean }>; domains: string[] };

/** Mirrors of internal/aliases DTOs (/api/aliases). */
export type Alias = {
  id: number;
  email: string;
  label: string;
  enabled: boolean;
  /** Blocked for sending after spam or bounce limits; it still receives mail. */
  sendBlocked?: boolean;
  received: number;
  lastReceivedAt: string | null;
  createdAt: string;
};
/** limit -1 = unlimited; domains are where new aliases can go. */
export type AliasList = { items: Alias[]; active: number; limit: number; domains: string[]; defaultDomain: string };

export type Identity = { id: number; email: string; displayName: string; replyTo: string; signatureId: number; isDefault: boolean };

export type Signature = { id: number; name: string; html: string; text: string };

export type Vacation = {
  enabled: boolean;
  subject: string;
  bodyText: string;
  bodyHtml: string;
  startsAt: string | null;
  endsAt: string | null;
  intervalDays: number;
};

export type Forwarding = { enabled: boolean; keepCopy: boolean; targets: Array<{ address: string; verified: boolean }> };

export type FilterField = "from" | "to" | "subject" | "header" | "body" | "size" | "has_attachment";
export type FilterOp = "contains" | "not_contains" | "is" | "is_not" | "starts_with" | "ends_with" | "matches" | "gt" | "lt";
export type FilterActionType = "move" | "mark_read" | "flag" | "keyword" | "forward" | "junk" | "discard";
export type FilterCondition = { field: FilterField; header?: string; op: FilterOp; value: string };
export type FilterAction = { type: FilterActionType; value?: string };
export type Filter = {
  id: number;
  position: number;
  name: string;
  enabled: boolean;
  matchAll: boolean;
  conditions: FilterCondition[];
  actions: FilterAction[];
  stop: boolean;
};

export type Preferences = {
  theme: "system" | "light" | "dark";
  density: "comfortable" | "compact";
  showImages: boolean;
  conversationView: boolean;
  pageSize: 25 | 50 | 100;
  undoSendSeconds: 0 | 5 | 10 | 20 | 30;
  /** Seasonal look (web.effects); "" = never chosen on any device. */
  effects: "" | "automatic" | "christmas" | "newyear" | "winter" | "spring" | "summer" | "autumn" | "halloween" | "stars" | "off";
  /** UI language (web.language); "" = automatic (this device's choice, else the browser's). */
  language: "" | "de" | "en";
};

export type Endpoint = { host: string; port: number; security: string };
/** CardDAV / CalDAV endpoints (null when the server has no contacts module). */
export type DavInfo = { server: string; principalUrl: string; carddavUrl: string; caldavUrl: string; username: string; maxBytes: number; usedBytes: number };
export type ConnectInfo = { username: string; imap: Endpoint[]; smtp: Endpoint[]; dav?: DavInfo | null };

/** GET /api/referral (internal/referral): counts only, never who signed up. */
export type Referral = {
  available: boolean; reason: "" | "disabled" | "domain_mailbox"; code: string; link: string; pending: number; qualified: number;
  earnedBytes: number; receivedBytes: number; referrerBytes: number; referredBytes: number; capBytes: number; qualifyDays: number;
  /** The public web host ("" = none configured). */
  publicHost: string;
};

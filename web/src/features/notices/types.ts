// Mirrors internal/notices (GET /api/notices) and internal/outbound/heldconsent.go
// (GET /api/outbound/held).

export type NoticeKind = "held" | "held_rejected" | "sending_suspended" | "alias_blocked" | "account_suspended" | "plan_ending" | "domain_blocklisted"
  | "takedown" | "forward_removed" | "bounce_flagged" | "restored" | "dkim_rotation_due" | "domain_released" | "contacts_over_limit";

export type Notice = {
  id: number;
  kind: NoticeKind | string;
  /** What it is about, e.g. "queue:123". */
  ref: string;
  /** The reference for an appeal, M-<id>. */
  number: string;
  title: string;
  /** Plain text, already in the account's language. */
  body: string;
  createdAt: string;
  read: boolean;
  /** A decision of ours that can be contested; false for information (a blocklist, bounces, a plan ending ...). */
  appealable?: boolean;
};

export type NoticeList = { items: Notice[]; unread: number };

/** One of the user's own held messages. */
export type MyHeld = {
  queueId: number;
  subject: string;
  rcpts: string[];
  size: number;
  createdAt: string;
  /** internal/notices Reason*: blocklist, phishing, impersonation, bulk, attachment, malware, scan_error. */
  reasons: string[];
  consent: "" | "asked" | "granted";
  consentUntil: string | null;
};

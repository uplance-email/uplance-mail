// Mirrors internal/logs DTOs (api.go).

export type DeliveryStatus =
  | "delivered" | "junk" | "forwarded" | "discarded" | "rejected" | "deferred" // inbound
  | "queued" | "local" | "failed"; // outbound ("delivered" and "deferred" too)

export type DeliveryEntry = {
  id: number;
  at: string;
  direction: "in" | "out";
  event: "smtp" | "queued" | "attempt";
  status: DeliveryStatus;
  kind: "" | "user" | "forward" | "system" | "dsn";
  stage: "" | "connect" | "mail" | "rcpt" | "data" | "delivery";
  check: string;
  code: number;
  enhanced: string;
  reason: string;
  sessionId: string;
  helo: string;
  tls: string;
  mailFrom: string;
  rcpts: string[];
  messageId: string;
  size: number;
  remoteMta: string;
  queueId: number;
  attempt: number;
  userId: number;
  detail?: DeliveryDetail;
};

export type DeliveryDetail = {
  spam?: { isSpam: boolean; score: number; reasons: string[] };
  // With a hide-my-email recipient: one entry per RCPT with the status only
  // (no userId, no mailbox), so the log does not show which addresses share
  // an account (docs/ARCHITECTURE.md 5b).
  deliveries?: { rcpt: string; userId?: number; mailbox?: string; junk?: boolean; discarded?: boolean; status?: string }[];
  forwarded?: string[];
  overQuota?: string[];
  source?: string;
  forwardedFor?: string;
  headerFrom?: string;
};

export type DeliveryWithRelated = { entry: DeliveryEntry; related: DeliveryEntry[] };

export type ActivityEntry = {
  id: number;
  at: string;
  lastAt: string;
  count: number;
  action: string;
  protocol: string;
  userAgent: string;
  target: string;
  detail: Record<string, unknown>;
  byAdmin: boolean;
};

export type ActivityDay = { day: string; received: number; sent: number };

export type LogSettings = { retentionDays: number; activityRetentionDays: number };

// Mirrors internal/inbound/admin.go and internal/outbound/api.go.

export type Dnsbl = { zone: string; weight: number; reject: boolean };

export type InboundSettings = {
  trustedNetworks: string[];
  maxConnectionsPerIp: number;
  connectionsPerMinute: number;
  maxMessageBytes: number;
  rejectForgedHelo: boolean;
  dnsbl: Dnsbl[];
  greylist: boolean;
  greylistDelaySeconds: number;
  greylistWhitelistDays: number;
  dmarcReject: "reject" | "junk";
  junkScore: number;
  rejectScore: number;
  clamdAddr: string;
  virusTempFailOnError: boolean;
};

export type InboundSettingsDto = InboundSettings & { resolver: string; defaultDnsbl: Dnsbl[] };

export type InboundDay = { day: string; accepted: number; junked: number; rejected: number; deferred: number; virus: number };

export type QueueMessage = {
  id: number;
  kind: string;
  userId: number;
  mailFrom: string;
  headerFrom: string;
  rcptDomains: string;
  messageId: string;
  size: number;
  source: string;
  status: "queued" | "delivered" | "failed" | "partial" | "held" | "scanning";
  rcpts: number;
  pending: number;
  failed: number;
  nextAttemptAt: string | null;
  lastError: string;
  createdAt: string;
  doneAt: string | null;
};

export type QueueRcpt = {
  id: number;
  rcpt: string;
  domain: string;
  status: string;
  attempts: number;
  nextAttemptAt: string | null;
  lastAttemptAt: string | null;
  lastCode: number;
  lastStatus: string;
  lastError: string;
  remoteMta: string;
  doneAt: string | null;
};

export type QueueDetail = { message: QueueMessage; recipients: QueueRcpt[]; forwardedFor: string };

export type OutboundDay = { day: string; submitted: number; delivered: number; local: number; deferred: number; failed: number; dsn: number };

export type Flag = { userId: number; email: string; reason: string; bounces: number; sent: number; flaggedAt: string; clearedAt: string | null };

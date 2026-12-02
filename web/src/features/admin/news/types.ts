// Mirrors internal/news (module.go, post.go, status.go, bot.go).

export type ChannelId = "telegram" | "discord" | "home";
export const CHANNELS: ChannelId[] = ["telegram", "discord", "home"];

export type ChannelInfo = { id: ChannelId; state: "ready" | "missing" | "invalid"; env: string[]; target?: string };
export type NewsInfo = { channels: ChannelInfo[]; limits: { title: number; body: number; link: number; telegram: number } };

export type Delivery = {
  channel: ChannelId;
  /** unknown: a send whose connection dropped; it may be in the channel. Retried only by hand. */
  status: "pending" | "sent" | "failed" | "deleted" | "unknown";
  errorOp: "" | "send" | "edit" | "delete";
  errorCode: "" | "refused" | "unreachable" | "not_configured" | "moved" | "unknown";
  error: string;
  pinned: boolean;
  pinError: string;
  updatedAt: string;
};

export type Post = {
  id: number;
  title: string;
  body: string;
  link: string;
  pin: boolean;
  linkPreview: boolean;
  draft: boolean;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
  channels: Delivery[];
  retryable: boolean;
};

export type PostInput = {
  title: string;
  body: string;
  link: string;
  channels: Record<ChannelId, boolean>;
  pin: boolean;
  linkPreview: boolean;
  draft?: boolean;
};

export type ServiceId = "inbound" | "outbound" | "web" | "imap" | "dav";
export const SERVICES: ServiceId[] = ["inbound", "outbound", "web", "imap", "dav"];
export type ServiceState = { id: ServiceId; state: "ok" | "degraded" | "outage" | "maintenance" };

export type IncidentUpdate = { state: "investigating" | "update" | "resolved" | "scheduled"; text: string; at: string; postId?: number };
export type Incident = {
  id: number;
  kind: "incident" | "maintenance";
  title: string;
  services: ServiceId[];
  severity: "degraded" | "outage" | "maintenance";
  startsAt: string;
  endsAt: string | null;
  resolvedAt: string | null;
  auto: boolean;
  /** false: an automatic incident a user could cause; waits for the owner, not on /status. */
  public: boolean;
  updates: IncidentUpdate[];
};

export type Check = { name: string; services: ServiceId[]; checked: boolean; ok: boolean; since: string | null; detail: string };
export type Bot = { configured: boolean; username: string; webhookAt: string | null; publicHttps: boolean; adminChat: boolean; subscribers: number };

/** The external monitor's fetch state (internal/news/uptime.go). */
export type UptimeAdmin = { configured: boolean; valid: boolean; env: string; source?: string; ok: boolean; error?: string; checkedAt?: string };

export type StatusAdmin = {
  autoPublish: "auto" | "owner" | "off";
  failMinutes: number;
  recoverMinutes: number;
  checks: Check[];
  services: ServiceState[];
  incidents: Incident[];
  bot: Bot;
  uptime: UptimeAdmin;
};

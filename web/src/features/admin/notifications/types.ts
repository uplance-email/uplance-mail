// Mirrors internal/notify (AlertDTO, AdminSettings, Kind).

export type Severity = "info" | "warning" | "critical";

export type AlertItem = {
  id: number;
  kind: string;
  severity: Severity;
  title: string;
  body: string;
  link: string;
  count: number;
  createdAt: string;
  lastAt: string;
  read: boolean;
};

export type EventPref = { inApp: boolean; email: boolean; push: boolean };

export type AlertKind = { kind: string; label: string; description: string; severity: Severity; defaults: EventPref };

export type AdminSettings = {
  events: Record<string, EventPref>;
  emailTo: string[];
  maxEmailsPerHour: number;
  digest: "off" | "daily";
  digestHour: number;
  dedupeMinutes: number;
  queueMaxMessages: number;
  queueMaxAgeMinutes: number;
  diskMinFreePercent: number;
  certMinDays: number;
};

export type SettingsResponse = { settings: AdminSettings; kinds: AlertKind[]; admins: string[] };

/** Published to every admin when alerts or read marks change. */
export const ALERT_EVENT = "notify.alert";

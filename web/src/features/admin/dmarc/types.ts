// Mirrors internal/dmarcreports (api.go, module.go).

export type DmarcPolicy = { p: string; sp: string; pct: number; adkim: string; aspf: string; fo: string };

export type DmarcDomain = {
  domain: string;
  reports: number;
  lastReportAt: string | null;
  messages30d: number;
  pass30d: number;
  tlsReports: number;
  lastTlsReportAt: string | null;
};

export type SourceKind = "pass" | "own" | "forwarder" | "unknown";

export type DmarcSource = {
  ip: string;
  rdns: string;
  reporters: string[];
  headerFrom: string[];
  count: number;
  pass: number;
  fail: number;
  dkimAligned: number;
  spfAligned: number;
  quarantined: number;
  rejected: number;
  kind: SourceKind;
};

export type DmarcDay = { day: string; pass: number; fail: number };

export type DmarcOverview = {
  domain: string;
  days: number;
  reports: number;
  messages: number;
  pass: number;
  fail: number;
  dkimAligned: number;
  spfAligned: number;
  quarantined: number;
  rejected: number;
  sources: number;
  policy: DmarcPolicy | null;
  daily: DmarcDay[];
  reporters: Array<{ org: string; reports: number; messages: number }>;
  topFailing: DmarcSource[];
};

export type DmarcReport = {
  id: number;
  orgName: string;
  orgEmail: string;
  extraContact: string;
  reportId: string;
  domain: string;
  begin: string;
  end: string;
  policy: DmarcPolicy;
  messages: number;
  pass: number;
  records: number;
  errors: string[];
  mailbox: string;
  subject: string;
  receivedAt: string;
};

export type DmarcRecord = {
  ip: string;
  rdns: string;
  count: number;
  disposition: string;
  dkimAligned: string;
  spfAligned: string;
  pass: boolean;
  headerFrom: string;
  envelopeFrom: string;
  envelopeTo: string;
  dkim: Array<{ domain: string; selector?: string; result: string }>;
  spf: Array<{ domain: string; scope?: string; result: string }>;
  reasons: Array<{ type: string; comment?: string }>;
};

export type DmarcReportDetail = { report: DmarcReport; records: DmarcRecord[] };

export type DmarcStatus = {
  lastRunAt: string | null;
  running: boolean;
  scanned: number;
  stored: number;
  duplicates: number;
  tlsStored: number;
  tlsDuplicates: number;
  failed: number;
  recentErrors: Array<{ at: string; mailbox: string; subject: string; error: string }>;
};

export type DnsRecordHint = { domain: string; name: string; value: string };

export type DmarcSettings = {
  mailboxes: Array<{ address: string; exists: boolean }>;
  rua: string;
  example: string;
  authorization: DnsRecordHint[];
  wildcard: DnsRecordHint[];
  status: DmarcStatus;
  interval: string;
  keyword: string;
};

// TLS-RPT (RFC 8460), internal/dmarcreports/tlsapi.go. No IP addresses: the
// server drops them while parsing.

export type TlsDay = { day: string; success: number; failure: number };

export type TlsOverview = {
  domain: string;
  days: number;
  reports: number;
  sessions: number;
  success: number;
  failure: number;
  daily: TlsDay[];
  policyTypes: Array<{ type: string; policies: number; success: number; failure: number }>;
  resultTypes: Array<{ resultType: string; sessions: number; reports: number }>;
  failingMx: Array<{ host: string; sessions: number; resultTypes: string[] }>;
  reporters: Array<{ org: string; reports: number; sessions: number }>;
};

export type TlsReport = {
  id: number;
  orgName: string;
  contactInfo: string;
  reportId: string;
  domain: string;
  begin: string;
  end: string;
  success: number;
  failure: number;
  policies: number;
  policyTypes: string[];
  mailbox: string;
  subject: string;
  receivedAt: string;
};

export type TlsFailure = {
  resultType: string;
  receivingMxHostname: string;
  receivingMxHelo: string;
  failedSessions: number;
  additionalInformation: string;
  failureReasonCode: string;
};

export type TlsPolicy = {
  type: string;
  domain: string;
  policyStrings: string[];
  mxHosts: string[];
  success: number;
  failure: number;
  failures: TlsFailure[];
};

export type TlsReportDetail = { report: TlsReport; policies: TlsPolicy[] };

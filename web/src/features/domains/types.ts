// Mirrors the DTOs of internal/domains (api.go, addresses.go, dnscheck.go).

export type Domain = {
  id: number;
  name: string;        // ASCII (punycode)
  displayName: string; // Unicode
  kind: "user" | "platform";
  ownerUserId: number;
  verified: boolean;
  verifiedAt: string | null;
  verifyHost: string;
  verifyToken: string;
  dkimSelector: string;
  mailEnabled: boolean;
  dnsStatus: RecordStatus | "";
  dnsCheckedAt: string | null;
  mailboxes: number;
  aliases: number;
  createdAt: string;
  /** The caller's role: owner, domain administrator, or global admin. */
  role: DomainRole;
};

export type DomainRole = "owner" | "admin" | "global";

/** An administrator of a domain (GET /api/domains/{id}/admins). */
export type DomainAdmin = {
  userId: number;
  email: string;
  displayName: string;
  addedBy: string; // "" = CLI or import
  createdAt: string;
};

/** A pending invitation to administer a domain, as its inviter sees it (GET /api/domains/{id}/admins/invites). */
export type DomainInvite = {
  id: number;
  email: string;
  invitedBy: string;
  createdAt: string;
  expiresAt: string;
};

/** A pending invitation of the signed-in account (GET /api/domains/invites). */
export type MyDomainInvite = {
  id: number;
  domainId: number;
  domain: string;
  domainDisplayName: string;
  invitedBy: string;
  expiresAt: string;
};

export type RecordStatus = "ok" | "warn" | "error" | "unknown" | "pending";

export type DnsRecord = {
  /** verify, mx, spf, dkim, dkim:<selector> (rotation / Ed25519 keys), dmarc, mta-sts, mta-sts-host, tls-rpt, autoconfig, autodiscover */
  key: string;
  type: "TXT" | "MX" | "CNAME";
  host: string;
  value: string;
  priority?: number;
  required: boolean;
  purpose: string;
  status: RecordStatus;
  found: string[];
  problem: string;
  /** Display name when the key alone is not enough (extra DKIM keys). */
  label?: string;
};

export type DnsReport = {
  domain: string;
  checkedAt: string;
  status: RecordStatus;
  records: DnsRecord[];
  zone: string;
};

export type VerifyResult = { verified: boolean; problem: string; domain: Domain };

/** Count limits are -1 for unlimited; maxQuotaBytes 0 = unlimited. */
export type Limits = {
  maxDomains: number;
  maxMailboxes: number;
  maxAliases: number;
  maxQuotaBytes: number;
  domains: number;
  mailboxes: number;
  aliases: number;
  mxHost: string;
  clientHost: string;
  /** Only on GET /api/domains/{id}/limits: the caller's role on that domain. */
  role?: DomainRole;
};

export type Mailbox = {
  id: number;
  email: string;
  localPart: string;
  displayName: string;
  quotaBytes: number;
  usedBytes: number;
  suspended: boolean;
  isOwner: boolean;
  isAdmin: boolean; // administrator of this domain
  createdAt: string;
  lastLoginAt: string | null;
  /** Made with a setup link that was not used yet: no password so far. */
  setupPending: boolean;
};

export type Alias = {
  id: number;
  localPart: string; // "*" = catch-all
  email: string;
  kind: "alias" | "catchall";
  targets: string[];
  enabled: boolean;
  createdAt: string;
};

// DKIM key rotation (internal/domains/dkimrotate.go).

export type DkimKeyState = "pending" | "active" | "retiring" | "retired";

export type DkimKey = {
  id: number;
  selector: string;
  algorithm: "rsa" | "ed25519";
  state: DkimKeyState;
  host: string;   // <selector>._domainkey.<domain>
  value: string;  // the TXT value
  createdAt: string;
  checkedAt: string | null;   // pending: last DNS check
  verifiedAt: string | null;  // pending: when DNS showed the record (null = not seen)
  problem: string;
  activatedAt: string | null;
  retireAfter: string | null; // retiring: the record may be removed after this
  retiredAt: string | null;
};

export type DkimStatus = {
  domain: string;
  /** none: no key yet · idle · pending: new keys not yet seen in DNS · ready: all new keys published */
  stage: "none" | "idle" | "pending" | "ready";
  keys: DkimKey[];
  activeSince: string | null;
  activeSinceEstimated: boolean;
  ageDays: number;
  rotationDue: boolean;
  maxAgeDays: number;
  graceDays: number;
  ed25519: boolean;
  canManage: boolean;
  problem: string;
};

// Transport security settings (internal/domains/mtasts.go, admins only).

export type MtaStsMode = "testing" | "enforce" | "none";

export type SecuritySettings = {
  mtaStsMode: MtaStsMode | "";
  dkimMaxAgeDays: number;
  dkimGraceDays: number;
};

export type MtaStsPolicy = {
  mode: MtaStsMode;
  mx: string[];
  maxAge: number;
  text: string;
  id: string;
  modeSource: "setting" | "env" | "default";
};

export type MtaStsHost = { host: string; domain: string; kind: "platform" | "user"; dns: RecordStatus | "" };

export type SecurityInfo = {
  settings: SecuritySettings;
  policy: MtaStsPolicy;
  sharedName: string;
  sharedValue: string;
  envMode: string;
  webHost: string;
  mxHost: string;
  hosts: MtaStsHost[];
  mxMismatches: { domain: string; mx: string[] }[];
  tlsRptRua: string[];
  dkimMaxAgeDays: number;
  dkimGraceDays: number;
  nativeHttps: boolean;
  proxyNotice: string;
};

/** GET /api/admin/outbound/tls (internal/outbound/tlsrpt.go). */
export type OutboundTlsSummary = {
  days: number;
  success: number;
  failure: number;
  stsDomains: number;
  rows: {
    day: string;
    domain: string;
    policyType: "sts" | "no-policy-found";
    policyId: string;
    mode: string;
    mxHost: string;
    resultType: string;
    sessions: number;
  }[];
};

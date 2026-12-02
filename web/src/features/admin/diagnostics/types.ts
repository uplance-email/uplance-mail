// Mirrors internal/diagnostics DTOs.

export type CheckStatus = "ok" | "warn" | "fail" | "unknown";

export type Check = {
  id: string;
  group: string;
  title: string;
  status: CheckStatus;
  summary: string;
  found: string[];
  expected: string;
  fix: string;
};

export type Report = {
  subject: string;
  checkedAt: string;
  durationMs: number;
  status: CheckStatus;
  checks: Check[];
};

export type ServerState = { report: Report | null; running: boolean };
export type DomainState = { report: Report | null };

export type DiagDomain = {
  id: number;
  name: string;
  kind: "platform" | "user";
  verified: boolean;
  ownerUserId: number;
  status: CheckStatus | "";
  checkedAt: string | null;
};

export type ListStatus = "listed" | "clean" | "unknown";

export type ListResult = {
  target: string;
  kind: "ip" | "domain";
  zone: string;
  status: ListStatus;
  answer: string[];
  reason: string;
  delistUrl: string;
};

export type BlocklistRun = {
  id: number;
  checkedAt: string;
  durationMs: number;
  listed: number;
  unknown: number;
  clean: number;
  targets: string[];
  results: ListResult[];
};

export type BlocklistSettings = { ipLists: string[]; domainLists: string[] };

export type Listing = {
  id: number;
  target: string;
  kind: "ip" | "domain";
  zone: string;
  reason: string;
  firstSeen: string;
  lastSeen: string;
  clearedAt: string | null;
  delistUrl: string;
};

export type BlocklistState = {
  settings: BlocklistSettings;
  defaults: BlocklistSettings;
  latest: BlocklistRun | null;
  listings: Listing[];
  running: boolean;
  interval: string;
};

export type RunSummary = { id: number; checkedAt: string; durationMs: number; listed: number; unknown: number; clean: number };

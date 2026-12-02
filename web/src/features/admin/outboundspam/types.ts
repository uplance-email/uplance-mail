// Outbound spam block: mirrors internal/outbound/spamapi.go and spamscan.go.

import type { QueueRcpt } from "../mailTypes";

export type SpamScore = { points: number; reason: string };

export type SpamEntry = {
  id: number;
  queueId: number; // 0 = refused at submission, never queued
  userId: number;
  email: string;
  kind: "user" | "forward";
  source: string;
  verdict: "hold" | "reject";
  score: number;
  reasons: SpamScore[];
  virus: string;
  mailFrom: string;
  /** Always "": the content of held mail is shown only with its sender's consent (HeldContent). */
  subject: string;
  rcpts: number;
  createdAt: string;
  decision: "" | "approved" | "rejected";
  decidedBy: number;
  decidedAt: string | null;
  /** The sender's choice (internal/outbound/heldconsent.go): "" not asked, asked, granted, withdrawn. */
  consent: "" | "asked" | "granted" | "withdrawn";
  /** Until when the sender may answer. */
  consentUntil: string | null;
};

/** The default review: traffic data and the automated result only (secrecy of telecommunications). */
export type HeldDetail = {
  entry: SpamEntry;
  status: string; // held, queued, delivered, failed, ...
  size: number;
  domains: { domain: string; count: number }[];
  /** The sender allowed a review: GET .../content works (audited). */
  contentAllowed: boolean;
  /** The sender may still answer: no rejection yet. */
  awaitingSender: boolean;
};

/** GET /api/admin/outbound/spam/held/{id}/content: only with the sender's consent; every call is logged. */
export type HeldContent = {
  headers: { name: string; value: string }[];
  text: string;
  textTruncated: boolean;
  attachments: { filename: string; contentType: string; size: number }[];
  recipients: QueueRcpt[];
  /** The full breakdown: lists show reasons without what they took from the message (a block-listed link's domain). */
  reasons: SpamScore[];
};

export type Suspension = {
  userId: number;
  email: string;
  reason: string;
  blocks: number;
  suspendedAt: string;
  clearedAt: string | null;
  clearedBy: number;
};

export type DomainList = { zone: string; weight: number };

export type OutboundSpamSettings = {
  enabled: boolean;
  holdScore: number;
  rejectScore: number;
  scanForwards: boolean;
  virusScan: boolean;
  clamdAddr: string;
  virusOnError: "accept" | "hold" | "tempfail";
  domainLists: DomainList[];
  bulkRcpts: number;
  campaignRcpts: number;
  campaignUsers: number;
  newAccountHours: number;
  newAccountRcpts: number;
  blockLimit: number;
  blockWindowHours: number;
  scanTimeoutMs: number;
  rejectDsn: boolean;
  /** Hours the sender of a held message may allow a review or withdraw it. */
  consentHours: number;
  /** Days held mail waits for a decision before it is rejected automatically (1-90). */
  heldMaxDays: number;
};

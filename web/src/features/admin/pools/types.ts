// Mirrors the sending-pool DTOs of internal/outbound (pools.go) and the
// sending part of the admin user detail (internal/admin, SendingDTO).

/** One address of a sending pool (GET /api/admin/outbound/pools). */
export type PoolAddr = {
  ip: string;
  /** EHLO name = the address's PTR; also the key of its warm-up state. */
  host: string;
  active: boolean;
  /** Earlier days with sends (0 = first day or never used). */
  warmupDay: number;
  /** "" = never used. */
  firstDay: string;
  /** Recipients sent today (UTC). */
  today: number;
  /** Today's warm-up cap. */
  cap: number;
  atTarget: boolean;
};

export type Pool = {
  name: string;
  addrs: PoolAddr[];
  /** Accounts whose own setting is this pool. */
  users: number;
  /** Tiers whose users get it. */
  tiers: string[];
  /** Recipients of pool mail still queued. */
  queued: number;
};

export type Pools = {
  pools: Pool[];
  warmup: { start: number; factor: number; target: number };
  /** What customer domains include in their SPF record. */
  spfInclude: string;
};

/** How an account's mail leaves the server (GET /api/admin/users/{id} sending). */
export type Sending = {
  /** The account's own setting: null = the tier's, "" = the main address. */
  pool: string | null;
  tierPool: string;
  effectivePool: string;
  trusted: boolean;
  /** Recipients on its suppression list: unsubscribed, and undeliverable (hard bounces; expire after a year). */
  unsubscribed: number;
  undeliverable: number;
  /** The configured pools. */
  pools: string[];
  /** Limits of its pool mail only; own* null = the normal limits. -1 = unlimited. */
  poolLimits: { sendPerHour: number; sendPerDay: number; ownSendPerHour: number | null; ownSendPerDay: number | null };
  /** A mailbox on a customer's domain: bulk mail goes as this domain owner (pool, trust and list are the owner's). */
  paidBy?: string;
  /** A team member's account: only the owner changes its pool, pool limits and flag. */
  ownerOnly: boolean;
};

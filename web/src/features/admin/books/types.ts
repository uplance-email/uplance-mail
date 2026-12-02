// Mirrors internal/books (api.go, report.go). Amounts are euro cents.

export type BooksState = {
  configured: boolean;
  mode: "" | "test" | "live";
  env: string;
  problems: string[];
  supportProduct: string;
  months: string[];
  lastRun: string;
  current: string;
  otherModeRows: number;
  reportsStored: boolean;
};

export type BooksSummary = {
  period: string;
  from: string;
  to: string;
  revenue: number;
  revenueRefunds: number;
  revenueDisputes: number;
  netRevenue: number;
  support: number;
  supportRefunds: number;
  supportDisputes: number;
  netSupport: number;
  paymentFees: number;
  stripeFees: number;
  other: number;
  payouts: number;
  balance: number;
  count: number;
  otherCurrencies: number;
};

export type BooksCheck = {
  name: "prev25k" | "cur25k" | "cur100k";
  year: number;
  amount: number;
  limit: number;
  percent: number;
  state: "below" | "approaching" | "exceeded";
};

export type BooksStatus = { year: number; ytd: number; prevYear: number; checks: BooksCheck[] };

export type BooksReport = {
  period: string;
  year: boolean;
  complete: boolean;
  stored: boolean;
  summary: BooksSummary;
  /** Month reports only: the year up to this month (null for a year report). */
  ytd: BooksSummary | null;
  status: BooksStatus;
  thresholds: string[];
};

import { useT } from "./i18n";

/**
 * The external monitor's view (internal/news/uptime.go), part of GET
 * /api/public/status as "uptime": fetched by the server, never by the browser.
 * Shared by /status and the homepage's status card.
 */
export type Uptime = {
  state: "ok" | "degraded" | "outage" | "maintenance" | "unknown";
  source: string;
  pageUrl?: string;
  stale: boolean;
  checkedAt: string;
  monitors: { name: string; state: "up" | "down" | "pending" | "unknown"; uptime90d: number | null; latencyMs?: number }[];
};

export const validUptime = (u: unknown): u is Uptime | null | undefined => {
  if (u == null) return true;
  const x = u as Uptime;
  return typeof x.source === "string" && typeof x.state === "string" && Array.isArray(x.monitors)
    && x.monitors.every(m => typeof m?.name === "string" && typeof m.state === "string" && (m.uptime90d == null || typeof m.uptime90d === "number"));
};

/** "99.98 %" in the page language; the server already floors to two places. */
export function usePercent() {
  const t = useT();
  return (v: number) => t("uptime.percent", { v: t.number(v, { maximumFractionDigits: 2 }) });
}

/** The lowest 90-day figure of the monitors (null = none). */
export function lowestUptime(u: Uptime | null | undefined): number | null {
  const v = (u?.monitors ?? []).map(m => m.uptime90d).filter((n): n is number => typeof n === "number");
  return v.length ? Math.min(...v) : null;
}

/** The server checks pageUrl too: https on the monitor's own host. */
export function safeHttps(url?: string): string | undefined {
  if (!url) return undefined;
  try { return new URL(url).protocol === "https:" ? url : undefined; } catch { return undefined; }
}

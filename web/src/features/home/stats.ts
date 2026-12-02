import { useEffect, useState } from "react";

/** GET /api/public/stats (internal/publicstats): nothing per user. */
export type PublicStats = {
  status: "ok" | "degraded";
  version: string;
  uptimeSeconds: number;
  ramOnly: boolean;
  storage: { usedBytes: number; totalBytes: number };
};

export type StatsState = { state: "loading" } | { state: "error" } | { state: "ok"; stats: PublicStats };

const REFRESH_MS = 60_000; // the server caches for a minute too

/** The live numbers, fetched on mount and every minute while the tab is visible. */
export function usePublicStats(): StatsState {
  const [s, setS] = useState<StatsState>({ state: "loading" });
  useEffect(() => {
    let stop = false;
    const load = async () => {
      if (document.hidden) return;
      try {
        const r = await fetch("/api/public/stats", { credentials: "omit", headers: { Accept: "application/json" } });
        if (!r.ok) throw new Error(String(r.status));
        const stats = (await r.json()) as PublicStats;
        if (!stop) setS({ state: "ok", stats });
      } catch {
        if (!stop) setS(prev => (prev.state === "ok" ? prev : { state: "error" }));
      }
    };
    void load();
    const id = window.setInterval(load, REFRESH_MS);
    return () => { stop = true; window.clearInterval(id); };
  }, []);
  return s;
}

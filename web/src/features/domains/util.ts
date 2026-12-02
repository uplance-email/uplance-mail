import { useCallback, useEffect, useRef, useState } from "react";
import { errorMessage } from "@/api";
import { t } from "@/i18n";
import type { StatusTone } from "@/components/ui";
import type { Domain, RecordStatus } from "./types";

/** Loads data on mount and when deps change; reload() fetches again without clearing. */
export function useLoad<T>(load: (signal: AbortSignal) => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const loadRef = useRef(load);
  loadRef.current = load;
  const ctrl = useRef<AbortController | null>(null);

  const reload = useCallback(async () => {
    ctrl.current?.abort();
    const c = new AbortController();
    ctrl.current = c;
    setLoading(true);
    try {
      const v = await loadRef.current(c.signal);
      if (!c.signal.aborted) { setData(v); setError(null); }
    } catch (e) {
      if (!c.signal.aborted) setError(errorMessage(e));
    } finally {
      if (!c.signal.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
    return () => ctrl.current?.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, setData, error, loading, reload };
}

// The helpers below translate with the current language (live t of @/i18n);
// the components that call them use useT(), so they re-render on a switch.

/** 1,5 MB in the user's language. */
export function formatBytes(n: number): string {
  return t.bytes(n);
}

export function statusTone(s: RecordStatus | ""): StatusTone {
  switch (s) {
    case "ok": return "ok";
    case "warn": return "warn";
    case "error": return "danger";
    default: return "neutral";
  }
}

export function statusWord(s: RecordStatus | ""): string {
  switch (s) {
    case "ok": return t("status.ok");
    case "warn": return t("status.check");
    case "error": return t("status.missing");
    case "pending": return t("status.later");
    default: return t("status.notChecked");
  }
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** Date and time in the user's language; "never" for null. */
export function formatDate(iso: string | null): string {
  if (!iso) return t("word.never");
  return t.date(iso, "dateTime");
}

/** "on your plan" for owners, "on this domain" for administrators. */
export function planOf(domain: Domain): string {
  return domain.role === "owner" ? t("limit.onPlan") : t("limit.onDomain");
}

/** Limit display: "3 of 10", "3" when unlimited. */
export function ofLimit(used: number, max: number): string {
  return max < 0 ? t.number(used) : t("limit.of", { used: t.number(used), max: t.number(max) });
}

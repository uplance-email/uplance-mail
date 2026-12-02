import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api, errorMessage } from "@/api";
import { AppPage } from "@/app/AppPage";
import { Alert, PageTitle, Spinner } from "@/components/ui";
import { t, useT } from "@/i18n";

/** A settings sub-page: the shell, a crumb back to /settings, the title. */
export function SettingsPage({ title, text, actions, children }: { title: string; text?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  const tr = useT();
  return (
    <AppPage title={title}>
      <PageTitle title={title} text={text} actions={actions}
        crumb={<><Link to="/settings">{tr("nav.settings")}</Link><span>/</span><b>{title}</b></>} />
      {children}
    </AppPage>
  );
}

/** GETs a path once (and on reload()); data is null while loading. */
export function useLoad<T>(path: string) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    setError(null);
    return api.get<T>(path).then(setData, e => setError(errorMessage(e)));
  }, [path]);
  useEffect(() => { void reload(); }, [reload]);
  return { data, setData, error, reload };
}

/** Spinner or error while a useLoad is not ready. */
export function Loading({ error }: { error: string | null }) {
  if (error) return <Alert tone="error">{error}</Alert>;
  return <div className="stack" style={{ alignItems: "center", padding: "2rem 0" }}><Spinner /></div>;
}

// These helpers translate with the current language (live t of @/i18n); the
// components that call them use useT(), so they re-render on a switch.

/** 1,5 MB in the user's language. */
export function formatBytes(n: number): string {
  return t.bytes(n);
}

/** Date and time in the user's language; "never" for none. */
export function formatDate(iso: string | null | undefined): string {
  if (!iso) return t("word.never");
  return t.date(iso, "dateTime");
}

/** "Chrome on Windows" from a user agent, roughly. */
export function describeAgent(ua: string): string {
  if (!ua) return t("device.unknown");
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : t("device.browser");
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? t("device.on", { browser, os }) : browser;
}

/** The message of a field error, if the error carries one. */
export function fieldError(e: unknown, field: string): string | undefined {
  const f = (e as { fields?: Record<string, string> } | null)?.fields;
  return f?.[field];
}

/** Copies text and reports it with the given toast. */
export async function copyText(text: string, toast: (m: string, k?: "ok" | "error") => void) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t("toast.copied"));
  } catch {
    toast(t("toast.copyFailed"), "error");
  }
}

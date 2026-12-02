import { useEffect, useState } from "react";
import { api, errorMessage, query, type Page } from "@/api";
import { Alert, Button, EmptyState, Segmented, Spinner, Status } from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { describeAgent } from "@/features/settings/common";
import { DayBars } from "../charts";
import type { ActivityDay, ActivityEntry } from "./types";
import "./logs.css";
import { getLocale } from "@/i18n";
import { knownAuditActionLabel } from "../auditActions";
import { hasKey, t as liveT, useT } from "./i18n";

const PROTO_WORD: Record<string, string> = { web: "Web", imap: "IMAP", smtp: "SMTP", dav: "CalDAV/CardDAV", cli: "CLI" };

/**
 * The words for an action, sign-in method or reason (keys event.*, method.*, reason.* of ./i18n).
 * An action without an event.* key takes the audit log's label (../auditActions) before the
 * humanized key, so "keys.setup" reads "Verschlüsselung eingerichtet", not "Keys setup".
 */
function word(prefix: "event" | "method" | "reason", id: string, capital = false): string {
  const k = `${prefix}.${id}`;
  if (hasKey(k)) return liveT(k);
  const audit = prefix === "event" ? knownAuditActionLabel(id, getLocale()) : undefined;
  return audit ?? humanize(id, capital);
}

/** "some.new_action+x" as "Some new action + x", for keys without a label yet. */
function humanize(key: string, capital = false): string {
  const s = key.replace(/\+/g, " + ").replace(/[._]+/g, " ").replace(/\s+/g, " ").trim().replace(/\b2fa\b/gi, "two-factor");
  return capital ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

type Filter = "all" | "logins" | "security";

function describe(a: ActivityEntry): { title: string; sub: string } {
  const title = word("event", a.action, true);
  const d = a.detail as { method?: string; reason?: string };
  const bits: string[] = [];
  if (a.action === "login" || a.action === "login_failed") {
    if (d.method) bits.push(word("method", d.method));
    if (d.reason) bits.push(word("reason", d.reason));
  } else if (a.target && !a.byAdmin) {
    bits.push(a.target);
  }
  if (a.byAdmin) bits.push(liveT("activity.byAdmin"));
  return { title, sub: bits.join(" · ") };
}

/**
 * A user's activity: messages per day, then sign-ins and security events.
 * Without userId it shows the signed-in user's own log (/api/logs/*); with
 * one, the admin view of that user (/api/admin/logs/users/{id}/*).
 */
export function ActivityLog({ userId, days = 30 }: { userId?: number; days?: number }) {
  const t = useT();
  const base = userId === undefined ? "/api/logs" : `/api/admin/logs/users/${userId}`;
  const [filter, setFilter] = useState<Filter>("all");
  const [items, setItems] = useState<ActivityEntry[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const stats = useLoad(signal => api.get<{ days: ActivityDay[] }>(`${base}/stats?days=${days}`, { signal }), [base, days]);

  const load = async (more: boolean, signal?: AbortSignal) => {
    setLoading(true);
    try {
      const p = await api.get<Page<ActivityEntry>>(`${base}/activity` + query({ type: filter === "all" ? null : filter, limit: 25, cursor: more ? cursor : null }), { signal });
      setItems(xs => (more ? [...xs, ...p.items] : p.items));
      setCursor(p.nextCursor);
      setError(null);
    } catch (e) {
      if (!signal?.aborted) setError(errorMessage(e));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  };
  useEffect(() => {
    const c = new AbortController();
    void load(false, c.signal);
    return () => c.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [base, filter]);

  const rows = stats.data?.days ?? [];
  const total = (k: "received" | "sent") => rows.reduce((n, r) => n + r[k], 0);

  return (
    <div className="stack">
      {stats.error && <Alert tone="error">{stats.error}</Alert>}
      {stats.data && (
        <div>
          <div className="lg-totals"><span>{t("activity.lastDays", { days })}</span><span>{t.rich("activity.received", { b: s => <b>{s}</b>, count: t.number(total("received")) })}</span><span>{t.rich("activity.sent", { b: s => <b>{s}</b>, count: t.number(total("sent")) })}</span></div>
          <div className="mt">
            <DayBars rows={rows} series={[{ key: "received", label: t("activity.receivedSeries"), color: "var(--info)" }, { key: "sent", label: t("activity.sentSeries"), color: "var(--success)" }]} />
          </div>
        </div>
      )}
      <div>
        <Segmented<Filter> name={`activity-${userId ?? "me"}`} label={t("activity.show")} value={filter} onChange={setFilter}
          options={[{ value: "all", label: t("activity.everything"), icon: "activity" }, { value: "logins", label: t("activity.logins"), icon: "key" }, { value: "security", label: t("activity.security"), icon: "shield" }]} />
      </div>
      {error && <Alert tone="error">{error}</Alert>}
      {!loading && items.length === 0 && !error ? <EmptyState icon="activity" title={t("activity.empty")}>{t("activity.emptyText")}</EmptyState> : items.length > 0 && (
        <div className="lg-scroll">
          <table className="lg-table">
            <thead><tr><th>{t("activity.when")}</th><th>{t("activity.event")}</th><th>{t("activity.via")}</th><th className="lg-hide-sm">{t("activity.client")}</th><th className="num">{t("activity.times")}</th></tr></thead>
            <tbody>
              {items.map(a => {
                const { title, sub } = describe(a);
                const failed = a.action === "login_failed";
                return (
                  <tr key={a.id}>
                    <td className="nowrap">{formatDate(a.lastAt)}{a.count > 1 && <div className="lg-sub">{t("activity.first", { date: formatDate(a.at) })}</div>}</td>
                    <td>{failed ? <Status tone="danger">{title}</Status> : title}{sub && <div className="lg-sub">{sub}</div>}</td>
                    <td className="nowrap">{a.protocol === "system" ? t("proto.system") : PROTO_WORD[a.protocol] ?? (a.protocol || "-")}</td>
                    <td className="lg-hide-sm">{a.userAgent ? <span title={a.userAgent}>{describeAgent(a.userAgent)}</span> : <span className="faint">-</span>}</td>
                    <td className="num">{t.number(a.count)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {loading && <div className="btn-row"><Spinner /><span className="muted">{t("word.loading")}</span></div>}
      {cursor && !loading && <div className="btn-row"><Button onClick={() => void load(true)}>{t("action.loadMore")}</Button></div>}
    </div>
  );
}

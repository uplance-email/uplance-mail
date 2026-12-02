import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import { api, errorMessage, useServerEvents, type Page } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonLink, EmptyState, Panel, Segmented, Spinner, Status, type StatusTone } from "@/components/ui";
import { AdminFrame } from "../AdminFrame";
import { useT } from "./i18n";
import { ALERT_EVENT, type AlertItem, type Severity } from "./types";
import "./notifications.css";

const TONE: Record<Severity, StatusTone> = { critical: "danger", warning: "warn", info: "neutral" };
const SEVERITY = { critical: "severity.critical", warning: "severity.warning", info: "severity.info" } as const;

/** /admin/notifications — the notification center. */
export function NotificationsPage() {
  const t = useT();
  const toast = useToast();
  const [filter, setFilter] = useState<"all" | "unread">("all");
  const [items, setItems] = useState<AlertItem[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [more, setMore] = useState(false);

  const load = useCallback(async (cursor?: string) => {
    const q = new URLSearchParams({ limit: "50" });
    if (filter === "unread") q.set("unread", "1");
    if (cursor) q.set("cursor", cursor);
    try {
      const p = await api.get<Page<AlertItem>>(`/api/admin/notifications?${q}`);
      setItems(xs => (cursor && xs ? [...xs, ...p.items] : p.items));
      setNext(p.nextCursor);
      setError(null);
    } catch (e) { setError(errorMessage(e)); }
  }, [filter]);

  useEffect(() => { setItems(null); void load(); }, [load]);
  useServerEvents(() => void load(), [ALERT_EVENT, "resync"]);

  const markRead = async (a: AlertItem) => {
    if (a.read) return;
    setItems(xs => xs?.map(x => (x.id === a.id ? { ...x, read: true } : x)) ?? null);
    try { await api.post(`/api/admin/notifications/${a.id}/read`); } catch (e) { toast.error(e); }
  };
  const readAll = async () => {
    try { await api.post("/api/admin/notifications/read-all"); await load(); } catch (e) { toast.error(e); }
  };
  const loadMore = async () => { if (!next) return; setMore(true); await load(next); setMore(false); };

  const unread = items?.filter(a => !a.read).length ?? 0;
  return (
    <AdminFrame title={t("nav.notifications")} text={t("center.text")}
      actions={<>
        <Button icon="check" onClick={() => void readAll()} disabled={!items?.length}>{t("center.markAllRead")}</Button>
        <ButtonLink to="/admin/notifications/settings" icon="settings">{t("nav.settings")}</ButtonLink>
      </>}>
      <Panel>
        <div className="nt-bar">
          <Segmented name="nt-filter" label={t("center.show")} value={filter} onChange={setFilter}
            options={[{ value: "all", label: t("word.all") }, { value: "unread", label: t("center.unread") }]} />
          {items && unread > 0 && <span className="faint">{t("center.unreadShown", { count: unread })}</span>}
        </div>
        {error && <Alert tone="error">{error}</Alert>}
        {!items ? !error && <div className="nt-center"><Spinner /></div> : items.length === 0 ? (
          <EmptyState icon="circle-check" title={filter === "unread" ? t("center.caughtUp") : t("center.none")}>
            {t("center.noneText")}
          </EmptyState>
        ) : (
          <ul className="nt-list">
            {items.map(a => (
              <li key={a.id} className={a.read ? "nt-item" : "nt-item nt-unread"} onClick={() => void markRead(a)}>
                <div className="nt-head">
                  <Status tone={TONE[a.severity]}>{a.severity in SEVERITY ? t(SEVERITY[a.severity]) : a.severity}</Status>
                  <b className="nt-title">{a.title}</b>
                  {a.count > 1 && <span className="faint">×{a.count}</span>}
                  <span className="faint nt-time">{t.date(a.lastAt, "dateTime")}</span>
                </div>
                {a.body && <p className="nt-body">{a.body}</p>}
                <div className="nt-actions">
                  {a.link && <Link to={a.link} onClick={() => void markRead(a)}>{t("center.open")}</Link>}
                  {!a.read && <button type="button" className="nt-link" onClick={e => { e.stopPropagation(); void markRead(a); }}>{t("center.markRead")}</button>}
                </div>
              </li>
            ))}
          </ul>
        )}
        {next && <div className="btn-row mt"><Button loading={more} onClick={() => void loadMore()}>{t("action.loadMore")}</Button></div>}
      </Panel>
    </AdminFrame>
  );
}

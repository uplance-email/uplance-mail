// The unread admin-alert indicator for the app sidebar: a bell beside the
// Admin label linking to /admin/notifications, with the unread count.
// Renders nothing without the "admin" permission. Refreshes on
// "notify.alert" and "resync" server events.

import { useCallback, useEffect, useState } from "react";
import { NavLink } from "react-router";
import { api, can, useServerEvents, useSession } from "@/api";
import { useT } from "@/i18n";
import { ALERT_EVENT } from "./types";

export function useUnreadAlerts(enabled: boolean): number {
  const [count, setCount] = useState(0);
  const load = useCallback(() => {
    if (!enabled) return;
    api.get<{ count: number }>("/api/admin/notifications/unread").then(r => setCount(r.count), () => {});
  }, [enabled]);
  useEffect(() => { load(); }, [load]);
  useServerEvents(() => load(), [ALERT_EVENT, "resync"]);
  return enabled ? count : 0;
}

/** The bell glyph (the icon sprite has none). */
export function BellIcon() {
  return (
    <svg className="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9" />
      <path d="M10.3 21a1.94 1.94 0 0 0 3.4 0" />
    </svg>
  );
}

/** Beside the sidebar's Admin label (.sb-label-row), like the folders' "+" button. */
export function NotificationBell() {
  const s = useSession();
  const admin = s.status === "authenticated" && can(s.user, "admin");
  const n = useUnreadAlerts(admin);
  const t = useT();
  if (!admin) return null;
  const label = n > 0 ? t("nav.unreadNotifications", { count: n }) : t("nav.notifications");
  return (
    <NavLink className="sb-add sb-bell" to="/admin/notifications" end aria-label={label} title={label}>
      <BellIcon />
      {n > 0 && <small className="sb-badge" aria-hidden="true">{n > 99 ? "99+" : n}</small>}
    </NavLink>
  );
}

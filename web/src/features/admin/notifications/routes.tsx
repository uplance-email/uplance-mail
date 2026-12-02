// Notify feature routes (backend: internal/notify). The lead spreads
// `notificationAdminRoutes` into adminRoutes; the user's own push page
// (/settings/notifications) is routed in settings/routes.tsx.

import type { RouteObject } from "react-router";
import { RequireAdmin } from "@/api";
import { adminPage } from "../lazy";

export const notificationAdminRoutes: RouteObject[] = [
  { path: "/admin/notifications", element: <RequireAdmin>{adminPage("NotificationsPage")}</RequireAdmin> },
  { path: "/admin/notifications/settings", element: <RequireAdmin>{adminPage("NotificationSettingsPage")}</RequireAdmin> },
];

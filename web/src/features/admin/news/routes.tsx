// Admin: news posts to Telegram, Discord and the homepage, and the status
// page with its checks and the Telegram bot (backend: internal/news).
// Wire `adminNewsRoutes` next to `adminRoutes`.

import type { RouteObject } from "react-router";
import { RequireAdmin } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const adminNewsRoutes: RouteObject[] = [
  { path: "/admin/news", element: <RequireAdmin>{page("NewsPage")}</RequireAdmin> },
  { path: "/admin/news/status", element: <RequireAdmin>{page("StatusAdminPage")}</RequireAdmin> },
];

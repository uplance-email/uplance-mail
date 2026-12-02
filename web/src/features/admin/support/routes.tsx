// Admin: the support desk (backend: internal/support, /api/admin/support/*).
// The list, the tickets and the settings page are for the staff with the
// "support" permission (support, admin, owner); on the settings page the
// canned responses and help articles are theirs, the desk addresses and
// notifications the admins' ("admin"). Wire `adminSupportRoutes` next to
// `adminRoutes`.

import type { RouteObject } from "react-router";
import { RequireStaff } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const adminSupportRoutes: RouteObject[] = [
  { path: "/admin/support", element: <RequireStaff perm="support">{page("SupportPage")}</RequireStaff> },
  { path: "/admin/support/settings", element: <RequireStaff perm="support">{page("SupportSettingsPage")}</RequireStaff> },
  { path: "/admin/support/:id", element: <RequireStaff perm="support">{page("TicketPage")}</RequireStaff> },
];

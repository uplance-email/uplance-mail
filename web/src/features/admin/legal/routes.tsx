// Admin: operator data for the legal pages (backend: internal/legal,
// /api/admin/legal). Wire `adminLegalRoutes` next to `adminRoutes`.

import type { RouteObject } from "react-router";
import { RequireAdmin } from "@/api";
import { adminPage } from "../lazy";

export const adminLegalRoutes: RouteObject[] = [
  { path: "/admin/legal", element: <RequireAdmin>{adminPage("LegalAdminPage")}</RequireAdmin> },
];

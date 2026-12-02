// Admin: the public homepage's texts and sections (backend:
// internal/homecontent, /api/admin/home). Wire `adminHomeRoutes` next to
// `adminRoutes`.

import type { RouteObject } from "react-router";
import { RequireAdmin } from "@/api";
import { adminPage } from "../lazy";

export const adminHomeRoutes: RouteObject[] = [
  { path: "/admin/home", element: <RequireAdmin>{adminPage("HomeAdminPage")}</RequireAdmin> },
];

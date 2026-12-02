// Admin: the job board (backend: internal/jobs, /api/admin/jobs*). Postings
// and their applications, for admins ("admin"). The public side is
// features/jobs (/jobs). Wire `adminJobsRoutes` next to `adminRoutes`.

import type { ReactNode } from "react";
import type { RouteObject } from "react-router";
import { RequireStaff } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));
const admin = (el: ReactNode) => <RequireStaff perm="admin">{el}</RequireStaff>;

export const adminJobsRoutes: RouteObject[] = [
  { path: "/admin/jobs", element: admin(page("JobsAdminPage")) },
  { path: "/admin/jobs/new", element: admin(page("JobEditPage")) },
  { path: "/admin/jobs/:id", element: admin(page("JobEditPage")) },
];

// Feature: jobs — the public job board. Backend: internal/jobs
// (GET /api/public/jobs, GET /api/public/jobs/{slug}, POST .../apply).
// No login; App.tsx only imports `jobsRoutes`. Postings are written on
// /admin/jobs (features/admin/jobs). The pages load on first visit.

import type { RouteObject } from "react-router";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const jobsRoutes: RouteObject[] = [
  { path: "/jobs", element: page("JobsPage") },
  { path: "/jobs/:slug", element: page("JobPage") },
];

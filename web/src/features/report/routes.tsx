// Feature: report — the public notice form for illegal content (DSA Art. 16,
// contact point per Art. 11/12). Backend: internal/support (report.go,
// POST /api/support/report). No login; App.tsx only imports `reportRoutes`.
// Paths: /melden and the English alias /report; the text follows the app's
// language. The page loads on first visit.

import type { RouteObject } from "react-router";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const reportRoutes: RouteObject[] = [
  { path: "/melden", element: page("ReportPage") },
  { path: "/report", element: page("ReportPage") },
];

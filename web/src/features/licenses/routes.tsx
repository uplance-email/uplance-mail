// Feature: licenses — third-party components we ship and their licences.
// Backend: GET /api/legal/licenses (internal/legal, Go modules) and the
// static licenses/web.json the build writes (web/scripts/licenses.ts).
// Public, no login; App.tsx only imports `licensesRoutes`. One page for
// both paths; the text follows the app's language.

import type { RouteObject } from "react-router";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const licensesRoutes: RouteObject[] = [
  { path: "/licenses", element: page("LicensesPage") },
  { path: "/lizenzen", element: page("LicensesPage") },
];

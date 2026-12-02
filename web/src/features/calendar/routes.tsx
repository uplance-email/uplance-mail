// Feature: calendar — calendars shared with CalDAV clients.
// Backend: internal/dav (/api/calendar/*, CalDAV at /dav/).
// Paths: /calendar. The page loads on first visit (pages.ts is the chunk).

import type { RouteObject } from "react-router";
import { RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const calendarRoutes: RouteObject[] = [
  { path: "/calendar", element: <RequireAuth>{page("CalendarPage")}</RequireAuth> },
];

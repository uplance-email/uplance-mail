// Feature: booking — booking pages ("Terminbuchung"). Backend:
// internal/booking (/api/booking/*, /api/public/booking/*). Paths:
// /settings/booking (the owner's pages and bookings), /book/:slug (the
// public booking page) and /book/cancel (the visitor's cancel link; listed
// on its own so it never reads as a slug). App.tsx only imports
// `bookingRoutes` and <BookingSync/>; the pages load on first visit
// (pages.ts is the chunk).

import type { RouteObject } from "react-router";
import { RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const bookingRoutes: RouteObject[] = [
  { path: "/settings/booking", element: <RequireAuth>{page("BookingSettingsPage")}</RequireAuth> },
  { path: "/book/cancel", element: page("CancelPage") },
  { path: "/book/:slug", element: page("BookPage") },
];

// Feature: booking — booking pages ("Terminbuchung"). Backend:
// internal/booking (/api/booking/*, /api/public/booking/*). Paths:
// /settings/booking (the owner's pages and bookings), /book/:slug (the
// public booking page), and the links from the visitor's mails:
// /book/confirm (double opt-in), /book/cancel and /book/optout (listed on
// their own so they never read as a slug; reserved on the server). App.tsx only imports
// `bookingRoutes` and <BookingSync/>; the pages load on first visit
// (pages.ts is the chunk).

import type { RouteObject } from "react-router";
import { RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const bookingRoutes: RouteObject[] = [
  { path: "/settings/booking", element: <RequireAuth>{page("BookingSettingsPage")}</RequireAuth> },
  { path: "/book/cancel", element: page("CancelPage") },
  { path: "/book/confirm", element: page("ConfirmPage") },
  { path: "/book/optout", element: page("OptoutPage") },
  { path: "/book/:slug", element: page("BookPage") },
];

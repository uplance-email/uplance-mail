// Feature: pricing — paid plans through Stripe (backend: internal/billing).
// /preise and /pricing are the same public page; its words follow the app's
// language, like the legal pages (/impressum and /imprint). Settings → Plan
// & billing (PlanPage.tsx) is routed in settings/routes.tsx at
// /settings/plan; the admin's panels are in features/admin/billing.
// App.tsx only imports `pricingRoutes`. The page loads on first visit.

import type { RouteObject } from "react-router";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const pricingRoutes: RouteObject[] = [
  { path: "/preise", element: page("PricingPage") },
  { path: "/pricing", element: page("PricingPage") },
];

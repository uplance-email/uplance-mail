// Feature: help — "Hilfe & Support": the FAQ (everybody), the contact form
// and "Meine Anfragen" (signed in). Backend: internal/support (/api/support/*).
// Paths: /help (public; signed-in users get the app frame), /help/requests/:id.

import type { RouteObject } from "react-router";
import { RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const helpRoutes: RouteObject[] = [
  { path: "/help", element: page("HelpPage") },
  { path: "/hilfe", element: page("HelpPage") },
  { path: "/help/requests/:id", element: <RequireAuth>{page("RequestPage")}</RequireAuth> },
];

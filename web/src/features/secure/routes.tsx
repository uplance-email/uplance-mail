// Feature: secure — the public page of a password-protected message
// (docs/E2EE.md, stage C). Backend: internal/securemsg (/api/secure/s/*).
// No login; the page decrypts in the browser. App.tsx only imports
// `secureRoutes`. Path: /s/<id>. Loads on first visit.

import type { RouteObject } from "react-router";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const secureRoutes: RouteObject[] = [
  { path: "/s/:id", element: page("SecurePage") },
];

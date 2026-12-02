// Feature: contacts — address books shared with CardDAV clients.
// Backend: internal/dav (/api/contacts*, CardDAV at /dav/).
// Paths: /contacts. The page loads on first visit (pages.ts is the chunk).

import type { RouteObject } from "react-router";
import { RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const contactsRoutes: RouteObject[] = [
  { path: "/contacts", element: <RequireAuth>{page("ContactsPage")}</RequireAuth> },
];

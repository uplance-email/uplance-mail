// Feature: domains — bring your own domain: add, verify, DNS records, DKIM,
// mailboxes, aliases, forwards, catch-all.
// Owner: the domains agent (backend: internal/domains, /api/domains*).
// Everything in this folder is yours; App.tsx only imports `domainsRoutes`.
// Paths: /domains and below. The pages load on first visit (pages.ts is the
// chunk; see app/lazy.tsx).

import type { RouteObject } from "react-router";
import { RequireAdmin, RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const domainsRoutes: RouteObject[] = [
  { path: "/domains", element: <RequireAuth>{page("DomainsPage")}</RequireAuth> },
  { path: "/domains/new", element: <RequireAuth>{page("AddDomainPage")}</RequireAuth> },
  { path: "/domains/security", element: <RequireAuth><RequireAdmin>{page("SecurityPage")}</RequireAdmin></RequireAuth> },
  { path: "/domains/dmarc", element: <RequireAuth>{page("DomainDmarcPage")}</RequireAuth> },
  { path: "/domains/dmarc/reports/:id", element: <RequireAuth>{page("DomainDmarcReportPage")}</RequireAuth> },
  { path: "/domains/:id", element: <RequireAuth>{page("DomainPage")}</RequireAuth> },
];

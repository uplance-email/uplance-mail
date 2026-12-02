// Feature: admin — users, the team, platform domains, tiers and limits,
// reserved names, signup switch, queue, audit log.
// Owner: the admin agent (backend: internal/admin, /api/admin/*).
// Everything in this folder is yours; App.tsx only imports `adminRoutes`.
// Paths: /admin and below, each for the staff roles whose permission it
// needs (RequireStaff; api/session.tsx): "users" every role, "moderate"
// abuse and spam, "admin" the rest. The admin menu (app/adminNav.ts: the
// sidebar's groups and each page's row of group links) lists the same
// permission per page; a new page goes there too. The pages load on first visit (pages.ts is
// the chunk; see app/lazy.tsx).

import type { ReactNode } from "react";
import type { RouteObject } from "react-router";
import { RequireStaff, type Perm } from "@/api";
import { adminPage as page } from "./lazy";
import { notificationAdminRoutes } from "./notifications/routes";
import { adminNewsRoutes } from "./news/routes";
import { adminJobsRoutes } from "./jobs/routes";

const staff = (perm: Perm, el: ReactNode) => <RequireStaff perm={perm}>{el}</RequireStaff>;
const admin = (el: ReactNode) => staff("admin", el);

export const adminRoutes: RouteObject[] = [
  { path: "/admin", element: admin(page("OverviewPage")) },
  { path: "/admin/users", element: staff("users", page("UsersPage")) },
  { path: "/admin/users/:id", element: staff("users", page("UserPage")) },
  { path: "/admin/team", element: admin(page("TeamPage")) },
  // Documents the team signs before a role, and the signatures: the owner's
  // (internal/accounts/esign.go). The proof is a printable page of its own.
  { path: "/admin/documents", element: staff("owner", page("DocumentsAdminPage")) },
  { path: "/admin/signatures", element: staff("owner", page("SignaturesAdminPage")) },
  { path: "/admin/signatures/:id", element: staff("owner", page("SignatureProofPage")) },
  { path: "/admin/domains", element: admin(page("DomainsAdminPage")) },
  { path: "/admin/tiers", element: admin(page("TiersPage")) },
  // Sending pools for bulk customers (docs/BULK.md).
  { path: "/admin/pools", element: admin(page("PoolsPage")) },
  { path: "/admin/signup", element: admin(page("SignupPage")) },
  // Inbound: the stats are "moderate", the filter settings on the page "admin".
  { path: "/admin/spam", element: staff("moderate", page("SpamPage")) },
  { path: "/admin/queue", element: staff("moderate", page("QueuePage")) },
  // Held mail, blocks, suspensions; its settings tab is "admin".
  { path: "/admin/outbound-spam", element: staff("moderate", page("OutboundSpamPage")) },
  { path: "/admin/logs/delivery", element: staff("moderate", page("DeliveryLogPage")) },
  { path: "/admin/dmarc", element: admin(page("DmarcPage")) },
  { path: "/admin/dmarc/reports/:id", element: admin(page("DmarcReportPage")) },
  { path: "/admin/dmarc/settings", element: admin(page("DmarcSettingsPage")) },
  { path: "/admin/diagnostics", element: admin(page("DiagnosticsPage")) },
  { path: "/admin/backup", element: admin(page("BackupPage")) },
  // The Stripe account's bookkeeping: the owner's alone (internal/books).
  { path: "/admin/books", element: staff("owner", page("BooksPage")) },
  { path: "/admin/discord", element: admin(page("DiscordAdminPage")) },
  ...notificationAdminRoutes,
  ...adminNewsRoutes,
  ...adminJobsRoutes,
  { path: "/admin/audit", element: admin(page("AuditPage")) },
];

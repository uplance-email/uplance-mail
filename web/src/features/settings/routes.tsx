// Feature: settings — profile, password, app passwords, identities and
// signatures, vacation reply, forwarding, filters, appearance, mail apps.
// Owner: the accounts agent (backend: internal/accounts, /api/account/* and
// /api/settings/*). Everything in this folder is yours; App.tsx only imports
// `settingsRoutes`. Paths: /settings and below. The pages load on first
// visit (pages.ts is the chunk; see app/lazy.tsx).

import type { ReactNode } from "react";
import { Navigate, type RouteObject } from "react-router";
import { RequireAuth } from "@/api";
import { lazyGroup } from "@/app/lazy";

const settings = lazyGroup(() => import("./pages"));
const page = (el: ReactNode) => <RequireAuth>{el}</RequireAuth>;

export const settingsRoutes: RouteObject[] = [
  { path: "/settings", element: page(settings("SettingsHome")) },
  { path: "/settings/profile", element: page(settings("ProfilePage")) },
  // Konto: the profile page; the Discord link (internal/discord) returns here.
  { path: "/settings/account", element: page(settings("ProfilePage")) },
  { path: "/settings/security", element: page(settings("SecurityPage")) },
  // Plan & billing: paid plans through Stripe (features/pricing, internal/billing).
  { path: "/settings/plan", element: page(settings("PlanPage")) },
  // Zero-access storage: the account key, recovery key, mail apps (docs/E2EE.md).
  { path: "/settings/encryption", element: page(settings("EncryptionPage")) },
  { path: "/settings/addresses", element: page(settings("AddressesPage")) },
  // Hide-my-email aliases (internal/aliases).
  { path: "/settings/aliases", element: page(settings("AliasesPage")) },
  // Invite friends: the referral link and its counts (internal/referral).
  { path: "/settings/invite", element: page(settings("InvitePage")) },
  { path: "/settings/signature", element: page(settings("SignaturePage")) },
  { path: "/settings/vacation", element: page(settings("VacationPage")) },
  { path: "/settings/forwarding", element: page(settings("ForwardingPage")) },
  { path: "/settings/filters", element: page(settings("FiltersPage")) },
  { path: "/settings/appearance", element: page(settings("AppearancePage")) },
  { path: "/settings/connect", element: page(settings("ConnectPage")) },
  { path: "/settings/delete", element: page(settings("DeletePage")) },
  // Web Push on this user's devices (internal/notify).
  { path: "/settings/notifications", element: page(settings("NotificationsPage")) },
  // Documents to sign, like the commitment before a team role (internal/accounts/esign.go).
  { path: "/settings/documents", element: page(settings("DocumentsPage")) },
  { path: "/settings/documents/:id", element: page(settings("DocumentPage")) },
  // The printable proof: a page of its own, without the app's shell.
  { path: "/settings/documents/:id/proof", element: page(settings("DocumentProofPage")) },
  { path: "/settings/*", element: <Navigate to="/settings" replace /> },
];

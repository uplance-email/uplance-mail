// The admin area's map: a few groups of pages. The sidebar shows one entry
// per group (AppSidebar), each page shows its group's pages as a row of links
// above its title (features/admin/AdminTabs.tsx). A page is listed only for
// the roles whose permission its route needs (the guard in the feature's
// routes.tsx stays the real check; docs/TEAM.md says who may what), a group
// only when the viewer may open at least one of its pages. Paths are the
// routes as they are: deep links keep working, and a sub-path (/admin/users/7,
// /admin/dmarc/settings, /admin/support/12) belongs to the page whose path is
// its longest prefix.

import { can, type Perm, type User } from "@/api";
import type { IconAlias, IconName } from "@/components/ui";
import type { CommonKey } from "@/i18n";

export type AdminPage = { href: string; label: CommonKey; perm: Perm };
export type AdminGroup = { id: string; label: CommonKey; icon: IconName | IconAlias; pages: AdminPage[] };

export const ADMIN_GROUPS: AdminGroup[] = [
  { id: "overview", label: "nav.admin.overview", icon: "chart", pages: [
    { href: "/admin", label: "nav.admin.overview", perm: "admin" },
    { href: "/admin/notifications", label: "nav.notifications", perm: "admin" },
  ] },
  { id: "people", label: "nav.admin.people", icon: "users", pages: [
    { href: "/admin/users", label: "nav.admin.users", perm: "users" },
    { href: "/admin/team", label: "nav.admin.team", perm: "admin" },
    // Signed commitments before a team role: the owner's (docs/TEAM.md).
    { href: "/admin/documents", label: "nav.admin.documents", perm: "owner" },
    { href: "/admin/signatures", label: "nav.admin.signatures", perm: "owner" },
    { href: "/admin/jobs", label: "nav.admin.jobs", perm: "admin" },
  ] },
  { id: "support", label: "nav.admin.support", icon: "inbox", pages: [
    { href: "/admin/support", label: "nav.admin.tickets", perm: "support" },
    { href: "/admin/support/settings", label: "nav.admin.supportSettings", perm: "support" },
  ] },
  // Forward reviews are on the outgoing-spam page for moderators, on the
  // platform domains page (System) for admins.
  { id: "moderation", label: "nav.admin.moderation", icon: "shield", pages: [
    { href: "/admin/outbound-spam", label: "nav.admin.outboundSpam", perm: "moderate" },
    { href: "/admin/queue", label: "nav.admin.queue", perm: "moderate" },
    { href: "/admin/logs/delivery", label: "nav.admin.deliveryLog", perm: "moderate" },
    { href: "/admin/spam", label: "nav.admin.spam", perm: "moderate" },
  ] },
  { id: "content", label: "nav.admin.content", icon: "sparkles", pages: [
    { href: "/admin/news", label: "nav.admin.news", perm: "admin" },
    { href: "/admin/news/status", label: "nav.admin.status", perm: "admin" },
    { href: "/admin/home", label: "nav.admin.home", perm: "admin" },
    { href: "/admin/legal", label: "nav.admin.legal", perm: "admin" },
    { href: "/admin/discord", label: "nav.admin.discord", perm: "admin" },
  ] },
  { id: "system", label: "nav.admin.system", icon: "server", pages: [
    { href: "/admin/domains", label: "nav.admin.domains", perm: "admin" },
    { href: "/admin/tiers", label: "nav.admin.tiers", perm: "admin" },
    { href: "/admin/pools", label: "nav.admin.pools", perm: "admin" },
    { href: "/admin/signup", label: "nav.admin.signup", perm: "admin" },
    { href: "/admin/dmarc", label: "nav.admin.dmarc", perm: "admin" },
    { href: "/admin/diagnostics", label: "nav.admin.diagnostics", perm: "admin" },
    { href: "/admin/backup", label: "nav.admin.backups", perm: "admin" },
    { href: "/admin/books", label: "nav.admin.books", perm: "owner" },
    { href: "/admin/audit", label: "nav.admin.audit", perm: "admin" },
  ] },
];

const ALL = ADMIN_GROUPS.flatMap(g => g.pages.map(p => ({ group: g, page: p })));

/** The page (and its group) the path belongs to: the longest page path that is the path or a parent of it. */
export function adminPageAt(pathname: string): { group: AdminGroup; page: AdminPage } | null {
  const path = pathname.replace(/\/+$/, "") || "/";
  let best: { group: AdminGroup; page: AdminPage } | null = null;
  for (const x of ALL) {
    if (path !== x.page.href && !path.startsWith(x.page.href + "/")) continue;
    if (!best || x.page.href.length > best.page.href.length) best = x;
  }
  return best;
}

/**
 * The groups the user may open, each with only the pages they may open,
 * empty groups left out. Admins get the order above; support and moderators
 * have their own work first and the account lookup (Users) after it.
 */
export function adminGroupsFor(user: Pick<User, "permissions">): AdminGroup[] {
  const groups = ADMIN_GROUPS
    .map(g => ({ ...g, pages: g.pages.filter(p => can(user, p.perm)) }))
    .filter(g => g.pages.length > 0);
  if (can(user, "admin")) return groups;
  return [...groups.filter(g => g.id !== "people"), ...groups.filter(g => g.id === "people")];
}

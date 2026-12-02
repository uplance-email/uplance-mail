// The app's one menu, a floating panel on the left of every signed-in page:
// brand, Compose, the mail folders, Account, Admin (the staff: one entry per
// group of admin pages the viewer may open, adminNav.ts; the group's pages
// are a row of links on the page itself, features/admin/AdminTabs.tsx; the
// notification bell beside the label for admins), and the person with
// sign-out pinned at the bottom. Below 900px it is a drawer.

import { Link, NavLink, useLocation, useNavigate } from "react-router";
import { staffNeeds2FA, useServerEvents, useSession, useUser } from "@/api";
import { NotificationBell } from "@/features/admin/notifications/NotificationBell";
import { SeasonDecor } from "@/components/effects";
import { Brand } from "@/components/shell";
import { Avatar, Button, Icon, type IconAlias, type IconName } from "@/components/ui";
import { ContractLinks } from "@/features/contract/ContractLinks";
import { useMailboxes } from "@/features/mail/hooks";
import { MailFolders } from "@/features/mail/Sidebar";
import { useT, type CommonKey } from "@/i18n";
import { adminGroupsFor, adminPageAt, type AdminGroup } from "./adminNav";
import { useSignOut, type MailNav } from "./AppPage";

// except: sub-paths that have their own item (they do not also light this one up).
type Item = { href: string; label: CommonKey; icon: IconName | IconAlias; end?: boolean; except?: string[] };

const ACCOUNT: Item[] = [
  { href: "/contacts", label: "nav.contacts", icon: "users" },
  { href: "/calendar", label: "nav.calendar", icon: "calendar" },
  { href: "/settings", label: "nav.settings", icon: "settings", except: ["/settings/encryption", "/settings/aliases", "/settings/booking"] },
  { href: "/settings/encryption", label: "nav.encryption", icon: "shield" },
  { href: "/settings/aliases", label: "nav.aliases", icon: "eye-off" },
  { href: "/settings/booking", label: "nav.booking", icon: "clock" },
  { href: "/domains", label: "nav.domains", icon: "globe" },
  { href: "/help", label: "nav.help", icon: "message" },
];

// A team member whose role waits for two-factor sign-in: the one admin item.
const STAFF_2FA: Item = { href: "/settings/security", label: "nav.staff2fa", icon: "shield" };

// Sent to the person whose team role changed (internal/store/staff.go): the
// session is read again, so this menu and the route guards follow at once.
// A "resync" (events were lost) reads it again too.
const ROLE_EVENTS = ["staff.role_changed"];

const MAILBOX_EVENTS = ["message.added", "message.updated", "message.expunged", "mailbox.created", "mailbox.renamed", "mailbox.deleted"];

export function AppSidebar({ id, mailNav, onClose }: { id: string; mailNav?: MailNav; onClose: () => void }) {
  const user = useUser();
  const signOut = useSignOut();
  const navigate = useNavigate();
  const t = useT();
  const { refresh } = useSession();
  useServerEvents(() => { void refresh().catch(() => undefined); }, ROLE_EVENTS);
  const admin = adminGroupsFor(user);
  const compose = mailNav?.onCompose ?? (() => navigate("/mail/inbox?compose=1"));
  return (
    <aside className="sb" id={id} aria-label={t("nav.menu")}>
      <SeasonDecor slot="sidebar" />
      <div className="sb-head">
        <Brand href="/mail" />
        <Button size="sm" square variant="plain" icon="x" aria-label={t("nav.closeMenu")} className="sb-close" onClick={onClose} />
      </div>
      <Button variant="primary" icon="compose" block className="sb-compose" onClick={compose} tooltip={t("nav.composeTip")}>{t("nav.compose")}<SeasonDecor slot="button" /></Button>
      <div className="sb-scroll">
        <nav aria-label={t("nav.mailFolders")}>
          {mailNav
            ? <MailFolders mailboxes={mailNav.mailboxes} currentKey={mailNav.currentKey} onNewFolder={mailNav.onNewFolder} />
            : <LiveFolders onNewFolder={() => navigate("/mail/inbox?folder=new")} />}
        </nav>
        <Group label={t("nav.account")} items={ACCOUNT} />
        {admin.length > 0
          ? <AdminGroups groups={admin} />
          : staffNeeds2FA(user) && <Group label={t("nav.admin")} items={[STAFF_2FA]} />}
        {/* Always in reach while signed in (§ 312k, § 356a BGB): the public forms. */}
        <div className="sb-sep" />
        <ContractLinks variant="sidebar" />
      </div>
      <div className="sb-user">
        <Avatar name={user.displayName || user.email} />
        <span title={user.email}>{user.email}</span>
        <Button size="sm" square variant="plain" icon="logout" aria-label={t("nav.signOut")} tooltip={t("nav.signOut")} onClick={signOut} />
      </div>
    </aside>
  );
}

/** The folders outside the mail client: loaded here and kept current by push events. */
function LiveFolders({ onNewFolder }: { onNewFolder: () => void }) {
  const mbs = useMailboxes();
  useServerEvents(() => { void mbs.reload(); }, MAILBOX_EVENTS);
  return <MailFolders mailboxes={mbs.list} currentKey="" onNewFolder={onNewFolder} />;
}

/**
 * The admin groups: each links to the first of its pages the viewer may open
 * and is lit while any of its pages is open. A group with one page for this
 * viewer (Users for support and moderators) is named after that page.
 */
function AdminGroups({ groups }: { groups: AdminGroup[] }) {
  const t = useT();
  const { pathname } = useLocation();
  const here = adminPageAt(pathname);
  return (
    <nav aria-label={t("nav.admin")}>
      <div className="sb-sep" />
      <div className="sb-label sb-label-row">
        <span>{t("nav.admin")}</span>
        <NotificationBell />
      </div>
      <ul className="sb-list">
        {groups.map(g => {
          const label = t(g.pages.length === 1 ? g.pages[0].label : g.label);
          const current = here?.group.id === g.id;
          return (
            <li key={g.id}>
              <Link className="sb-item" to={g.pages[0].href} title={label}
                aria-current={current ? (here?.page.href === g.pages[0].href ? "page" : "true") : undefined}>
                <Icon name={g.icon} />
                <span>{label}</span>
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

function Group({ label, items }: { label: string; items: Item[] }) {
  const t = useT();
  const { pathname } = useLocation();
  return (
    <nav aria-label={label}>
      <div className="sb-sep" />
      <p className="sb-label">{label}</p>
      <ul className="sb-list">
        {items.map(it => (
          <li key={it.href}>
            <NavLink className="sb-item" to={it.href} title={t(it.label)} end={it.end || it.except?.some(p => pathname.startsWith(p))}>
              <Icon name={it.icon} />
              <span>{t(it.label)}</span>
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}

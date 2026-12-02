// The frame every signed-in page shares: a floating sidebar on the left (the
// brand, compose, the mail folders, account and admin links, the person with
// sign-out) and the main panel beside it. No top bar, no footer. Below 900px
// the sidebar is a drawer opened by <MenuButton>, and a "column" page scrolls
// the document itself rather than the panel (styles/mail.css, "Phones").
// Feature pages render inside:
//
//   export function DomainsPage() {
//     return <AppPage title="Domains">...</AppPage>;
//   }
//
// Owned by the core (like everything outside src/features). To add a link,
// edit AppSidebar rather than building a second menu.

import { createContext, useCallback, useContext, useEffect, useState, type MouseEvent, type ReactNode } from "react";
import { flushSync } from "react-dom";
import { useLocation, useNavigate } from "react-router";
import { useSession } from "@/api";
import { signOutHere } from "./AccountMenu";
import { SeasonDecor } from "@/components/effects";
import { EmptyState, Icon, PageTitle } from "@/components/ui";
import type { IconAlias, IconName } from "@/components/ui";
import { AccountNumberNotice } from "@/features/auth/AccountNumberNotice";
import { RecoveryBanner } from "@/features/keys/RecoveryBanner";
import { NoticesBanner } from "@/features/notices/NoticesBanner";
import { DomainInvitesBanner } from "@/features/domains/DomainInvitesBanner";
import { TermsNotice } from "@/features/legal/TermsNotice";
import type { Mailbox } from "@/features/mail/types";
import { useT } from "@/i18n";
import { BRAND } from "@/lib/brand";
import { cx } from "@/lib/cx";
import { AppSidebar } from "./AppSidebar";

/** What the mail client hands the sidebar so both show the same folders. */
export type MailNav = {
  mailboxes: Mailbox[] | null;
  /** The open folder's key, "search" or "". */
  currentKey: string;
  onCompose: () => void;
  onNewFolder: () => void;
};

const MENU_BUTTON_ID = "app-menu-button";
const Drawer = createContext<{ open: boolean; setOpen: (o: boolean) => void }>({ open: false, setOpen: () => {} });

/** Signs out, then goes to the sign-in page. */
export function useSignOut() {
  const { logout } = useSession();
  const navigate = useNavigate();
  // To another account still signed in in this browser, else to the sign-in page.
  return useCallback(() => {
    void signOutHere(logout, path => navigate(path));
  }, [logout, navigate]);
}

/**
 * A signed-in page: sets the document title, puts the sidebar beside it and
 * the children in the main panel. layout "column" (default) centres them in
 * a reading column; "app" hands the whole panel to a full-height tool (the
 * mail client), which then shows <MenuButton> itself. Use inside RequireAuth.
 */
export function AppPage({ title, layout = "column", mailNav, children }: {
  title: string;
  layout?: "column" | "app";
  mailNav?: MailNav;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const { pathname, search } = useLocation();
  const t = useT();
  useEffect(() => setOpen(false), [pathname, search]);

  const close = useCallback(() => {
    // The menu button lives in the main column, inert while the drawer is
    // open: commit the close first, then it can take focus again.
    flushSync(() => setOpen(false));
    document.getElementById(MENU_BUTTON_ID)?.focus();
  }, []);
  // The drawer exists up to 900px only: wider, it is the plain sidebar and
  // must not leave the main column inert.
  useEffect(() => {
    if (!open) return;
    const wide = window.matchMedia("(min-width: 901px)");
    const onChange = () => { if (wide.matches) setOpen(false); };
    onChange();
    wide.addEventListener("change", onChange);
    return () => wide.removeEventListener("change", onChange);
  }, [open]);
  useEffect(() => {
    if (!open) return;
    document.querySelector<HTMLElement>("#app-sidebar .sb-close")?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.preventDefault(); e.stopImmediatePropagation(); close(); }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open, close]);

  return (
    <Drawer.Provider value={{ open, setOpen }}>
      <title>{`${title} · ${BRAND}`}</title>
      <div className="app" data-layout={layout} data-drawer={open ? "open" : undefined}>
        <a className="skip-link" href="#main" onClick={skipToMain}>{t("nav.skip")}</a>
        <AppSidebar id="app-sidebar" mailNav={mailNav} onClose={close} />
        {open && <div className="app-scrim" aria-hidden="true" onClick={close} />}
        {/* While the drawer is open, the page behind it can't be focused or read out. */}
        <div className="main-wrap" inert={open || undefined}>
          <main id="main" tabIndex={-1} className={cx("main", `main-${layout}`)}>
            {layout === "column" ? (
              <>
                <MenuButton floating />
                <div className="main-col">{children}</div>
              </>
            ) : children}
          </main>
          <SeasonDecor slot="main" />
        </div>
        <AccountNumberNotice />
        <RecoveryBanner />
        <NoticesBanner />
        <DomainInvitesBanner />
        <TermsNotice />
      </div>
    </Drawer.Provider>
  );
}

/** The skip link moves focus past the sidebar without touching the URL. */
function skipToMain(e: MouseEvent<HTMLAnchorElement>) {
  e.preventDefault();
  document.getElementById("main")?.focus();
}

/**
 * Opens the sidebar drawer; only shown below 900px. floating pins it to the
 * main panel's top-left corner (sticky; hidden while the page scrolls down,
 * back on any scroll up); otherwise it sits in a toolbar. label, when
 * given, is shown next to the icon (e.g. the open folder).
 */
export function MenuButton({ floating, label, count }: { floating?: boolean; label?: string; count?: number }) {
  const { open, setOpen } = useContext(Drawer);
  const t = useT();
  // Floating, it steps out of the way while the page scrolls down (it would
  // cover the text under it) and comes back as soon as it scrolls up.
  const [tucked, setTucked] = useState(false);
  useEffect(() => {
    if (!floating) return;
    let last = window.scrollY;
    const onScroll = () => {
      const y = window.scrollY;
      if (Math.abs(y - last) < 8) return;
      setTucked(y > last && y > 64);
      last = y;
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, [floating]);
  return (
    <button
      id={MENU_BUTTON_ID}
      type="button"
      className={cx("btn btn-sm menu-btn", floating && "menu-btn-floating", !label && "btn-square")}
      aria-label={label ? t("nav.openMenuFor", { label }) : t("nav.openMenu")}
      aria-expanded={open}
      aria-controls="app-sidebar"
      data-tucked={(floating && tucked) || undefined}
      onClick={() => setOpen(true)}
    >
      <Icon name="menu" />
      {label && <span>{label}</span>}
      {count ? <small>{count}</small> : null}
    </button>
  );
}

/** Stands in for a page a feature has not built yet. */
export function Placeholder({ title, text, icon = "clock" }: { title: string; text: string; icon?: IconName | IconAlias }) {
  const t = useT();
  return (
    <AppPage title={title}>
      <PageTitle title={title} />
      <EmptyState icon={icon} title={t("nav.notBuilt")}>{text}</EmptyState>
    </AppPage>
  );
}

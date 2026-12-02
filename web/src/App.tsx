import { useRoutes, type RouteObject } from "react-router";
import { SessionProvider } from "@/api";
import { LazyPages, lazyGroup } from "@/app/lazy";
import { BackgroundEffects, SeasonLayer, SeasonProvider } from "@/components/effects";
import { Providers } from "@/components/providers";
import { IconSprite } from "@/components/ui/Icon";
import { adminHomeRoutes } from "@/features/admin/home/routes";
import { adminLegalRoutes } from "@/features/admin/legal/routes";
import { adminRoutes } from "@/features/admin/routes";
import { adminSupportRoutes } from "@/features/admin/support/routes";
import { PasswordChangeGate } from "@/features/auth/PasswordChangeRequired";
import { authRoutes } from "@/features/auth/routes";
import { BookingSync } from "@/features/booking/BookingSync";
import { bookingRoutes } from "@/features/booking/routes";
import { RecoveryKeyGate } from "@/features/keys/RecoveryKey";
import { ResetNoticeGate } from "@/features/keys/ResetNotice";
import { UnlockProvider } from "@/features/keys/UnlockDialog";
import { calendarRoutes } from "@/features/calendar/routes";
import { contactsRoutes } from "@/features/contacts/routes";
import { contractRoutes } from "@/features/contract/routes";
import { domainsRoutes } from "@/features/domains/routes";
import { helpRoutes } from "@/features/help/routes";
import { jobsRoutes } from "@/features/jobs/routes";
import { homeRoutes } from "@/features/home/routes";
import { legalRoutes } from "@/features/legal/routes";
import { licensesRoutes } from "@/features/licenses/routes";
import { mailRoutes } from "@/features/mail/routes";
import { noticesRoutes } from "@/features/notices/routes";
import { guidesRoutes } from "@/features/guides/routes";
import { pricingRoutes } from "@/features/pricing/routes";
import { reportRoutes } from "@/features/report/routes";
import { secureRoutes } from "@/features/secure/routes";
import { settingsRoutes } from "@/features/settings/routes";
import { I18nProvider } from "@/i18n";
import { LanguageSync } from "@/i18n/sync";
import { NotFound } from "@/pages/NotFound";

// The route table. Each feature owns a folder under src/features and exports
// its routes from routes.tsx; adding a page means editing that file, not this
// one. Path ownership:
//
//   home      / /home                         (public homepage, 3D scene)
//   auth      /login /signup /forgot /reset     (signed-out pages)
//   mail      /mail/*
//   secure    /s/:id                           (public password-protected message)
//   settings  /settings/*
//   domains   /domains/*
//   admin     /admin/*
//   pricing   /preise /pricing                 (public plans; /settings/plan is in settings)
//   contract  /kuendigen /widerrufen /widerruf (and /cancel /withdraw /withdrawal: public consumer-law pages)
//   report    /melden /report                  (public notice of illegal content, DSA Art. 16)
//   licenses  /licenses /lizenzen              (public third-party licences)
//   jobs      /jobs /jobs/:slug                (public job board; postings on /admin/jobs)
//   notices   /notices                         (decisions about the account, held mail)
//   booking   /settings/booking /book/:slug    (booking pages; /book/cancel is the visitor's cancel link)
//
// The front page, the auth pages and 404 are in the main bundle; every other
// route group is its own chunk, loaded on first visit (app/lazy.tsx).
const uiPage = lazyGroup(() => import("@/pages/UiPage"));

const routes: RouteObject[] = [
  ...homeRoutes,
  ...authRoutes,
  ...mailRoutes,
  ...bookingRoutes,
  ...settingsRoutes,
  ...domainsRoutes,
  ...contactsRoutes,
  ...calendarRoutes,
  ...adminRoutes,
  ...adminSupportRoutes,
  ...adminHomeRoutes,
  ...adminLegalRoutes,
  ...legalRoutes,
  ...pricingRoutes,
  ...guidesRoutes,
  ...contractRoutes,
  ...reportRoutes,
  ...licensesRoutes,
  ...noticesRoutes,
  ...secureRoutes,
  ...helpRoutes,
  ...jobsRoutes,
  { path: "/ui", element: uiPage("UiPage") },
  { path: "*", element: <NotFound /> },
];

/**
 * The language, the icon sprite once, the season (its canvases and page
 * decorations), the providers (toasts, confirm, session), then the routes.
 */
export function App() {
  const page = useRoutes(routes);
  return (
    <I18nProvider>
      <SeasonProvider>
        <IconSprite />
        <BackgroundEffects />
        <SeasonLayer />
        <Providers>
          <SessionProvider>
            <LanguageSync />
            <UnlockProvider />
            <BookingSync />
            {/* After a reset by an administrator only the password change shows, whatever the route (docs/E2EE.md). */}
            <LazyPages><PasswordChangeGate><RecoveryKeyGate><ResetNoticeGate>{page}</ResetNoticeGate></RecoveryKeyGate></PasswordChangeGate></LazyPages>
          </SessionProvider>
        </Providers>
      </SeasonProvider>
    </I18nProvider>
  );
}

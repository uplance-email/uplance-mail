// Feature: guides — public pages for people looking for a new mail provider:
// the comparison with Proton Mail, Tuta, Posteo and Gmail (/vergleich,
// /compare), the move guide (/umzug, /move), free email with your own
// domain (/eigene-domain, /own-domain) and the guides index with its
// long-form articles (/ratgeber, /guides). Unlike the legal pages and /preise,
// each path names its language and the page shows that language whatever
// the visitor's setting (Guide.tsx, LocaleScope), so search engines index
// each language under its own URL; the server sends title, description,
// canonical and hreflang (internal/httpapi/seo.go). Paths: paths.ts.
// App.tsx only imports `guidesRoutes`. The pages load on first visit.

import type { RouteObject } from "react-router";
import { lazyGroup } from "@/app/lazy";

const page = lazyGroup(() => import("./pages"));

export const guidesRoutes: RouteObject[] = [
  { path: "/vergleich", element: page("CompareHub") },
  { path: "/compare", element: page("CompareHub") },
  { path: "/vergleich/proton", element: page("CompareProton") },
  { path: "/compare/proton", element: page("CompareProton") },
  { path: "/vergleich/tuta", element: page("CompareTuta") },
  { path: "/compare/tuta", element: page("CompareTuta") },
  { path: "/vergleich/posteo", element: page("ComparePosteo") },
  { path: "/compare/posteo", element: page("ComparePosteo") },
  { path: "/vergleich/gmail", element: page("CompareGmail") },
  { path: "/compare/gmail", element: page("CompareGmail") },
  { path: "/umzug", element: page("MovePage") },
  { path: "/move", element: page("MovePage") },
  { path: "/eigene-domain", element: page("OwnDomainPage") },
  { path: "/own-domain", element: page("OwnDomainPage") },
  { path: "/ratgeber", element: page("ArticlesHub") },
  { path: "/guides", element: page("ArticlesHub") },
  { path: "/ratgeber/verschluesselte-mail-eigene-domain", element: page("EncDomainArticle") },
  { path: "/guides/encrypted-email-own-domain", element: page("EncDomainArticle") },
  { path: "/ratgeber/wechsel-von-gmail", element: page("LeavingGmailArticle") },
  { path: "/guides/leaving-gmail", element: page("LeavingGmailArticle") },
  { path: "/ratgeber/team-postfach-ohne-nutzergebuehr", element: page("TeamNoFeesArticle") },
  { path: "/guides/team-email-no-per-user-fees", element: page("TeamNoFeesArticle") },
  { path: "/ratgeber/quantensichere-mail", element: page("QuantumArticle") },
  { path: "/guides/quantum-safe-email", element: page("QuantumArticle") },
];

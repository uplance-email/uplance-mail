// Feature: guides — public pages for people looking for a new mail provider:
// the comparison with Proton Mail, Tuta, Posteo and Gmail (/vergleich,
// /compare), the move guide (/umzug, /move) and free email with your own
// domain (/eigene-domain, /own-domain). Unlike the legal pages and /preise,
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
];

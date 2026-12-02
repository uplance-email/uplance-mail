// Feature: legal — Impressum, Datenschutzerklärung, Nutzungsbedingungen, Transparenz.
// Backend: internal/legal (GET /api/legal, operator data from the admin).
// Public pages, no login; App.tsx only imports `legalRoutes`.
// Paths: /impressum, /datenschutz, /nutzungsbedingungen and the English
// aliases /imprint, /privacy, /terms; /whitepaper (data & security
// whitepaper, one path for both languages); /transparenz (/transparency) is
// in the card's nav only, not the footer. The text follows the app's
// language (the DE/EN switch under the card). The pages load on first visit.
// On the Tor onion host the Impressum, privacy policy and terms show only a
// link to the clearnet site (ClearnetGate: the operator is never named over
// Tor); the whitepaper and the transparency report stay readable there.

import type { RouteObject } from "react-router";
import { lazyGroup } from "@/app/lazy";
import { ClearnetGate } from "./ClearnetGate";

const page = lazyGroup(() => import("./pages"));
const clearnet = (name: Parameters<typeof page>[0]) => <ClearnetGate>{page(name)}</ClearnetGate>;

export const legalRoutes: RouteObject[] = [
  { path: "/impressum", element: clearnet("ImprintPage") },
  { path: "/imprint", element: clearnet("ImprintPage") },
  { path: "/datenschutz", element: clearnet("PrivacyPage") },
  { path: "/privacy", element: clearnet("PrivacyPage") },
  { path: "/nutzungsbedingungen", element: clearnet("TermsPage") },
  { path: "/terms", element: clearnet("TermsPage") },
  { path: "/transparenz", element: page("TransparencyPage") },
  { path: "/transparency", element: page("TransparencyPage") },
  { path: "/whitepaper", element: page("WhitepaperPage") },
];

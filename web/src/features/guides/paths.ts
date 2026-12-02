// The guides' paths, one per language. Its own tiny module so the homepage,
// the pricing page and the help page can link the guides without loading
// their words. The server knows the same pairs (internal/httpapi/seo.go
// langPages: title, description, canonical, hreflang); routes.tsx lists them
// as literals (web/scripts/routes.ts reads them from there).

import type { Locale, LocalePaths } from "@/i18n";

export const GUIDE_PATHS = {
  compare: { de: "/vergleich", en: "/compare" },
  proton: { de: "/vergleich/proton", en: "/compare/proton" },
  tuta: { de: "/vergleich/tuta", en: "/compare/tuta" },
  posteo: { de: "/vergleich/posteo", en: "/compare/posteo" },
  gmail: { de: "/vergleich/gmail", en: "/compare/gmail" },
  move: { de: "/umzug", en: "/move" },
  ownDomain: { de: "/eigene-domain", en: "/own-domain" },
} as const satisfies Record<string, LocalePaths>;

export type GuideId = keyof typeof GUIDE_PATHS;

/** The competitors with a page of their own, in the order the hub lists them. */
export const PROVIDERS = ["proton", "tuta", "posteo", "gmail"] as const;
export type ProviderId = (typeof PROVIDERS)[number];

export function guidePath(id: GuideId, locale: Locale): string {
  return GUIDE_PATHS[id][locale];
}

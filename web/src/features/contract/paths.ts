// The paths of the consumer-law pages in the app's language. Their own tiny
// module, without words, so footers, the sidebar and the plan page can link
// them without loading the forms.
//
//   /kuendigen   /cancel      the cancellation button's page (§ 312k BGB)
//   /widerrufen  /withdraw    the withdrawal function (§ 356a BGB)
//   /widerruf    /withdrawal  the withdrawal instructions (Widerrufsbelehrung, features/legal)

import type { Locale } from "@/i18n";

export function cancelPath(locale: Locale): string {
  return locale === "en" ? "/cancel" : "/kuendigen";
}

export function withdrawPath(locale: Locale): string {
  return locale === "en" ? "/withdraw" : "/widerrufen";
}

export function withdrawalInfoPath(locale: Locale): string {
  return locale === "en" ? "/withdrawal" : "/widerruf";
}

/** The privacy policy, features/legal. */
export function privacyPath(locale: Locale): string {
  return locale === "en" ? "/privacy" : "/datenschutz";
}

/** The terms of use (AGB), features/legal. */
export function termsPath(locale: Locale): string {
  return locale === "en" ? "/terms" : "/nutzungsbedingungen";
}

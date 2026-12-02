// The pricing page's path in the app's language (/preise, /pricing). Its own
// tiny module so the homepage and the status page can link it without
// loading the pricing words.

import type { Locale } from "@/i18n";

/** The anchor of the custom plan block on the pricing page (CustomPlan.tsx). */
export const CUSTOM_ANCHOR = "custom";

export function pricingPath(locale: Locale): string {
  return locale === "en" ? "/pricing" : "/preise";
}

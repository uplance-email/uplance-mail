// Footer links to the public service pages that are not legal texts: the
// notice form for illegal content (DSA Art. 16, /melden /report) and the
// third-party licences (/lizenzen /licenses) and the job board (/jobs). Meant to sit inside the
// footer's nav (LegalLinks), e.g. right before the language switch:
//
//   <ServiceLinks />   // renders "· Rechtswidrige Inhalte melden · Lizenzen · Jobs"
//
// Both pages carry no operator data, so they stay on the onion host too.

import { Fragment } from "react";
import { Link } from "react-router";
import { useLocale } from "@/i18n";
import { useT } from "./i18nServiceLinks";

export const SERVICE_PAGES = [
  { path: "/melden", en: "/report", key: "links.report" },
  { path: "/lizenzen", en: "/licenses", key: "links.licenses" },
  // The public job board (features/jobs); one path for both languages.
  { path: "/jobs", en: "/jobs", key: "links.jobs" },
] as const;

/** The links, each after a "·" separator (leading = false drops the first one); className goes on both. */
export function ServiceLinks({ leading = true, className }: { leading?: boolean; className?: string }) {
  const t = useT();
  const en = useLocale() === "en";
  return (
    <>
      {SERVICE_PAGES.map((p, i) => (
        <Fragment key={p.path}>
          {(leading || i > 0) && <span aria-hidden className={className}>·</span>}
          <Link className={className} to={en ? p.en : p.path}>{t(p.key)}</Link>
        </Fragment>
      ))}
    </>
  );
}

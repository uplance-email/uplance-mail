// Custom plans (docs/BILLING.md, "Custom plans"): for customers who need more
// than the listed plans. The pricing page shows a block after the plan
// cards (#custom); places in the app where a plan limit is reached show one
// short line (NeedMore). Both offer the booking page and the sales address
// of the instance settings sales.* (GET /api/billing/plans → sales); with
// neither set, the line links to the block on the pricing page.

import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router";
import { api } from "@/api";
import { ButtonRow } from "@/components/ui";
import { composeHref } from "@/features/mail/prefill";
import { defineMessages, useLocale, type Translation } from "@/i18n";
import { cx } from "@/lib/cx";
import { CUSTOM_ANCHOR, pricingPath } from "./paths";
import type { BillingPlans, Sales } from "./types";

const en = {
  "custom.title": "Custom",
  "custom.text": "Need more storage, more mailboxes, higher sending limits or your own terms? We put together a plan that fits.",
  "custom.price": "On request",
  "custom.book": "Book a call",
  "custom.email": "Email us",
  "custom.subject": "Custom plan",
  "custom.needMore": "Need more? We'll find a plan that fits.",
  "custom.more": "Custom plans",
};

const de: Translation<typeof en> = {
  "custom.title": "Individuell",
  "custom.text": "Mehr Speicher, mehr Postfächer, mehr Versand oder eigene Bedingungen? Wir stellen dir einen Plan nach Maß zusammen.",
  "custom.price": "Auf Anfrage",
  "custom.book": "Termin buchen",
  "custom.email": "Schreib uns",
  "custom.subject": "Individueller Plan",
  "custom.needMore": "Brauchst du mehr? Wir finden einen Plan, der passt.",
  "custom.more": "Plan nach Maß",
};

const { useT } = defineMessages(en, de);

/** The booking page if it is an https URL (the server checks it too), else "". */
export function bookingHref(s: Sales | null | undefined): string {
  const v = s?.bookingUrl ?? "";
  try {
    return v && new URL(v).protocol === "https:" ? v : "";
  } catch {
    return "";
  }
}

/**
 * Where "Email us" goes: compose in the app when signed in, else a mailto:
 * link with local part, domain and subject each encoded, so nothing in it
 * can add headers or recipients. "" without an address.
 */
export function emailHref(addr: string, subject: string, inApp: boolean): string {
  const at = addr.lastIndexOf("@");
  if (at <= 0 || at === addr.length - 1) return "";
  if (inApp) return composeHref({ to: addr, subject });
  return `mailto:${encodeURIComponent(addr.slice(0, at))}@${encodeURIComponent(addr.slice(at + 1))}?subject=${encodeURIComponent(subject)}`;
}

// One request per page load for every NeedMore line (public, cached data).
let salesLoad: Promise<Sales | null> | null = null;

function loadSales(): Promise<Sales | null> {
  salesLoad ??= api.get<BillingPlans>("/api/billing/plans").then(
    p => (p && typeof p.sales === "object" && p.sales) || null,
    () => { salesLoad = null; return null; },
  );
  return salesLoad;
}

/** The sales contact: undefined while loading, null when there is none. */
function useSales(): Sales | null | undefined {
  const [s, setS] = useState<Sales | null | undefined>(undefined);
  useEffect(() => {
    let live = true;
    void loadSales().then(v => { if (live) setS(v); });
    return () => { live = false; };
  }, []);
  return s;
}

/** The block after the plan cards on /preise and /pricing. */
export function CustomPlanBlock({ sales, signedIn }: { sales: Sales | null | undefined; signedIn: boolean }) {
  const t = useT();
  const book = bookingHref(sales);
  const mail = emailHref(sales?.email ?? "", t("custom.subject"), signedIn);
  const { hash } = useLocation();
  const ref = useRef<HTMLElement>(null);
  // /preise#custom (the NeedMore line, the guides): the block renders only
  // after the plans load, so the browser's own jump comes too early.
  useEffect(() => {
    if (hash === `#${CUSTOM_ANCHOR}`) ref.current?.scrollIntoView({ block: "start" });
  }, [hash]);
  return (
    <section ref={ref} id={CUSTOM_ANCHOR} className="home-card pr-custom" aria-labelledby="pr-custom-title">
      <div className="pr-custom-head">
        <h2 id="pr-custom-title">{t("custom.title")}</h2>
        <span className="pr-custom-price">{t("custom.price")}</span>
      </div>
      <p className="pr-custom-text">{t("custom.text")}</p>
      {(book || mail) && (
        <ButtonRow className="pr-custom-actions">
          {book && <a className="btn btn-primary" href={book} target="_blank" rel="noreferrer">{t("custom.book")}</a>}
          {mail && (signedIn
            ? <Link className={cx("btn", book ? "btn-ghost" : "btn-primary")} to={mail}>{t("custom.email")}</Link>
            : <a className={cx("btn", book ? "btn-ghost" : "btn-primary")} href={mail}>{t("custom.email")}</a>)}
        </ButtonRow>
      )}
    </section>
  );
}

/**
 * One short line where a plan limit is reached: "Need more? …" with the
 * booking page and the sales address (compose), or a link to the block on
 * the pricing page.
 */
export function NeedMore({ className }: { className?: string }) {
  const t = useT();
  const locale = useLocale();
  const sales = useSales();
  if (sales === undefined) return null;
  const book = bookingHref(sales);
  const mail = emailHref(sales?.email ?? "", t("custom.subject"), true);
  return (
    <p className={cx("muted need-more", className)}>
      {t("custom.needMore")}{" "}
      {book && <a href={book} target="_blank" rel="noreferrer">{t("custom.book")}</a>}
      {book && mail && " · "}
      {mail && <Link to={mail}>{t("custom.email")}</Link>}
      {!book && !mail && <Link to={`${pricingPath(locale)}#${CUSTOM_ANCHOR}`}>{t("custom.more")}</Link>}
    </p>
  );
}

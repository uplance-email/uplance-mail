import { useEffect, useRef, useState, type MouseEvent, type ReactNode, type RefObject } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router";
import { api, HOME_PATH, useSession } from "@/api";
import { AuthLayout } from "@/components/shell";
import { Icon, Spinner } from "@/components/ui";
import { useLocale } from "@/i18n";
import { BRAND } from "@/lib/brand";
import { isOnion } from "@/lib/env";
import { ClearnetLink } from "./clearnet";
import { hashId, scrollToWhenPresent } from "./hashTarget";
import { LEGAL_PAGES, LegalLinks } from "./LegalLinks";
import { EMPTY_OPERATOR, type LegalInfo, type Operator } from "./types";
import "./legal.css";

export type Lang = "de" | "en";

/** The card's page nav: the footer pages plus the transparency report (not in the footer). */
export const LEGAL_NAV = [
  ...LEGAL_PAGES,
  { path: "/transparenz", en: "/transparency", de: "Transparenz", label: "Transparency" },
  { path: "/widerruf", en: "/withdrawal", de: "Widerruf", label: "Withdrawal" },
] as const;

/** Legal pages that name the operator: over Tor they open on the clearnet site. */
const CLEARNET_ONLY = new Set<string>(["/impressum", "/datenschutz", "/nutzungsbedingungen", "/widerruf"]);

/** The operator data; null while loading. A failed load counts as "not filled in yet". */
export function useLegalInfo(): LegalInfo | null {
  const [info, setInfo] = useState<LegalInfo | null>(null);
  useEffect(() => {
    const ctl = new AbortController();
    api.get<LegalInfo>("/api/legal", { signal: ctl.signal })
      .then(setInfo)
      .catch(() => { if (!ctl.signal.aborted) setInfo({ operator: EMPTY_OPERATOR, configured: false, updatedAt: null, hostRamOnly: false, davSealed: false, onionHost: "" }); });
    return () => ctl.abort();
  }, []);
  return info;
}

/**
 * The app's language (the DE/EN switch under the card, Settings, the
 * browser). A link with ?lang=de or ?lang=en shows that version without
 * changing the choice (the English summary links to the binding German text).
 */
export function useLang(): Lang {
  const [params] = useSearchParams();
  const locale = useLocale();
  const q = params.get("lang");
  return q === "de" || q === "en" ? q : locale;
}

/** Scrolls to the address's #anchor once the page text that holds it is there (hashTarget.ts). */
function useScrollToHash(box: RefObject<HTMLElement | null>) {
  const { hash } = useLocation();
  useEffect(() => {
    const id = hashId(hash);
    const root = box.current;
    if (!id || !root) return;
    return scrollToWhenPresent(id, root);
  }, [hash, box]);
}

/** History state the card's page nav carries: how many steps back the page before the legal pages is. */
type BackState = { legalBack?: number } | null;

/**
 * The way out of the legal pages: back to where the visitor came from, past
 * any tabs clicked in the card's nav. Opened directly (a new tab, a typed
 * address, the desktop app's first page) there is nothing in the app to go
 * back to, so it goes to the mailbox when signed in, else to the start page.
 */
export function useLegalBack() {
  const loc = useLocation();
  const navigate = useNavigate();
  const { status } = useSession();
  const carried = (loc.state as BackState)?.legalBack;
  // location.key is "default" on the first page the app loaded.
  const steps = carried ?? (loc.key === "default" ? 0 : 1);
  const fallback = status === "authenticated" ? HOME_PATH : "/";
  return {
    href: fallback,
    /** State for a tab link: one more step to go back. */
    next: { legalBack: steps > 0 ? steps + 1 : 0 } satisfies BackState,
    onClick: (e: MouseEvent<HTMLAnchorElement>) => {
      if (steps <= 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
      e.preventDefault();
      navigate(-steps);
    },
  };
}

/**
 * A legal page: the auth layout with a wide card, page nav, title and Stand.
 * actions sit next to the title (the whitepaper's print button); className
 * goes on the card (the whitepaper's print styles hang off it).
 */
export function LegalLayout({ page, title, stand, actions, className, children }: {
  page: (typeof LEGAL_NAV)[number]["path"]; title: string; stand?: string; actions?: ReactNode; className?: string; children: ReactNode;
}) {
  const lang = useLang();
  const card = useRef<HTMLElement>(null);
  const loc = useLocation();
  const back = useLegalBack();
  useScrollToHash(card);
  return (
    <AuthLayout>
      <title>{`${title} · ${BRAND}`}</title>
      <article ref={card} className={className ? `panel auth-card legal-card ${className}` : "panel auth-card legal-card"} lang={lang}>
        <Link className="page-back legal-back" to={back.href} onClick={back.onClick}>
          <Icon name="arrow-left" />
          <span>{lang === "de" ? "Zurück" : "Back"}</span>
        </Link>
        <nav className="legal-nav" aria-label={lang === "de" ? "Rechtliches" : "Legal"}>
          {LEGAL_NAV.map(p => (
            // Over Tor the pages with operator data open on the clearnet site
            // directly (not through the "Im offenen Web" gate).
            isOnion() && CLEARNET_ONLY.has(p.path)
              ? <ClearnetLink key={p.path} to={lang === "en" ? p.en : p.path}>{lang === "en" ? p.label : p.de}</ClearnetLink>
              // The open page's own tab replaces the entry (same address), so it keeps the state.
              : <Link key={p.path} to={lang === "en" ? p.en : p.path} aria-current={p.path === page ? "page" : undefined}
                state={p.path === page ? loc.state : back.next}>
                {lang === "en" ? p.label : p.de}
              </Link>
          ))}
        </nav>
        <header className="legal-head">
          <div>
            <h1>{title}</h1>
            {stand && <p className="legal-stand">{stand}</p>}
          </div>
          {actions && <div className="legal-actions">{actions}</div>}
        </header>
        <div className="legal-text">{children}</div>
      </article>
      <LegalLinks skipLegal />
    </AuthLayout>
  );
}

export function Loading() {
  return <div className="stack" style={{ alignItems: "center", padding: "2rem 0" }}><Spinner /></div>;
}

/** Shown wherever operator data is still missing. Never invent names or addresses. */
export function Pending({ lang }: { lang: Lang }) {
  return lang === "de"
    ? <div className="legal-pending" role="note"><b>Angaben werden ergänzt</b>Die Anbieterangaben werden derzeit vervollständigt.</div>
    : <div className="legal-pending" role="note"><b>Details are being added</b>The provider details are currently being completed.</div>;
}

/** The operator's postal block (name, representative, address). */
export function OperatorAddress({ o }: { o: Operator }) {
  return (
    <address>
      {o.name}<br />
      {o.representative && <>{o.representative}<br /></>}
      {o.street}<br />
      {o.postalCode} {o.city}<br />
      {o.country || "Deutschland"}
    </address>
  );
}

export function MailLink({ to }: { to: string }) {
  return <a href={`mailto:${to}`}>{to}</a>;
}

/** "Stand: 25. November 2026" from updatedAt, else nothing. */
export function standText(info: LegalInfo | null, lang: Lang): string | undefined {
  return standFrom(info?.updatedAt, lang);
}

/** standText for any updatedAt. */
export function standFrom(updatedAt: string | null | undefined, lang: Lang): string | undefined {
  if (!updatedAt) return undefined;
  const day = longDate(updatedAt, lang);
  return lang === "de" ? `Stand: ${day}` : `Last updated: ${day}`;
}

/** "25. November 2026" / "25 November 2026". A bare "YYYY-MM-DD" is read as that calendar day. */
export function longDate(iso: string, lang: Lang): string {
  const d = /^\d{4}-\d{2}-\d{2}$/.test(iso) ? new Date(`${iso}T12:00:00`) : new Date(iso);
  return new Intl.DateTimeFormat(lang === "de" ? "de-DE" : "en-GB", { day: "numeric", month: "long", year: "numeric" }).format(d);
}

/** The domains shown in the texts. */
export const SERVICE = { host: "uplance.email", domains: "@uplance.email, @uplance.cloud und @casacloner.com", domainsEn: "@uplance.email, @uplance.cloud and @casacloner.com" };

/** Where the service is hosted (processor under Art. 28 GDPR). Verified; no postal address on purpose. */
export const HOSTER = { de: "24fire GmbH (Deutschland)", en: "24fire GmbH (Germany)" };

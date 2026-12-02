import { Fragment, useEffect, useRef, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";
import { useToast } from "@/components/providers";
import { Icon } from "@/components/ui";
import { LANGUAGE_NAMES, LOCALES, useLocale, useLocalePaths } from "@/i18n";
import { useChangeLanguage } from "@/i18n/sync";
import { ClearnetLink } from "./clearnet";
import { ServiceLinks } from "./ServiceLinks";
import { useT } from "./i18n";
import "./legal.css";

export const LEGAL_PAGES = [
  { path: "/impressum", en: "/imprint", de: "Impressum", label: "Imprint", key: "legal.imprint" },
  { path: "/datenschutz", en: "/privacy", de: "Datenschutz", label: "Privacy", key: "legal.privacy" },
  { path: "/nutzungsbedingungen", en: "/terms", de: "Nutzungsbedingungen", label: "Terms", key: "legal.terms" },
  // One path for both languages: the word is the same in German.
  { path: "/whitepaper", en: "/whitepaper", de: "Whitepaper", label: "Whitepaper", key: "legal.whitepaper" },
] as const;

/**
 * Impressum · Datenschutz · Nutzungsbedingungen · Whitepaper · Melden · Lizenzen · Jobs · DE EN — small and quiet,
 * under a card on the landing, auth and legal pages. The links follow the
 * language; the switch changes it (this device, and the account when signed in).
 * On the Tor onion host all but the whitepaper (which names no operator) go
 * to the clearnet site (clearnet.tsx).
 *
 * On a phone it is one row: Impressum · Datenschutz · Mehr · DE EN, the
 * other links in the "Mehr" menu (legal.css). Both sets are in the page; CSS
 * shows one of them, so each link has one place at every width.
 */
export function LegalLinks({ skipLegal = false }: { skipLegal?: boolean }) {
  const t = useT();
  const en = useLocale() === "en";
  const link = (p: (typeof LEGAL_PAGES)[number], className?: string) => p.path === "/whitepaper"
    ? <Link className={className} to={p.path}>{t(p.key)}</Link>
    : <ClearnetLink className={className} to={en ? p.en : p.path}>{t(p.key)}</ClearnetLink>;
  const legal = skipLegal ? [] : LEGAL_PAGES;
  return (
    <nav className="legal-links" aria-label={t("legal.nav")}>
      {/* skipLegal: the page's card already carries these as its tab nav (LegalLayout). */}
      {legal.map((p, i) => (
        <Fragment key={p.path}>
          {i > 0 && <span aria-hidden className={i > 1 ? "ll-sec" : undefined}>·</span>}
          {link(p, i > 1 ? "ll-sec" : undefined)}
        </Fragment>
      ))}
      <ServiceLinks leading={!skipLegal} className="ll-sec" />
      <MoreLinks>
        {legal.slice(2).map(p => <Fragment key={p.path}>{link(p)}</Fragment>)}
        <ServiceLinks leading={false} />
      </MoreLinks>
      <span aria-hidden className="lang-sep">·</span>
      <LanguageSwitch />
    </nav>
  );
}

/** "Mehr": the links that do not fit the phone's one row, in a small menu that opens upwards. */
function MoreLinks({ children }: { children: ReactNode }) {
  const t = useT();
  const ref = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const close = (e: Event) => {
      const d = ref.current;
      if (!d?.open) return;
      if (e instanceof KeyboardEvent) {
        if (e.key !== "Escape") return;
        d.open = false;
        d.querySelector("summary")?.focus();
      } else if (!d.contains(e.target as Node) || (e.target as Element).closest?.("a")) {
        d.open = false;
      }
    };
    document.addEventListener("click", close);
    document.addEventListener("keydown", close);
    return () => { document.removeEventListener("click", close); document.removeEventListener("keydown", close); };
  }, []);
  return (
    <details className="ll-more" ref={ref}>
      <summary>{t("legal.more")}<Icon name="chevron-down" /></summary>
      <span className="ll-menu">{children}</span>
    </details>
  );
}

/** DE EN: the current one bright. Signed out it is remembered on this device; signed in, with the account. */
export function LanguageSwitch() {
  const t = useT();
  const locale = useLocale();
  const change = useChangeLanguage();
  const toast = useToast();
  // On a page whose path names its language (LocaleScope): also go to the page in the other language.
  const paths = useLocalePaths();
  const navigate = useNavigate();
  return (
    <span className="lang-switch" role="group" aria-label={t("lang.switch")}>
      {LOCALES.map(l => (
        <button key={l} type="button" lang={l} title={LANGUAGE_NAMES[l]} aria-label={LANGUAGE_NAMES[l]} aria-pressed={l === locale}
          onClick={() => {
            if (l === locale) return;
            change(l).catch(e => toast.error(e));
            if (paths) navigate(paths[l]);
          }}>
          {l.toUpperCase()}
        </button>
      ))}
    </span>
  );
}

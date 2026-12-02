import type { ReactNode } from "react";
import { Link, useLocation } from "react-router";
import { HOME_PATH, useSession } from "@/api";
import { Brand } from "@/components/shell";
import { ButtonLink, Icon, type IconName } from "@/components/ui";
import { ContractLinks } from "@/features/contract/ContractLinks";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { pricingPath } from "@/features/pricing/paths";
import { LocaleScope, useLocale, type Locale } from "@/i18n";
import { useT } from "./i18n";
import { GUIDE_PATHS, guidePath, type GuideId } from "./paths";
// The black page of the homepage and /status (stars, grid, centred column).
import "@/features/home/home.css";
import "./guides.css";

/**
 * The frame of every guide: the black public page of /status and /preise,
 * no header or footer bar, the guide's words in the language of its path
 * (/vergleich German, /compare English: LocaleScope), links to the other
 * guides and the quiet links at the end. The server sends the matching
 * title, description, canonical and hreflang (internal/httpapi/seo.go).
 */
export function Guide({ id, children }: { id: GuideId; children: ReactNode }) {
  const { pathname } = useLocation();
  const paths = GUIDE_PATHS[id];
  const locale: Locale = pathname.replace(/\/+$/, "").toLowerCase() === paths.en ? "en" : "de";
  return (
    <LocaleScope locale={locale} paths={paths}>
      <Frame id={id}>{children}</Frame>
    </LocaleScope>
  );
}

function Frame({ id, children }: { id: GuideId; children: ReactNode }) {
  const t = useT();
  const locale = useLocale();
  const other: Locale = locale === "de" ? "en" : "de";
  return (
    <main className="home home-ready gd-page">
      <title>{t(`meta.${id}`)}</title>
      <div className="home-rest gd-rest">
        {children}
        <Related current={id} />
        <footer className="home-end gd-end">
          <div className="home-more">
            <Link className="home-transparency" to="/">{t("frame.home")}</Link>
            <Link className="home-transparency" to={pricingPath(locale)}>{t("frame.pricing")}</Link>
            <Link className="home-transparency" to={locale === "en" ? "/help" : "/hilfe"}>{t("frame.help")}</Link>
            <Link className="home-transparency" to={guidePath(id, other)} hrefLang={other} lang={other}>{t("frame.otherLang")}</Link>
          </div>
          <LegalLinks />
          <ContractLinks />
        </footer>
      </div>
    </main>
  );
}

/** The guide's head: logo, a small kicker, the h1, the lead and the buttons. */
export function GuideHead({ kicker, title, lead, children }: { kicker: string; title: string; lead: ReactNode; children?: ReactNode }) {
  return (
    <header className="st-head gd-head">
      <Brand />
      <p className="gd-kicker">{kicker}</p>
      <h1 className="st-title gd-title">{title}</h1>
      <p className="home-lead">{lead}</p>
      {children ?? <GuideCta />}
    </header>
  );
}

/** Sign up and pricing for visitors; the way into the app for the signed in. */
export function GuideCta({ domain = false }: { domain?: boolean }) {
  const t = useT();
  const locale = useLocale();
  const session = useSession();
  if (session.status === "authenticated") {
    return (
      <div className="home-actions gd-actions">
        {domain && <ButtonLink to="/domains/new" variant="primary" size="lg" icon="globe">{t("cta.addDomain")}</ButtonLink>}
        <ButtonLink to={HOME_PATH} variant={domain ? undefined : "primary"} size="lg" icon="mail">{t("cta.toMail")}</ButtonLink>
      </div>
    );
  }
  return (
    <div className="home-actions gd-actions">
      <ButtonLink to="/signup" variant="primary" size="lg">{t("cta.signup")}</ButtonLink>
      <ButtonLink to={pricingPath(locale)} size="lg">{t("cta.pricing")}</ButtonLink>
    </div>
  );
}

/** A section with an h2. */
export function GuideSection({ id, title, children, className }: { id: string; title: string; children: ReactNode; className?: string }) {
  return (
    <section className={className ? `gd-section ${className}` : "gd-section"} aria-labelledby={id}>
      <h2 id={id} className="st-h2 gd-h2">{title}</h2>
      {children}
    </section>
  );
}

/** Numbered steps as cards. */
export function Steps({ items }: { items: { title: string; body: ReactNode }[] }) {
  return (
    <ol className="gd-steps">
      {items.map((s, i) => (
        <li key={i} className="home-card gd-step">
          <span className="gd-step-n" aria-hidden>{i + 1}</span>
          <div className="gd-step-body">
            <h3>{s.title}</h3>
            {s.body}
          </div>
        </li>
      ))}
    </ol>
  );
}

/** A small card with an icon (as the homepage's features). */
export function Card({ icon, title, children }: { icon: IconName; title: string; children: ReactNode }) {
  return (
    <div className="home-card home-feature gd-card">
      <span className="home-feature-icon"><Icon name={icon} /></span>
      <h3>{title}</h3>
      {children}
    </div>
  );
}

/** The closing call: a line and the buttons. */
export function GuideEnd({ domain }: { domain?: boolean }) {
  const t = useT();
  return (
    <section className="gd-close" aria-labelledby="gd-close-title">
      <h2 id="gd-close-title">{t("cta.endTitle")}</h2>
      <p>{t("cta.endText")}</p>
      <GuideCta domain={domain} />
    </section>
  );
}

const RELATED: { id: GuideId; icon: IconName; title: "related.compare" | "related.move" | "related.ownDomain"; text: "related.compareText" | "related.moveText" | "related.ownDomainText" }[] = [
  { id: "ownDomain", icon: "globe", title: "related.ownDomain", text: "related.ownDomainText" },
  { id: "move", icon: "inbox", title: "related.move", text: "related.moveText" },
  { id: "compare", icon: "filter", title: "related.compare", text: "related.compareText" },
];

/** The other guides, as link cards. On a comparison page the hub stands in for "compare". */
function Related({ current }: { current: GuideId }) {
  const t = useT();
  const locale = useLocale();
  const list = RELATED.filter(r => r.id !== current);
  return (
    <nav className="gd-section gd-related" aria-labelledby="gd-related-title">
      <h2 id="gd-related-title" className="st-h2 gd-h2">{t("related.title")}</h2>
      <div className={list.length === 3 ? "home-grid home-grid-3" : "home-grid home-grid-2"}>
        {list.map(r => (
          <Link key={r.id} className="home-card gd-link" to={guidePath(r.id, locale)}>
            <Icon name={r.icon} />
            <span><strong>{t(r.title)}</strong><small>{t(r.text)}</small></span>
            <Icon name="chevron-right" className="gd-link-go" />
          </Link>
        ))}
      </div>
    </nav>
  );
}

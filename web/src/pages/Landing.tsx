import { SeasonDecor, SeasonGreeting } from "@/components/effects";
import { Brand } from "@/components/shell";
import { ButtonLink } from "@/components/ui";
import { ContractLinks } from "@/features/contract/ContractLinks";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { useT } from "@/i18n";
import { BRAND } from "@/lib/brand";

/** The front page: the mark, one headline, one line, sign in or up. Centred both ways. */
export function Landing() {
  const t = useT();
  return (
    <main className="landing">
      <title>{`${BRAND} · ${t("landing.tagline")}`}</title>
      <div className="landing-card">
        <SeasonDecor slot="card" />
        <Brand large />
        <SeasonGreeting from={BRAND} />
        <h1 className="hero-title">{t("landing.tagline")}</h1>
        <p className="hero-text">{t("landing.description")}</p>
        <div className="btn-row">
          <ButtonLink to="/login" variant="primary" size="lg" className="fx-cta">{t("landing.signIn")}<SeasonDecor slot="button" /></ButtonLink>
          <ButtonLink to="/signup" size="lg">{t("landing.signUp")}</ButtonLink>
        </div>
      </div>
      <LegalLinks />
      <ContractLinks />
    </main>
  );
}

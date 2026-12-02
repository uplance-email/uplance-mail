import { Link } from "react-router";
import { ButtonLink } from "@/components/ui";
import { cancelPath, withdrawPath } from "@/features/contract/paths";
import { LegalLayout, Loading, useLang, useLegalInfo, type Lang } from "./LegalLayout";
import type { Operator } from "./types";
import { WITHDRAWAL_TEXT, type WithdrawalKey } from "./withdrawalText";
import "./withdrawal.css";

type LegalPage = Parameters<typeof LegalLayout>[0]["page"];
// Not (yet) in the legal pages' nav: no tab is marked as the current page.
const PAGE = "/widerruf" as string as LegalPage;

/**
 * /widerruf and /withdrawal — the withdrawal instructions for the paid plans
 * (a service: the period runs from the conclusion of the contract) and the
 * model withdrawal form, as in Anlage 1 and 2 zu Art. 246a EGBGB, with the
 * operator's name, address, phone and e-mail from GET /api/legal and the
 * online withdrawal function (§ 356a BGB, /widerrufen). The English page is
 * a translation; the German one is binding.
 */
export function WithdrawalPage() {
  const lang = useLang();
  const info = useLegalInfo();
  const w = WITHDRAWAL_TEXT[lang];
  const t = (k: WithdrawalKey) => w[k];
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  const online = withdrawPath(lang);

  return (
    <LegalLayout page={PAGE} title={t("title")} stand={t("stand")}>
      {!info ? <Loading /> : (
        <>
          {lang === "en" && (
            <p className="wd-translation" role="note">
              {t("translation")} <Link to="/widerruf?lang=de" lang="de">{WITHDRAWAL_TEXT.en.translationLink}</Link>
            </p>
          )}
          <p>{t("scope")}</p>

          <section className="wd-box" aria-labelledby="wd-box-title">
            <h2 id="wd-box-title" className="wd-box-title">{t("box")}</h2>
            <h3>{t("right.title")}</h3>
            <p>{t("right.1")}</p>
            <p>{t("right.2")}</p>
            <p>{t("right.3a")}<Operator o={info.configured ? info.operator : null} lang={lang} />{t("right.3b")}</p>
            <p>{t("right.online.a")}<Link to={online}>{`${origin}${online}`}</Link>{t("right.online.b")}</p>
            <p>{t("right.4")}</p>
            <h3>{t("effects.title")}</h3>
            <p>{t("effects.1")}</p>
            <p>{t("effects.2")}</p>
            <p className="wd-end">{t("end")}</p>
          </section>

          <div className="wd-actions">
            <ButtonLink to={online} variant="primary">{t("action.withdraw")}</ButtonLink>
            <ButtonLink to={cancelPath(lang)}>{t("action.cancel")}</ButtonLink>
          </div>

          <section className="wd-box wd-form" aria-labelledby="wd-form-title">
            <h2 id="wd-form-title" className="wd-box-title">{t("form.title")}</h2>
            <p>{t("form.lead")}</p>
            <ul className="wd-lines">
              <li>{t("form.to")} <Operator o={info.configured ? info.operator : null} lang={lang} postal />:</li>
              <li>{t("form.1")}</li>
              <li>{t("form.2")}</li>
              <li>{t("form.3")}</li>
              <li>{t("form.4")}</li>
              <li>{t("form.5")}</li>
              <li>{t("form.6")}</li>
            </ul>
            <p className="wd-note">{t("form.note")}</p>
          </section>
        </>
      )}
    </LegalLayout>
  );
}

/** "Name, Straße, PLZ Ort, Land, Telefon …, E-Mail …" (the form: name, address and e-mail). */
function Operator({ o, lang, postal }: { o: Operator | null; lang: Lang; postal?: boolean }) {
  const w = WITHDRAWAL_TEXT[lang];
  if (!o) return <span className="wd-pending">{w.pending}</span>;
  const place = [o.postalCode, o.city].filter(Boolean).join(" ");
  const parts = [o.name, o.representative, o.street, place, o.country || (lang === "de" ? "Deutschland" : "Germany")].filter(Boolean);
  return (
    <>
      {parts.join(", ")}
      {!postal && o.phone && <>, {w.phone}: <a href={`tel:${o.phone.replace(/[^+0-9]/g, "")}`}>{o.phone}</a></>}
      {o.email && <>, {w.email}: <a href={`mailto:${o.email}`}>{o.email}</a></>}
    </>
  );
}

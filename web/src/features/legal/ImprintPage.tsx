import { Link } from "react-router";
import { LegalLayout, Loading, MailLink, OperatorAddress, Pending, standText, useLang, useLegalInfo } from "./LegalLayout";

/** /impressum and /imprint — provider identification per § 5 DDG and § 18 Abs. 2 MStV. */
export function ImprintPage() {
  const lang = useLang();
  const info = useLegalInfo();
  const de = lang === "de";
  const o = info?.operator;

  let body;
  if (!info || !o) {
    body = <Loading />;
  } else if (!info.configured) {
    body = <Pending lang={lang} />;
  } else {
    const responsible = o.contentResponsible || `${o.name}, ${o.street}, ${o.postalCode} ${o.city}`;
    body = (
      <>
        <h2>{de ? "Angaben gemäß § 5 DDG" : "Information pursuant to § 5 DDG (German Digital Services Act)"}</h2>
        <OperatorAddress o={o} />

        <h2>{de ? "Kontakt" : "Contact"}</h2>
        <dl>
          <dt>{de ? "E-Mail" : "Email"}</dt><dd><MailLink to={o.email} /></dd>
          {o.phone && <><dt>{de ? "Telefon" : "Phone"}</dt><dd><a href={`tel:${o.phone.replace(/[^+0-9]/g, "")}`}>{o.phone}</a></dd></>}
          <dt>{de ? "Hilfe & Support" : "Help & support"}</dt>
          <dd><Link to="/hilfe">{de ? "Häufige Fragen und Support-Kontakt" : "FAQ and support contact"}</Link></dd>
        </dl>

        {o.register && (
          <>
            <h2>{de ? "Registereintrag" : "Register entry"}</h2>
            <p>{o.register}</p>
          </>
        )}

        {o.vatId && (
          <>
            <h2>{de ? "Umsatzsteuer-ID" : "VAT ID"}</h2>
            <p>{de ? "Umsatzsteuer-Identifikationsnummer gemäß § 27a UStG:" : "VAT identification number pursuant to § 27a UStG:"} {o.vatId}</p>
          </>
        )}

        <h2>{de ? "Verantwortlich für den Inhalt nach § 18 Abs. 2 MStV" : "Responsible for content pursuant to § 18 (2) MStV"}</h2>
        <p>{responsible}</p>

        <h2>{de ? "Kontaktstellen nach dem Digital Services Act" : "Points of contact under the Digital Services Act"}</h2>
        <p>
          {de
            ? <>Zentrale Kontaktstelle für Behörden der Mitgliedstaaten, die Europäische Kommission und das Gremium (Art. 11 der Verordnung (EU) 2022/2065) sowie für Nutzerinnen und Nutzer (Art. 12): <MailLink to={o.email} />. Wir antworten nicht nur automatisiert. Sprachen: Deutsch und Englisch. Rechtswidrige Inhalte können Sie auch über das Formular <Link to="/melden">„Rechtswidrige Inhalte melden“</Link> melden.</>
            : <>Single point of contact for Member States' authorities, the European Commission and the Board (Art. 11 of Regulation (EU) 2022/2065) and for users (Art. 12): <MailLink to={o.email} />. Replies are not only automated. Languages: German and English. You can also report illegal content through the form <Link to="/report">"Report illegal content"</Link>.</>}
        </p>

        <h2>{de ? "Verbraucherstreitbeilegung" : "Consumer dispute resolution"}</h2>
        <p>
          {de
            ? "Wir sind nicht bereit und nicht verpflichtet, an Streitbeilegungsverfahren vor einer Verbraucherschlichtungsstelle teilzunehmen."
            : "We are neither willing nor obliged to take part in dispute resolution proceedings before a consumer arbitration board."}
        </p>

        <h2>{de ? "Inhalte von Nutzerinnen und Nutzern" : "User content"}</h2>
        <p>
          {de
            ? "Über diesen Dienst versenden Nutzerinnen und Nutzer E-Mails in eigener Verantwortung. Wir machen uns deren Inhalte nicht zu eigen. Hinweise auf Missbrauch (Spam, Phishing, Schadsoftware, rechtswidrige Inhalte) richten Sie bitte an die oben genannte E-Mail-Adresse oder über das Meldeformular an uns; wir bestätigen den Eingang und prüfen sie umgehend."
            : "Users send email through this service on their own responsibility; we do not adopt its content as our own. Please report abuse (spam, phishing, malware, illegal content) to the email address above or through the report form; we confirm receipt and look into it promptly."}
        </p>
      </>
    );
  }

  return (
    <LegalLayout page="/impressum" title={de ? "Impressum" : "Imprint"} stand={standText(info, lang)}>
      {body}
    </LegalLayout>
  );
}

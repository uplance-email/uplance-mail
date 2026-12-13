import { Link } from "react-router";
import { BRAND } from "@/lib/brand";
import { LegalLayout, Loading, MailLink, OperatorAddress, Pending, SERVICE, useLang, useLegalInfo } from "./LegalLayout";
import { MINIMUM_AGE, TERMS_SECTIONS, TERMS_VERSION, TKG_NOTICE } from "./terms";
import type { LegalInfo } from "./types";

const STAND = {
  de: `Stand: 12. Dezember 2026 · Fassung ${TERMS_VERSION} · Neu in dieser Fassung: Gründerpreis für die ersten 50 Business-Abonnements, Business 14 Tage testen, ein Monat Business für Einladungen (Abschnitt 12 Absätze 11 bis 13)`,
  en: `Last updated: 12 December 2026 · version ${TERMS_VERSION} · New in this version: founding price for the first 50 Business subscriptions, a 14-day Business trial, a month of Business for invitations (section 12, paragraphs 11 to 13)`,
};

/**
 * /nutzungsbedingungen and /terms — terms of use for the free plan and the
 * paid plans. Sections that decisions cite (statements of reasons, DSA
 * Art. 17(3)(e)) carry the ids in TERMS_SECTIONS. TERMS_VERSION is stored as
 * proof of acceptance at sign-up; change it with every material change.
 */
export function TermsPage() {
  const lang = useLang();
  const info = useLegalInfo();
  return (
    <LegalLayout page="/nutzungsbedingungen" title={lang === "de" ? "Nutzungsbedingungen" : "Terms of use"} stand={STAND[lang]}>
      {!info ? <Loading /> : lang === "de" ? <German info={info} /> : <English info={info} />}
    </LegalLayout>
  );
}

function German({ info }: { info: LegalInfo }) {
  const o = info.operator;
  return (
    <>
      <h2>1. Geltungsbereich und Anbieter</h2>
      <p>
        Diese Bedingungen gelten für die Nutzung von {BRAND} ({SERVICE.host}) – einem E-Mail-Dienst mit Adressen unter {SERVICE.domains},
        eigenen Domains, Webmail, IMAP/SMTP sowie Kontakten und Kalendern – im kostenlosen Plan und in den kostenpflichtigen Plänen
        (Abschnitt 12). Anbieter ist:
      </p>
      {info.configured ? <OperatorAddress o={o} /> : <Pending lang="de" />}
      <p>
        Mit der Registrierung erklären Sie sich mit diesen Bedingungen in der jeweils angezeigten Fassung einverstanden; wir speichern die
        Fassung und den Zeitpunkt als Nachweis.
      </p>
      <p>{TKG_NOTICE.de}</p>

      <h2>2. Leistungen</h2>
      <p>
        Der <b>kostenlose Plan</b> ist unentgeltlich. Wir stellen ihn ohne Anspruch auf einen bestimmten Funktionsumfang, Speicherplatz oder
        eine bestimmte Verfügbarkeit bereit; Grenzen des kostenlosen Plans (z. B. Speicherplatz, Anzahl Adressen, Versandlimits) können wir
        ändern, wenn es der Betrieb erfordert, und kündigen wesentliche Einschränkungen nach Möglichkeit vorher an. Für die
        <b> kostenpflichtigen Pläne</b> gilt der in Abschnitt 12 und auf der <Link to="/preise">Preisseite</Link> beschriebene Umfang.
      </p>

      <h2>3. Voraussetzungen</h2>
      <p>
        Sie müssen mindestens <b>{MINIMUM_AGE} Jahre</b> alt sein. Kostenpflichtige Pläne können nur Volljährige buchen oder Minderjährige mit
        Zustimmung ihrer gesetzlichen Vertreter. Die Angaben bei der Registrierung müssen zutreffen. Jedes Konto ist für eine Person bestimmt;
        automatisiert oder massenhaft angelegte Konten sind nicht erlaubt. Bestimmte Namen und Adressen sind reserviert.
      </p>

      <h2 id={TERMS_SECTIONS.abuse}>4. Erlaubte Nutzung, Missbrauch und Versandprüfung</h2>
      <p>Sie dürfen den Dienst für Ihre persönliche und berufliche Kommunikation nutzen. Nicht erlaubt ist insbesondere:</p>
      <ul>
        <li>Spam, also unerwünschte Werbung oder Massen-E-Mails, sowie Newsletter-Versand ohne nachweisbare Einwilligung der Empfänger,</li>
        <li>Phishing, Betrug, das Vortäuschen fremder Identitäten oder das Fälschen von Absenderangaben,</li>
        <li>Versand oder Speicherung von Schadsoftware,</li>
        <li>Belästigung, Bedrohung oder das Ausspähen anderer,</li>
        <li>Angriffe auf den Dienst oder fremde Systeme, das Umgehen von Limits oder Sicherheitsmaßnahmen,</li>
        <li>der Weiterverkauf von Konten oder deren Nutzung als Versanddienst für Dritte.</li>
      </ul>
      <p>
        Für jedes Konto gelten <b>Versandlimits</b> (z. B. Nachrichten pro Stunde und pro Tag, Empfänger pro Nachricht). Ausgehende und
        eingehende E-Mails prüfen wir <b>automatisch</b> auf Spam und Phishing; dabei werten wir vor allem Verkehrsdaten aus (z. B. Anzahl
        und Domains der Empfänger, Versandmenge, Absenderruf). Eingehende verdächtige E-Mails werden markiert, in den Spam-Ordner verschoben
        oder bei der Annahme abgewiesen, nie stillschweigend gelöscht. Hält die Prüfung eine ausgehende E-Mail zurück, sieht unser Team
        zunächst nur Verkehrsdaten; den Inhalt nur, wenn Sie die Prüfung ausdrücklich erlauben. Sie können die E-Mail stattdessen
        zurückziehen. Ohne Ihre Erlaubnis entscheiden wir allein anhand der Verkehrsdaten und des automatischen Ergebnisses.
      </p>
      <p>
        <b>Versand in großer Zahl</b> (z. B. Newsletter) ist nur nach Freischaltung durch uns erlaubt. Wer so versendet, darf nur
        Empfänger anschreiben, die dem Empfang ausdrücklich zugestimmt haben (Opt-in, möglichst Double-Opt-in). Jede solche E-Mail muss
        eine funktionierende Abmeldemöglichkeit enthalten, und Abmeldungen sind sofort zu beachten. Gekaufte, gemietete oder gesammelte
        Adresslisten sind untersagt. Bei Beschwerden, auffälligen Rückläufer- oder Spamquoten oder Einträgen auf Sperrlisten dürfen wir
        den Versand drosseln oder aussetzen.
      </p>

      <h2 id={TERMS_SECTIONS.illegal}>5. Rechtswidrige Inhalte und Meldungen</h2>
      <p>
        Rechtswidrige Inhalte sind verboten, insbesondere strafbare, jugendgefährdende, beleidigende oder urheberrechtsverletzende
        Inhalte. Wer einen rechtswidrigen Inhalt im Zusammenhang mit {BRAND} bemerkt (z. B. eine E-Mail von einer unserer Adressen), kann ihn
        über das Formular <Link to="/melden">„Rechtswidrige Inhalte melden“</Link> oder an die im <Link to="/impressum">Impressum</Link>
        genannte Kontaktstelle melden. Wir bestätigen den Eingang, prüfen die Meldung sorgfältig und ohne Willkür und teilen dem Meldenden
        unsere Entscheidung mit. Da gespeicherte E-Mails versiegelt sind, können wir deren Inhalt nicht selbst einsehen; wir handeln
        anhand der Meldung und der uns zugänglichen Verkehrsdaten. Gesetzliche Pflichten zur Mitwirkung mit Behörden bleiben unberührt.
      </p>

      <h2 id={TERMS_SECTIONS.suspension}>6. Einschränkung und Sperrung</h2>
      <p>
        Bei Verstößen gegen Abschnitt 4 oder 5 – oder wenn konkrete Anhaltspunkte dafür bestehen – können wir einzelne E-Mails
        zurückhalten oder abweisen, den Versand drosseln oder sperren, eine Adresse (auch eine versteckte Adresse) sperren, das Konto
        vorübergehend sperren oder es nach Abwägung der Umstände kündigen. Wir berücksichtigen dabei Schwere, Häufigkeit und Folgen des
        Verstoßes sowie Ihre berechtigten Interessen. Wiederholt zurückgehaltene oder abgewiesene E-Mails führen automatisch zu einer
        Versandsperre, die nur unser Team aufheben kann; den Login und das Lesen Ihrer E-Mails betrifft sie nicht. In schweren Fällen
        (z. B. Phishing, Schadsoftware, Massen-Spam, strafbare Inhalte) handeln wir sofort.
      </p>
      <p>
        Über jede solche Entscheidung informieren wir Sie mit einer <b>Begründung</b> in der App und in Ihrem Postfach (bei einer Sperre
        des Kontos auch an Ihre Wiederherstellungsadresse, falls hinterlegt): was wir entschieden haben und für wie lange, auf welche
        Tatsachen wir uns stützen, ob automatisierte Mittel bei der Erkennung oder Entscheidung eingesetzt wurden, auf welche Regel dieser
        Bedingungen wir uns stützen und wie Sie sich wehren können (Abschnitt 7).
      </p>

      <h2 id={TERMS_SECTIONS.redress}>7. Einspruch</h2>
      <p>
        Gegen unsere Entscheidungen können Sie innerhalb von sechs Monaten <b>Einspruch</b> einlegen: über eine Antwort auf die Mitteilung,
        ein Support-Ticket in der App oder per E-Mail an die Kontaktstelle im <Link to="/impressum">Impressum</Link>. Ein Mensch prüft den
        Einspruch, nicht nur ein automatisches System, und wir teilen Ihnen das Ergebnis mit. Erweist sich die Entscheidung als falsch,
        heben wir sie unverzüglich auf. Ihr Recht, Gerichte anzurufen, bleibt unberührt.
      </p>

      <h2>8. Ihre Verantwortung</h2>
      <ul>
        <li>Wählen Sie ein sicheres, nur hier verwendetes Passwort und halten Sie es geheim. Wir empfehlen die Zwei-Faktor-Anmeldung.</li>
        <li>Bewahren Sie Ihre Kontonummer sicher auf und geben Sie sie nicht weiter: Mit ihr und Ihrem Passwort melden Sie sich in der Weboberfläche an.</li>
        <li>Verwenden Sie für Mail-Programme eigene App-Passwörter und widerrufen Sie sie, wenn ein Gerät verloren geht.</li>
        <li>Informieren Sie uns unverzüglich, wenn Sie einen Missbrauch Ihres Kontos vermuten.</li>
        <li>Sichern Sie wichtige E-Mails, Kontakte und Kalender zusätzlich selbst (z. B. per IMAP in einem Mail-Programm).</li>
        <li>Für die Inhalte, die Sie versenden oder speichern, sind Sie selbst verantwortlich.</li>
        <li>Wenn Sie eigene Domains nutzen, müssen Sie zu deren Verwendung berechtigt sein.</li>
      </ul>

      <h2>9. Verfügbarkeit</h2>
      <p>
        Wir bemühen uns um einen zuverlässigen Betrieb, schulden im kostenlosen Plan aber keine bestimmte Verfügbarkeit. Wartungen,
        Störungen, Sperrlisten anderer Anbieter oder Ereignisse außerhalb unseres Einflusses können die Nutzung einschränken. Wir haben keinen
        Einfluss darauf, ob fremde Server E-Mails annehmen oder als Spam einstufen.
      </p>

      <h2>10. Haftung</h2>
      <p>
        Wir haften unbeschränkt für Vorsatz und grobe Fahrlässigkeit, für Schäden aus der Verletzung von Leben, Körper oder Gesundheit sowie
        nach dem Produkthaftungsgesetz. Im <b>kostenlosen Plan</b> haften wir im Übrigen nicht für leichte Fahrlässigkeit, da der Dienst
        unentgeltlich überlassen wird (entsprechend §§ 521, 599 BGB). In den <b>kostenpflichtigen Plänen</b> haften wir für leichte
        Fahrlässigkeit nur bei Verletzung einer wesentlichen Vertragspflicht (einer Pflicht, deren Erfüllung die ordnungsgemäße
        Durchführung des Vertrags erst ermöglicht und auf deren Einhaltung Sie regelmäßig vertrauen dürfen), begrenzt auf den
        vertragstypischen, vorhersehbaren Schaden. Für den Verlust von Daten haften wir nur in dem Umfang, der bei regelmäßiger eigener
        Datensicherung durch Sie entstanden wäre.
      </p>

      <h2>11. Ende der Nutzung</h2>
      <p>
        Sie können Ihr Konto jederzeit ohne Angabe von Gründen in den Einstellungen unter „Konto löschen“ beenden; laufende kostenpflichtige
        Pläne kündigen wir dabei sofort. Ihre Daten werden gelöscht, wie in der <Link to="/datenschutz">Datenschutzerklärung</Link>
        beschrieben. Gelöschte Adressen können gesperrt bleiben und werden nicht sofort neu vergeben. Den kostenlosen Plan können wir mit
        einer Frist von vier Wochen beenden oder den Dienst insgesamt einstellen; wir informieren Sie rechtzeitig, damit Sie Ihre Daten sichern
        können. Kostenpflichtige Pläne können wir mit einer Frist von vier Wochen zum Ende eines Abrechnungszeitraums kündigen. Das Recht zur
        Sperrung (Abschnitt 6) und zur fristlosen Kündigung aus wichtigem Grund bleibt unberührt.
      </p>

      <h2 id="kostenpflichtige-plaene">12. Kostenpflichtige Pläne</h2>
      <p>
        (1) <b>Angebot.</b> Neben dem kostenlosen Plan bieten wir die Pläne „Business“ (25 € pro Monat oder 250 € für ein Jahr) und
        „Business Pro“ (69 € pro Monat oder 690 € für ein Jahr) an, für Verbraucher und Unternehmer; individuelle Pläne können gesondert vereinbart werden. Der Leistungsumfang ergibt sich aus der
        <Link to="/preise"> Preisseite</Link> und der Bestellübersicht zum Zeitpunkt der Bestellung. Alle Preise sind Endpreise; gemäß
        § 19 UStG wird keine Umsatzsteuer berechnet. Über das Tor-Netz können keine Pläne gebucht werden.
      </p>
      <p>
        (2) <b>Vertragsschluss.</b> Die Bestellung erfolgt auf unserer Zahlungsseite (pay.uplance.email). Mit dem Klick auf
        „Zahlungspflichtig abonnieren“ geben Sie ein verbindliches Angebot ab; der Vertrag kommt zustande, wenn die Zahlung bestätigt ist.
        Wir bestätigen den Vertrag unverzüglich in Ihrem Uplance-Postfach (Vertragsbestätigung mit diesen Bedingungen und der
        Widerrufsbelehrung). Die Vertragssprache ist Deutsch; der Vertragstext wird von uns nicht gesondert gespeichert, Sie erhalten ihn
        mit der Vertragsbestätigung.
      </p>
      <p>
        (3) <b>Laufzeit, Verlängerung, Kündigung.</b> Monatliche Pläne laufen einen Monat und verlängern sich jeweils um einen Monat, wenn sie
        nicht zum Ende des laufenden Monats gekündigt werden. Jahrespläne laufen ein Jahr zum Jahrespreis; danach läuft der Vertrag
        <b> monatlich</b> zum Monatspreis des Plans weiter und ist zum Ende jedes Monats kündbar – er verlängert sich nicht stillschweigend um
        ein weiteres Jahr. Sie kündigen in den Einstellungen unter „Plan &amp; Abrechnung“, über <Link to="/kuendigen">„Verträge hier
        kündigen“</Link> (ohne Anmeldung) oder in Textform an die Kontaktadresse im Impressum. Da diese Formulare jeder nutzen kann, setzen wir
        eine Erklärung, die nicht aus dem angemeldeten Konto kommt, erst um, wenn der Kontoinhaber sie in Uplance Mail bestätigt (eine
        Kündigung auch, wenn er ihr nicht binnen 7 Tagen widerspricht); für alle Fristen zählt der Zeitpunkt des Eingangs. Das Recht zur
        außerordentlichen Kündigung aus wichtigem Grund bleibt unberührt.
      </p>
      <p>
        (4) <b>Zahlung.</b> Der Preis ist zu Beginn jedes Abrechnungszeitraums im Voraus fällig und wird über unseren Zahlungsdienstleister
        Stripe eingezogen. Schlägt eine Zahlung fehl, versucht Stripe den Einzug für eine begrenzte Zeit erneut; so lange bleibt der Plan
        bestehen. Bleibt die Zahlung aus, endet das Abonnement und Ihr Konto wird auf den kostenlosen Plan umgestellt. Daten werden dabei
        nicht gelöscht; übersteigt Ihr Speicher das Limit des kostenlosen Plans, können bis zur Freigabe von Speicher keine neuen Nachrichten
        empfangen werden.
      </p>
      <p>
        (5) <b>Planwechsel.</b> Ein Wechsel auf einen höheren Plan oder vom Monats- auf den Jahresplan wirkt sofort; der Unterschied für den
        laufenden Zeitraum wird anteilig berechnet und vor der Bestätigung angezeigt. Ein Wechsel auf einen niedrigeren Plan oder einen
        kürzeren Zeitraum wirkt zum Ende des laufenden Abrechnungszeitraums. Für einen neu gewählten Jahreszeitraum gilt Absatz 3 Satz 2
        entsprechend.
      </p>
      <p>
        (6) <b>Widerrufsrecht für Verbraucher.</b> Verbrauchern steht ein Widerrufsrecht nach Maßgabe der
        <Link to="/widerruf"> Widerrufsbelehrung</Link> zu. Sie können den Widerruf insbesondere über die Widerrufsfunktion
        <Link to="/widerrufen"> „Vertrag widerrufen“</Link> erklären. Verlangen Sie bei der Bestellung ausdrücklich, dass wir vor Ablauf der
        Widerrufsfrist mit der Leistung beginnen, zahlen Sie im Fall des Widerrufs einen angemessenen Betrag für die bis dahin erbrachte
        Leistung; wir berechnen ihn tagesgenau anteilig (gezahlter Betrag × genutzte Tage ÷ Tage des bezahlten Zeitraums) und erstatten
        den Rest.
      </p>
      <p>
        (7) <b>Änderungen der Leistung (§ 327r BGB).</b> Wir dürfen die Leistung (Funktionen, technische Umsetzung) über das zur
        Aufrechterhaltung der Vertragsmäßigkeit Erforderliche hinaus nur aus einem triftigen Grund ändern: Anpassung an geänderte
        Rechtsvorschriften oder behördliche Vorgaben, Behebung von Sicherheitslücken, Anpassung an technische Entwicklungen (z. B. neue
        Protokolle oder Verschlüsselungsverfahren) oder Wegfall eines Dienstes eines Dritten, auf den die Leistung angewiesen ist. Die
        Änderung ist für Sie kostenlos. Wir informieren Sie klar und verständlich auf einem dauerhaften Datenträger (Nachricht in Ihr
        Uplance-Postfach) rechtzeitig vorher. Beeinträchtigt die Änderung Ihren Zugang zur Leistung oder deren Nutzbarkeit mehr als nur
        unerheblich, können Sie den Vertrag innerhalb von 30 Tagen nach der Information bzw. der Änderung unentgeltlich kündigen; bereits
        gezahlte Beträge für die Zeit nach Vertragsende erstatten wir anteilig.
      </p>
      <p>
        (8) <b>Preisänderungen.</b> Preise laufender Abonnements ändern wir nur mit Ihrer Zustimmung. Wir teilen eine geplante Änderung
        mindestens sechs Wochen vorher in Ihrem Uplance-Postfach mit. Stimmen Sie nicht zu, läuft das Abonnement zum bisherigen Preis bis zum
        Ende des Abrechnungszeitraums weiter und endet dann; Sie können es auch jederzeit nach Absatz 3 kündigen. Eine einseitige
        Preisanpassung gibt es nicht.
      </p>
      <p>
        (9) <b>Massenversand (Business Pro).</b> Business Pro berechtigt dazu, Massenversand (z. B. Newsletter an Empfänger, die
        eingewilligt haben) über einen eigenen Versand-Pool zu beantragen. Die Freigabe erfolgt nach unserer Prüfung; ein Anspruch darauf
        besteht nicht. Bei Missbrauch können wir sie widerrufen (Abschnitt 6). Endet der Plan oder wechseln Sie auf einen Plan ohne
        Massenversand, endet auch die Freigabe.
      </p>
      <p id="unterstuetzung">
        (10) <b>Freiwillige Unterstützung.</b> Angemeldet können Sie Uplance Mail unter „Plan &amp; Abrechnung“ mit einem einmaligen Betrag
        Ihrer Wahl (3 bis 500 €, in ganzen Euro) unterstützen; bezahlt wird auf unserer Zahlungsseite über Stripe, nicht über das Tor-Netz.
        Es handelt sich um eine freiwillige Zahlung ohne Gegenleistung: Sie erhalten dafür keine Leistung und keinen Vorteil, Ihr Plan und
        Ihre Limits ändern sich nicht. Die Zahlung ist steuerlich nicht absetzbar; eine Zuwendungsbestätigung stellen wir nicht aus. Den
        Zahlungsbeleg sendet Stripe. Auf Wunsch erstatten wir eine Unterstützung, wenn Sie uns innerhalb von 14 Tagen nach der Zahlung
        darum bitten (z. B. per E-Mail an die Kontaktadresse im <Link to="/impressum">Impressum</Link>).
      </p>
      <p id="gruenderpreis">
        (11) <b>Gründerpreis.</b> Die ersten 50 Business-Abonnements kosten 15 € pro Monat oder 150 € für ein Jahr statt der Preise in
        Absatz 1. Wie viele Plätze noch frei sind, zeigt die Preisseite; während des Bezahlvorgangs ist ein Platz etwa 30 Minuten für Sie
        reserviert. Lässt ein Konto innerhalb von 24 Stunden drei solche Reservierungen ungenutzt ablaufen, gilt für seine Bestellungen bis
        zum Ablauf dieser 24 Stunden der reguläre Preis. Der Gründerpreis gilt für dieses Abonnement, solange es auf dem Plan Business läuft, auch beim Wechsel zwischen Monats-
        und Jahreszeitraum; nach einem Jahreszeitraum läuft es nach Absatz 3 zu 15 € pro Monat weiter. Er endet endgültig, wenn das
        Abonnement endet oder auf einen anderen Plan wechselt. Jedes Konto kann den Gründerpreis nur einmal erhalten. Absatz 8 gilt auch für
        den Gründerpreis.
      </p>
      <p id="testphase">
        (12) <b>Business testen.</b> Wenn wir es anbieten, kann ein Konto im kostenlosen Plan, das mindestens drei Tage alt ist und noch nie
        einen kostenpflichtigen Plan hatte, Business einmalig 14 Tage lang kostenlos und ohne Angabe von Zahlungsdaten testen, je Konto und
        Adresse nur einmal. Die Testphase ist kein Abonnement: Sie endet von selbst, ohne Kosten und ohne Kündigung; drei Tage vor dem Ende
        erinnern wir Sie daran. Während der Testphase gelten die Speicher- und Funktionsgrenzen von Business, die Versandgrenzen des
        kostenlosen Plans bleiben. Danach gelten wieder die Grenzen des kostenlosen Plans; Absatz 4 Satz 4 gilt entsprechend. Wir können das
        Angebot jederzeit beenden; laufende Testphasen bleiben davon unberührt.
      </p>
      <p id="einladungsmonat">
        (13) <b>Ein Monat Business für Einladungen.</b> Bezahlt ein Konto, das Sie über das Einladungsprogramm eingeladen haben, seine erste
        Rechnung für einen kostenpflichtigen Plan, erhalten beide Konten einen Monat Business: ein Konto im kostenlosen Plan einen Monat
        lang die Speicher- und Funktionsgrenzen von Business (die Versandgrenzen bleiben), ein Konto mit einem kostenpflichtigen Plan eine
        Gutschrift in Höhe des Monatspreises von Business, den es zahlt, die mit den nächsten Rechnungen verrechnet wird. Eine Auszahlung
        gibt es nicht. Ein einladendes Konto erhält höchstens 12 solcher Monate innerhalb von 365 Tagen. Den Monat gibt es, sobald die
        Einladung nach den Regeln des Einladungsprogramms bestätigt ist. Wird die erste Zahlung erstattet, gutgeschrieben, widerrufen oder
        per Rückbuchung zurückgeholt oder wird die Einladung nicht bestätigt oder wegen Missbrauchs zurückgenommen, entfällt der Monat für
        beide Konten: ein laufender Monat endet, und
        von einer Gutschrift wird nur der noch nicht verbrauchte Teil zurückgenommen; bereits verrechnete Beträge werden nicht
        nachberechnet.
      </p>

      <h2>13. Änderungen dieser Bedingungen</h2>
      <p>
        Ändern sich der Dienst, die Rechtslage oder die Missbrauchslage, können wir Ihnen geänderte Bedingungen anbieten. Wir teilen sie
        mindestens vier Wochen vor dem geplanten Inkrafttreten in Ihrem Postfach mit. Sie gelten erst, wenn Sie ihnen zustimmen (z. B. durch
        Bestätigung in der App). Stimmen Sie nicht zu, gelten die bisherigen Bedingungen weiter; wir können dann den kostenlosen Plan bzw.
        einen kostenpflichtigen Plan nach Abschnitt 11 kündigen. Änderungen, die ausschließlich zu Ihrem Vorteil sind oder die eine
        Rechtsvorschrift zwingend verlangt, gelten nach der Mitteilung ohne Zustimmung.
      </p>

      <h2>14. Anwendbares Recht und Gerichtsstand</h2>
      <p>
        Es gilt das Recht der Bundesrepublik Deutschland unter Ausschluss des UN-Kaufrechts. Für Verbraucherinnen und Verbraucher gilt diese
        Rechtswahl nur, soweit ihnen dadurch nicht der Schutz zwingender Vorschriften des Staates ihres gewöhnlichen Aufenthalts entzogen
        wird. Ist die Nutzerin oder der Nutzer Kaufmann, juristische Person des öffentlichen Rechts oder hat keinen allgemeinen Gerichtsstand
        in Deutschland, ist Gerichtsstand der Sitz des Anbieters. Zur Teilnahme an einem Streitbeilegungsverfahren vor einer
        Verbraucherschlichtungsstelle sind wir nicht bereit und nicht verpflichtet.
      </p>

      <h2>15. Kontakt</h2>
      <p>
        {info.configured
          ? <>Fragen und Hinweise auf Missbrauch: <MailLink to={o.email} />. Weitere Angaben und die Kontaktstellen nach dem Digital Services
            Act im <Link to="/impressum">Impressum</Link>.</>
          : <>Die Kontaktangaben finden Sie im <Link to="/impressum">Impressum</Link>.</>}
      </p>
      <p>Sollte eine Bestimmung unwirksam sein, bleibt der Rest dieser Bedingungen wirksam.</p>
    </>
  );
}

function English({ info }: { info: LegalInfo }) {
  const o = info.operator;
  return (
    <>
      <p className="legal-pending" style={{ borderStyle: "solid" }}>
        This is an English summary. The <Link to="/nutzungsbedingungen?lang=de">German version</Link> is the binding one.
      </p>
      <p>{TKG_NOTICE.en}</p>
      <ul>
        <li><b>Plans.</b> The free plan comes without a promise of particular features, storage or uptime; its limits may change when operations require it. The paid plans "Business" and "Business Pro" are described in section 12 below and on the <Link to="/pricing">pricing page</Link>.</li>
        <li><b>Who may sign up.</b> You must be at least <b>{MINIMUM_AGE}</b>; paid plans need full age or a guardian's consent. One person per account; no automated or bulk sign-ups. We store the version of these terms you accepted and when.</li>
        <li id={TERMS_SECTIONS.abuse}><b>Acceptable use and the scan of mail.</b> No spam or bulk mailing without consent, no phishing, fraud or spoofing, no malware, no harassment, no attacks or circumventing limits, no reselling. Every account has <b>sending limits</b>. Mail is scanned automatically for spam and phishing, mainly by traffic data; suspicious incoming mail is flagged, moved to spam or rejected, never silently deleted. If an outgoing message is held, our team sees traffic data only, and the content only if you allow a review; you may withdraw the message instead. High-volume sending needs our approval, opt-in recipients and working unsubscribes.</li>
        <li id={TERMS_SECTIONS.illegal}><b>Illegal content.</b> Illegal content is prohibited. Anyone can report it through <Link to="/report">"Report illegal content"</Link> or the contact point in the <Link to="/imprint">imprint</Link>; we confirm receipt, review diligently and tell the notifier our decision. Stored mail is sealed, so we act on the notice and the traffic data we can see.</li>
        <li id={TERMS_SECTIONS.suspension}><b>Restrictions and suspension.</b> On violations or concrete indications we may hold or reject messages, throttle or block sending, block an address, suspend or terminate the account, weighing severity, frequency and your interests. Repeated holds or rejections block sending automatically (sign-in and reading stay available). You always get a <b>statement of reasons</b> in the app and your mailbox: the decision and its duration, the facts, whether automated means were used, the rule relied on, and how to appeal.</li>
        <li id={TERMS_SECTIONS.redress}><b>Appeal.</b> You can appeal within six months by replying to the notice, a support ticket or e-mail to the contact point. A human reviews it and tells you the result; a wrong decision is reversed at once. Your right to go to court is unaffected.</li>
        <li><b>Your part.</b> Use a strong, unique password and two-factor sign-in; keep your account number private; use app passwords for mail apps; report misuse; keep your own copies of important data. You are responsible for what you send and store and must be entitled to use your own domains.</li>
        <li><b>Liability.</b> Unlimited for intent, gross negligence, injury to life, body or health and under product liability law. Free plan: no liability for slight negligence (§§ 521, 599 BGB). Paid plans: for slight negligence only for breach of essential contractual duties, limited to the typical foreseeable damage. Data loss only to the extent regular backups by you would not have prevented it.</li>
        <li><b>Ending.</b> You can delete your account at any time in Settings (running paid plans end at once). We may end the free plan with four weeks' notice, paid plans with four weeks' notice to the end of a billing period, or suspend/terminate for good cause.</li>
        <li id="paid-plans"><b>Paid plans (section 12).</b> Business 25 € a month or 250 € a year, Business Pro 69 € a month or 690 € a year; custom plans can be agreed separately; final prices, no VAT under § 19 UStG; not bookable over Tor. The contract is concluded on our payment page with "Subscribe and pay" once the payment is confirmed; the confirmation (with these terms and the withdrawal notice) goes to your Uplance mailbox. Monthly plans renew monthly and can be cancelled to the end of each month; yearly plans run one year and then continue monthly at the monthly price (no tacit renewal for another year). Cancel in "Plan & billing", via <Link to="/cancel">"Cancel contracts here"</Link> (no sign-in needed) or in text form; since anyone can use these forms, a declaration not sent from the signed-in account takes effect once the account holder confirms it (a cancellation also if not rejected within 7 days), with the time of receipt counting for every deadline. Failed payments are retried for a limited time; then the account returns to the free plan without data loss. Upgrades apply at once (prorated), downgrades at the end of the period. Consumers have a right of withdrawal (<Link to="/withdrawal">withdrawal notice</Link>, <Link to="/withdraw">"Withdraw from contract"</Link>); if you asked us to start at once, you pay a pro-rata amount for the days used. Changes to the service only for a valid reason (§ 327r BGB), free of charge and announced in your mailbox; if they impair access or usability, you may cancel free of charge within 30 days. Price changes only with your consent. Business Pro allows applying for bulk sending; approval is at our discretion and ends with the plan.</li>
        <li id="support"><b>Voluntary support (section 12, paragraph 10).</b> Signed in, you can support Uplance Mail under "Plan &amp; billing" with a one-time amount of your choice (3 to 500 €, whole euros), paid on our payment page through Stripe, not over Tor. It is a voluntary payment with nothing in return: no service, no perks, and your plan and your limits stay as they are. It is not tax-deductible; we issue no receipt for tax purposes. Stripe sends the payment receipt. On request we refund a support payment if you ask us within 14 days of the payment (for example by e-mail to the contact address in the <Link to="/imprint">imprint</Link>).</li>
        <li id="founding"><b>Founding price (section 12, paragraph 11).</b> The first 50 Business subscriptions cost 15 € a month or 150 € a year instead. The pricing page shows how many places are left; a place is held for you for about 30 minutes during checkout. An account that lets three such reservations run out unpaid within 24 hours gets the regular price until those 24 hours have passed. The founding price stays with that subscription as long as it runs on Business, including switches between monthly and yearly; after a yearly period it continues at 15 € a month. It ends for good when the subscription ends or moves to another plan. Each account can get it once. Price changes only with your consent, as above.</li>
        <li id="trial"><b>Business trial (section 12, paragraph 12).</b> When we offer it, a free account that is at least three days old and never had a paid plan can try Business once for 14 days, free and without payment details, once per account and address. It is not a subscription: it ends by itself, with no cost and no cancellation; we remind you three days before the end. During the trial the storage and feature limits of Business apply, the sending limits of the free plan stay. We may end the offer at any time; running trials are not affected.</li>
        <li id="referral-month"><b>A month of Business for invitations (section 12, paragraph 13).</b> When an account you invited through the invitation programme pays its first invoice for a paid plan, both accounts get one month of Business: a free account gets the storage and feature limits of Business for a month (sending limits stay), an account on a paid plan gets a credit worth the monthly Business price it pays, set off against its next invoices. There is no cash payout. An inviting account gets at most 12 such months within 365 days. The month is given once the invitation is confirmed under the rules of the invitation programme. If the first payment is refunded, credited, withdrawn or charged back, or the invitation is not confirmed or is withdrawn for abuse, the month falls away for both accounts: a running month ends, and only the part of a credit not yet used is taken back; amounts already set off are not charged again.</li>
        <li><b>Changes to these terms.</b> We offer changed terms at least four weeks before they are meant to apply; they apply only once you accept them. If you don't, the current terms stay and we may end the plan as above. Changes only in your favour or required by law apply after notice.</li>
        <li><b>Law.</b> German law applies; mandatory consumer protection of your country of residence is unaffected. We neither take part in nor are obliged to take part in consumer arbitration.</li>
        <li><b>Contact.</b> {info.configured ? <>Questions and abuse reports: <MailLink to={o.email} />. </> : null}Further details and the Digital Services Act contact points are in the <Link to="/imprint">imprint</Link>.</li>
      </ul>
    </>
  );
}

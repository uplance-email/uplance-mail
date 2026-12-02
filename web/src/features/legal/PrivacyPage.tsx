import { Link } from "react-router";
import { BRAND } from "@/lib/brand";
import { HOSTER, LegalLayout, Loading, MailLink, OperatorAddress, Pending, SERVICE, useLang, useLegalInfo, type Lang } from "./LegalLayout";
import type { LegalInfo } from "./types";

const STAND = {
  de: "Stand: 2. Dezember 2026 · Neu in dieser Fassung: mehrere Konten in einem Browser; Buchungsseiten (Terminbuchung) und Cloudflare Turnstile auch beim Buchen; Einladungsprogramm („Freunde einladen“); genauere Angaben zum Passwort und zum Speicher im Browser; Bewerbungen über die Jobseite; seit 28. November neue Web-Adresse uplance.email, zusätzliche Adressen @uplance.email, Bezahlseite pay.uplance.email",
  en: "Last updated: 2 December 2026 · New in this version: several accounts in one browser; booking pages and Cloudflare Turnstile also when booking; referral program (\"Invite friends\"); more precise wording on the password and on browser storage; job applications through the jobs page; since 28 November new web address uplance.email, additional @uplance.email addresses, payment page pay.uplance.email",
};

// Every statement here must match what the server does (internal/logs, internal/auth,
// internal/store, internal/backup, ...). Retention periods: delivery log 30 days
// (logs.retention_days), activity log 90 days (logs.activity_retention_days), audit
// log 12 months (store.AuditRetention), web sessions 30 days without activity,
// backups 7 daily / 4 weekly / 6 monthly (UPLANCEMAIL_BACKUP_KEEP_*), support tickets
// (internal/support/retention.go) spam 30 days, solved 12 months, idle 24 months,
// job applications (internal/jobs/retention.go) rejected 6 months, any 12 months.
// Sealed storage: docs/E2EE.md (what the server always sees). Team roles and
// what each sees: docs/TEAM.md. Aliases: internal/aliases (aliases_issued keeps
// the bare address only). The RAM-only
// / encrypted-volume sentences appear only with info.hostRamOnly; sealed contacts and
// calendars (docs/E2EE.md stage D, "What the server stores and sees" and phase 3) only
// with info.davSealed (setting dav.seal = 1).

/** /datenschutz and /privacy — Datenschutzerklärung (DSGVO). */
export function PrivacyPage() {
  const lang = useLang();
  const info = useLegalInfo();
  return (
    <LegalLayout page="/datenschutz" title={lang === "de" ? "Datenschutzerklärung" : "Privacy policy"} stand={STAND[lang]}>
      {!info ? <Loading /> : lang === "de" ? <German info={info} /> : <English info={info} />}
    </LegalLayout>
  );
}

function Controller({ info, lang }: { info: LegalInfo; lang: Lang }) {
  const o = info.operator;
  if (!info.configured) return <Pending lang={lang} />;
  const privacy = o.privacyEmail || o.email;
  return (
    <>
      <OperatorAddress o={o} />
      <p>{lang === "de" ? "E-Mail" : "Email"}: <MailLink to={privacy} />{o.phone && <> · {lang === "de" ? "Telefon" : "Phone"}: {o.phone}</>}</p>
    </>
  );
}

function Authority({ info, lang }: { info: LegalInfo; lang: Lang }) {
  const o = info.operator;
  if (!o.supervisoryAuthority) {
    return lang === "de"
      ? <>die Datenschutz-Aufsichtsbehörde Ihres gewöhnlichen Aufenthaltsorts, Ihres Arbeitsplatzes oder des Orts des mutmaßlichen Verstoßes</>
      : <>the data protection authority where you live, work or where the alleged infringement took place</>;
  }
  return (
    <>
      {o.supervisoryAuthorityUrl ? <a href={o.supervisoryAuthorityUrl} target="_blank" rel="noreferrer">{o.supervisoryAuthority}</a> : o.supervisoryAuthority}
      {lang === "de" ? " oder jede andere Datenschutz-Aufsichtsbehörde" : " or any other data protection authority"}
    </>
  );
}

function German({ info }: { info: LegalInfo }) {
  return (
    <>
      <p>
        Diese Erklärung beschreibt, welche personenbezogenen Daten wir beim Betrieb von {BRAND} ({SERVICE.host}) verarbeiten – einem
        E-Mail-Dienst mit Adressen unter {SERVICE.domains}, eigenen Domains, Webmail, IMAP/SMTP sowie Kontakten und Kalendern, im kostenlosen
        Plan und in kostenpflichtigen Plänen –, wozu wir das tun und welche Rechte Sie haben.
      </p>

      <h2>1. Verantwortlicher</h2>
      <p>Verantwortlich im Sinne der Datenschutz-Grundverordnung (DSGVO) ist:</p>
      <Controller info={info} lang="de" />
      <p>
        <b>Fernmeldegeheimnis und Aufsicht:</b> {BRAND} ist ein nummernunabhängiger interpersoneller Telekommunikationsdienst. Für Inhalte und
        nähere Umstände Ihrer Kommunikation gilt deshalb zusätzlich das Fernmeldegeheimnis (§ 3 TDDDG): Wir und unser Team dürfen davon nur
        Kenntnis nehmen, soweit es für die Erbringung des Dienstes, seinen Betrieb oder den Schutz unserer Systeme erforderlich ist.
        Zuständige Aufsichtsbehörde für den E-Mail-Dienst ist der Bundesbeauftragte für den Datenschutz und die Informationsfreiheit (BfDI,
        Graurheindorfer Str. 153, 53117 Bonn; § 29 TDDDG).
      </p>
      <p>
        <b>Zugang über Tor:</b> Über unseren Onion-Dienst zeigen wir keine Angaben zum Betreiber und verkaufen nichts; Impressum,
        Datenschutzerklärung, Nutzungsbedingungen, Widerruf und Kündigung finden Sie dort als Link zu https://uplance.email. Auch
        über Tor speichern wir keine IP-Adressen; unser Server sieht nur eine Nummer für die Tor-Verbindung und speichert sie nicht.
      </p>

      <h2>2. Hosting und Standort</h2>
      <p>
        Der Dienst wird von Deutschland aus betrieben. Der Mailserver läuft auf einem Server der {HOSTER.de} in einem Rechenzentrum in
        Deutschland; dort liegen alle Postfächer, Kontakte, Kalender, Einstellungen und Protokolle. Die 24fire GmbH stellt Server,
        Speicherplatz und Netzanbindung bereit und verarbeitet die Daten ausschließlich in unserem Auftrag und nach unserer Weisung
        (Auftragsverarbeitung nach Art. 28 DSGVO).
        {info.hostRamOnly
          ? " Der Mailserver selbst läuft nur im Arbeitsspeicher; E-Mails und alle übrigen Daten liegen auf einem verschlüsselten Datenträger."
          : " Die Daten liegen auf den Datenträgern dieses Servers."}
      </p>

      <h2>3. Welche Daten wir verarbeiten</h2>
      <p>
        Unser Grundsatz ist Datensparsamkeit: Wir verlangen keinen echten Namen, und unser Server <b>speichert keine IP-Adressen</b> von
        Nutzerinnen und Nutzern – weder bei der Registrierung noch bei Anmeldungen, in Sitzungen, Aktivitäts-, Prüf- oder Zustellprotokollen
        und auch nicht in seinen Betriebsprotokollen. E-Mails, die Sie über uns versenden (per Webmail oder Mail-Programm), enthalten Ihre
        IP-Adresse nicht.
      </p>
      <h3>Kontodaten</h3>
      <p>
        Ihr Konto wird durch eine zufällig erzeugte, 34-stellige Kontonummer identifiziert; mit ihr und Ihrem Passwort melden Sie sich in der
        Weboberfläche an. Einen Namen müssen Sie nicht angeben. Wir speichern Ihre Kontonummer, Ihre E-Mail-Adresse(n), einen freiwilligen
        Anzeigenamen, einen aus Ihrem Passwort abgeleiteten Prüfwert (nie das Passwort selbst), eine optionale Wiederherstellungsadresse sowie die Zeitpunkte der Registrierung
        und der letzten Anmeldung. Dazu kommen Einstellungen, App-Passwörter (als Hash, mit Bezeichnung und Zeitpunkt der letzten Nutzung),
        Signaturen, Weiterleitungen, Filterregeln, gegebenenfalls Ihre eigenen Domains und – wenn Sie die Zwei-Faktor-Anmeldung nutzen – die
        dafür nötigen Schlüssel (den geheimen Schlüssel Ihrer Authentifizierungs-App, die öffentlichen Schlüssel Ihrer Passkeys,
        Wiederherstellungscodes nur als Hash). Rechtsgrundlage ist Art. 6 Abs. 1 lit. b DSGVO (Vertrag über die Nutzung des Dienstes).
      </p>
      <h3>Sitzungen</h3>
      <p>
        Solange Sie in der Weboberfläche angemeldet sind, speichern wir je Sitzung eine Prüfsumme des Sitzungs-Cookies, Beginn und letzte
        Aktivität sowie die Kennung Ihres Browsers (User-Agent), damit Sie Ihre Sitzungen in den Einstellungen sehen und beenden können –
        ohne IP-Adresse. Eine Sitzung wird beim Abmelden oder nach 30 Tagen ohne Aktivität gelöscht (Art. 6 Abs. 1 lit. b DSGVO).
      </p>
      <h3>Mehrere Konten in einem Browser</h3>
      <p>
        Sie können in einem Browser oder in der Desktop-App bis zu fünf Konten gleichzeitig angemeldet halten. Jedes Konto hat eine eigene
        Sitzung mit eigenem Sitzungs-Cookie; Schlüssel und entschlüsselte Inhalte eines Kontos werden nie in einem anderen Konto verwendet.
        Da Ihr Browser die Sitzungs-Cookies aller dort angemeldeten Konten bei jeder Anfrage mitsendet, kann unser Server erkennen, dass
        diese Konten auf demselben Gerät verwendet werden, und sie dadurch miteinander in Verbindung bringen. Für die Kontenübersicht ruft
        die App Adresse, Anzeigenamen und die Zahl ungelesener Nachrichten im Posteingang der übrigen Konten ab; diese Abfrage verlängert
        keine Sitzung. Wir speichern diese Verknüpfung nicht gesondert und legen dafür keine IP-Adressen ab. Rechtsgrundlage ist Art. 6
        Abs. 1 lit. b DSGVO (Bereitstellung der von Ihnen genutzten Funktion für mehrere Konten). Wenn Sie nicht möchten, dass Ihre Konten
        miteinander verknüpft werden können, verwenden Sie diese bitte in getrennten Browserprofilen.
      </p>
      <h3>E-Mail-Inhalte und Metadaten</h3>
      <p>
        Wir speichern die E-Mails, die Sie empfangen, senden und ablegen, samt Anhängen, sowie die zugehörigen Metadaten (Absender, Empfänger,
        Betreff, Zeitpunkte, Größe, Zustellstatus, Server-Kennungen). Nur so können wir E-Mails zustellen, abrufbar halten und Fehler
        nachvollziehen (Art. 6 Abs. 1 lit. b DSGVO). Wir werten Ihre E-Mails nicht für Werbung oder Profile aus. Inhalte und Umstände Ihrer
        Kommunikation unterliegen dem Fernmeldegeheimnis.
      </p>
      <p>
        Eingehende E-Mails enthalten – wie jede E-Mail – Kopfzeilen mit den Namen und IP-Adressen der Mailserver, über die sie zugestellt
        wurden; auch unser Server vermerkt dort den einliefernden Mailserver. Diese Zeilen sind Teil der E-Mail und werden mit ihr
        gespeichert. Die Adressen Ihrer eigenen Geräte gelangen so nicht in E-Mails, die Sie über uns versenden.
      </p>
      <h3>Kontakte und Kalender</h3>
      <p>
        Kontakte und Kalendereinträge, die Sie anlegen oder über CardDAV/CalDAV synchronisieren, speichern wir ausschließlich, um sie Ihnen
        bereitzustellen (Art. 6 Abs. 1 lit. b DSGVO). Sie können darin auch Daten Dritter ablegen; dafür sind Sie selbst verantwortlich.
      </p>
      <h3>Protokolle – ohne IP-Adressen</h3>
      <p>
        Zum sicheren Betrieb protokollieren wir einige technische Vorgänge, jedoch ohne IP-Adressen (Art. 6 Abs. 1 lit. f DSGVO; unser
        berechtigtes Interesse ist der Schutz des Dienstes und seiner Nutzer vor Missbrauch, Angriffen und Störungen):
      </p>
      <ul>
        <li>
          <b>Zustellprotokolle</b> (ein- und ausgehende E-Mails: Zeitpunkt, Absender- und Empfängeradressen, Message-ID, Größe, Namen der
          beteiligten Mailserver, Ergebnis; für ausgehende E-Mails hält die Versandwarteschlange zusätzlich den Betreff) werden nach
          <b> 7 Tagen</b> gelöscht.
        </li>
        <li>
          <b>Aktivitätsprotokolle</b> (Anmeldungen über Web, IMAP, SMTP und CalDAV/CardDAV, auch fehlgeschlagene Versuche, jeweils mit
          Zeitpunkt, Zugang, Anmeldeverfahren – etwa Passwort, App-Passwort, Passkey oder Authentifizierungs-App – und der Kennung des
          Browsers bzw. Programms; dazu Sicherheitsänderungen) werden nach <b>90 Tagen</b> gelöscht. Ihre eigene Aktivität sehen Sie in den
          Einstellungen.
        </li>
        <li>
          Das <b>Prüfprotokoll</b> sicherheitsrelevanter Änderungen und Verwaltungsvorgänge (z. B. Passwort geändert, App-Passwort angelegt,
          Konto gesperrt: Zeitpunkt, Vorgang, betroffenes Konto) bewahren wir <b>12 Monate</b> auf, auch über eine Kontolöschung hinaus.
        </li>
      </ul>
      <p>
        Zur Abwehr von Angriffen, Passwort-Rateversuchen und massenhaften Registrierungen zählen wir Anfragen je IP-Adresse, je Konto und je
        Kontonummer ausschließlich im Arbeitsspeicher; ebenso merkt sich die Spam-Abwehr beim Empfang (Greylisting) einliefernde Mailserver
        nur im Arbeitsspeicher. Diese Daten werden nie auf einen Datenträger geschrieben und gehen spätestens bei einem Neustart des Servers
        verloren.
      </p>
      <p>
        Ausnahme: Für Domains, über die E-Mails verschickt werden, senden andere Mailanbieter DMARC- und TLS-Berichte. Sie enthalten die
        IP-Adressen von Mailservern, die im Namen der Domain gesendet haben (keine Adressen von Nutzerinnen und Nutzern), und werden zur
        Auswertung dieser Berichte gespeichert; ausgewertete Berichte löschen wir nach 90 Tagen.
      </p>
      <h3>Push-Benachrichtigungen (optional)</h3>
      <p>
        Wenn Sie Benachrichtigungen aktivieren, speichern wir die Push-Adresse (Endpunkt und Schlüssel), die Ihr Browser dafür erzeugt. Die
        Benachrichtigung wird verschlüsselt über den Push-Dienst Ihres Browser-Herstellers (z. B. Google, Mozilla, Apple, Microsoft)
        übermittelt. Sie enthält neben ihrem Text und dem Link nur ein zufällig wirkendes Kennzeichen Ihres Kontos (weder Kontonummer noch
        Adresse), damit ein Klick das richtige Konto öffnet, wenn in Ihrem Browser mehrere angemeldet sind; der Push-Dienst kann es nicht
        lesen. Sie können Benachrichtigungen jederzeit in Browser oder Einstellungen abschalten; die Push-Adresse wird dann gelöscht
        (Art. 6 Abs. 1 lit. b DSGVO).
      </p>
      <h3>Telegram-Bot (optional)</h3>
      <p>
        Wenn Sie unserem Telegram-Bot /subscribe schreiben, speichern wir nur Ihre Telegram-Chat-ID und die Sprache, um Ihnen Neuigkeiten und Störungsmeldungen zu schicken; keine Namen, keine Nachrichten. /unsubscribe oder /stop löscht beides sofort (Art. 6 Abs. 1 lit. a DSGVO).
      </p>
      <h3>Discord-Verknüpfung (optional)</h3>
      <p>
        Wenn Sie in den Einstellungen Ihr Discord-Konto verknüpfen, speichern wir nur Ihre Discord-Nutzer-ID, um Ihnen auf unserem Discord-Server Rollen zu geben (z. B. „Verified“). Discord erfährt dadurch nur, dass Sie ein Uplance-Konto haben (die sichtbare Rolle); keine E-Mail-Adresse wird geteilt. Ihren Discord-Namen speichern wir nicht, das Zugriffstoken nur während der Verknüpfung im Arbeitsspeicher. „Verbindung trennen“ oder das Löschen des Kontos entfernt die Rollen und die ID (Art. 6 Abs. 1 lit. a DSGVO).
      </p>
      <h3>Versteckte Adressen (Aliase)</h3>
      <p>
        Für jede versteckte Adresse speichern wir die Adresse, Ihre freiwillige Bezeichnung (z. B. „Online-Shop“; sie ist für unseren Server
        lesbar und wird nie an Absender gezeigt), wie viele E-Mails sie erhalten hat und wann zuletzt. Um E-Mails zustellen zu können, muss
        der Server wissen, zu welchem Konto eine Adresse gehört. Gegenüber den Menschen, mit denen Sie schreiben, bleibt sie unverknüpft;
        unsere Verwaltungsoberfläche zeigt diese Zuordnung auch unserem Team nicht an, technisch kann der Betreiber sie aber herstellen.
        Eine gelöschte versteckte Adresse wird nie wieder vergeben; dafür bewahren wir nur die Adresse selbst auf, ohne Bezug zu Ihrem Konto
        (Art. 6 Abs. 1 lit. b DSGVO).
      </p>
      <h3>Support-Anfragen</h3>
      <p>
        Wenn Sie uns über die Hilfeseite oder per E-Mail an eine Support-Adresse schreiben, speichern wir Ihre Nachrichten samt Anhängen,
        Ihre Absenderadresse, den Betreff, Kategorie und Bearbeitungsstand sowie unsere Antworten und interne Notizen, damit unser Team Ihr
        Anliegen bearbeiten kann (Art. 6 Abs. 1 lit. b und f DSGVO). Support-Anfragen werden – anders als Ihre E-Mails – nicht versiegelt; das
        Support-Team kann sie lesen. Wir löschen eine Anfrage 12 Monate nach ihrem Abschluss, als Spam erkannte Anfragen nach 30 Tagen und
        jede Anfrage spätestens 24 Monate nach der letzten Nachricht, auch wenn das Konto vorher gelöscht wurde.
      </p>
      <h3>Bewerbungen</h3>
      <p>
        Wenn Sie sich über unsere Jobseite (/jobs) bewerben, speichern wir Ihren Namen, Ihre E-Mail-Adresse, die angegebenen Links, Ihre
        Nachricht, die Stelle und den Zeitpunkt sowie den Bearbeitungsstand und interne Notizen unseres Teams, um über Ihre Bewerbung zu
        entscheiden und Ihnen zu antworten (Art. 6 Abs. 1 lit. b DSGVO, § 26 BDSG). Eine Datei laden Sie nicht hoch; Ihre IP-Adresse
        speichern wir nicht. Bewerbungen werden nicht versiegelt und sind nur für die Administration lesbar. Wir löschen eine Bewerbung
        6 Monate nach einer Absage und jede Bewerbung spätestens 12 Monate nach der letzten Änderung. Nach dem Absenden senden wir eine
        automatische Eingangsbestätigung an die angegebene E-Mail-Adresse.
      </p>
      <h3>Einladungsprogramm („Freunde einladen“)</h3>
      <p>
        Registrieren Sie sich über den Einladungslink eines anderen Nutzers, speichern wir, welches Konto Sie eingeladen hat, und den Stand
        der Einladung, um Ihnen und dem einladenden Konto den zusätzlichen Speicher gutzuschreiben (Art. 6 Abs. 1 lit. b DSGVO). Gegen
        Missbrauch prüfen wir nur Daten, die ohnehin vorliegen (Art. 6 Abs. 1 lit. f DSGVO): Alter und Status Ihres Kontos; ob Sie sich
        frühestens einen Tag nach der Registrierung wieder angemeldet oder nach dem ersten Tag E-Mails versendet haben (nur Zeitpunkte und die
        tägliche Anzahl, nie Inhalte); ob Sie sich in einem Browser registriert haben, der in das einladende Konto eingeloggt war; und ob Ihre
        Wiederherstellungsadresse der des einladenden Kontos entspricht (verglichen ohne Groß-/Kleinschreibung, Zusätze wie „+…“ und bei
        Gmail ohne Punkte). IP-Adressen werden dafür nicht gespeichert. Das einladende Konto sieht nur Zahlen, nie wer sich registriert hat.
        Der Einladungscode bleibt bis zur Registrierung nur im Sitzungsspeicher Ihres Browsers, ohne Cookies oder Tracking. Abgelehnte und
        zurückgenommene Einladungen löschen wir 90 Tage nach der Entscheidung; im Übrigen bleibt die Zuordnung bestehen, bis eines der beiden
        Konten gelöscht wird.
      </p>
      <h3>Buchungsseiten (Terminbuchung)</h3>
      <p>
        <b>Wenn Sie einen Termin buchen.</b> Nutzer unseres Dienstes können Buchungsseiten (Adressen unter /book/) veröffentlichen. Buchen
        Sie dort einen Termin, verarbeiten wir den gewählten Termin, Ihren Namen, Ihre E-Mail-Adresse, Ihre optionale Nachricht sowie Ihre
        Zeitzone und Sprache, um den Termin zwischen Ihnen und dem Gastgeber zu vereinbaren und Ihnen die zugehörigen E-Mails zu senden
        (Art. 6 Abs. 1 lit. b DSGVO; gegenüber dem Gastgeber, der die Seite betreibt, Art. 6 Abs. 1 lit. f DSGVO). Name, E-Mail-Adresse
        und Nachricht werden sofort beim Eingang mit dem Schlüssel des Gastgebers verschlüsselt; nur der Gastgeber kann sie lesen, wir
        nicht. Wie der Gastgeber Ihre Angaben danach verwendet, verantwortet er selbst.
      </p>
      <p>
        <b>Bestätigung per E-Mail (Double-Opt-in).</b> Nach dem Absenden halten wir den Termin 30 Minuten für Sie frei und senden Ihnen eine
        E-Mail mit einem Bestätigungslink. Sie enthält nur den Zeitpunkt und feste Texte, nichts, was der Gastgeber oder Sie eingegeben haben.
        Erst wenn Sie bestätigen, ist der Termin gebucht und der Gastgeber erhält eine Benachrichtigung; Sie erhalten dann eine Bestätigung
        mit Kalenderdatei und Absagelink, gegebenenfalls eine Erinnerung 24 Stunden vor dem Termin und eine Nachricht, wenn der Termin
        abgesagt wird. Bestätigen Sie nicht, löschen wir die Anfrage mit allen Angaben nach 30 Minuten.
      </p>
      <p>
        <b>Speicherdauer.</b> Neben der verschlüsselten Fassung speichern wir Ihre E-Mail-Adresse, Zeitzone und Sprache lesbar, solange wir
        Ihnen zu diesem Termin E-Mails senden müssen: bis zum Ende des Termins, bei einer Absage bis zur Absage, bei einer nicht bestätigten
        Anfrage bis zu deren Ablauf nach 30 Minuten. In der Warteschlange unseres Mailservers bleibt die Adresse, bis die jeweilige E-Mail
        erledigt ist: zugestellt, endgültig abgewiesen (bei Zustellproblemen höchstens 5 Tage) oder – wenn die Spamprüfung sie zur Prüfung
        zurückhält – freigegeben oder abgelehnt (höchstens 7 Tage). Danach enthalten Warteschlange und Zustellprotokoll (7 Tage, siehe oben)
        nur noch die Domain der Adresse; auch aus Fehlermeldungen des empfangenden Servers entfernen wir die Adresse. Die übrigen Angaben zur Buchung (Zeitpunkt, Seite, Status und die verschlüsselten Angaben) löschen wir
        90 Tage nach dem Termin. Die Benachrichtigung des Gastgebers liegt verschlüsselt in dessen Postfach, bis er sie löscht. In unseren
        verschlüsselten Sicherungskopien (Abschnitt 9) können diese Daten bis zu sechs Monate länger enthalten sein.
      </p>
      <p>
        <b>Schutz vor Missbrauch.</b> Damit Buchungsseiten nicht zum Versand unerwünschter E-Mails dienen, verwenden wir Cloudflare
        Turnstile (Abschnitt 6), ein für Menschen unsichtbares Formularfeld, Begrenzungen je Netz und je Gastgeber, die nur im
        Arbeitsspeicher gehalten werden, und eine Begrenzung je Empfängeradresse. Für Letztere speichern wir je Anfrage 48 Stunden lang einen
        mit einem geheimen Schlüssel gebildeten Hashwert (HMAC) der Adresse, nicht die Adresse selbst (Art. 6 Abs. 1 lit. f DSGVO). Mit
        dem Link „Keine weiteren Buchungs-Mails“ in jeder dieser E-Mails bestellen Sie weitere E-Mails von Buchungsseiten an Ihre Adresse
        ab; dafür speichern wir dauerhaft nur diesen Hashwert. Mit demselben Link können Sie das später wieder rückgängig machen. Die
        E-Mails werden wie die eigenen E-Mails des Gastgebers auf Spam geprüft (Abschnitt 5). Die Bestätigung, Erinnerung und Absage
        zählen zu dessen Versandlimits; die erste E-Mail mit dem Bestätigungslink nicht, weil Ihre Adresse da noch nicht bestätigt ist. Ihre IP-Adresse speichern wir nicht. Auf jeder Buchungsseite können Sie die Seite
        per E-Mail an unsere Abuse-Adresse melden.
      </p>
      <p>
        <b>Wenn Sie eine Buchungsseite betreiben.</b> Titel, Beschreibung, Ort und Verfügbarkeit Ihrer Seite sind öffentlich bzw. werden
        Buchenden gezeigt und deshalb nicht versiegelt; beim Speichern prüfen wir Titel, Beschreibung und Ort wie E-Mails auf Spam und
        Phishing (Abschnitt 5). Ihre Kalender bleiben versiegelt. Schalten Sie für eine Seite den Abgleich mit Ihren Kalendern ein,
        übermittelt Ihr Browser uns nur Beginn und Ende belegter Zeiten der gewählten Kalender – ohne Titel oder andere Inhalte, beschränkt
        auf die buchbaren Zeiten der Seite im buchbaren Zeitraum (Art. 6 Abs. 1 lit. b DSGVO). Wir sehen dann, wann Sie in diesen Zeiten
        belegt sind. Die Angaben werden bei jeder Übermittlung ersetzt, beim Ausschalten gelöscht und einen Tag nach ihrem Ende entfernt.
      </p>

      <h2>4. Verschlüsselte Speicherung und wer bei uns Zugriff hat</h2>
      <p>
        E-Mails in Ihrem Postfach werden beim Eingang mit dem Schlüssel Ihres Kontos versiegelt. Der Schlüssel ist mit Ihrem Passwort
        geschützt, das wir nicht kennen: In der Weboberfläche entschlüsselt Ihr Browser die E-Mails, und Ihr Passwort erreicht unseren Server
        nicht. Nur wenn Sie ein Mail-Programm (IMAP) nutzen, entsperrt der Server Ihr Postfach für die Dauer dieser Verbindung. Ein
        Datenträger, eine Sicherungskopie oder eine Kopie der Datenbank allein genügt also nicht, um Ihre E-Mails zu lesen.
      </p>
      <p>
        Für den Betrieb sieht der Server dennoch immer: Absender und Empfänger (auch die Adressen in Von, An und Cc), Datum, Größe, Ordner,
        Markierungen, Kennungen für die Zuordnung von Antworten und ob es Anhänge gibt. Ausgehende E-Mails an Empfänger ohne Verschlüsselung
        liegen bis zur Zustellung lesbar in der Versandwarteschlange, ebenso E-Mails, deren Versand Sie geplant haben.{" "}
        {info.davSealed
          ? "Einstellungen und Support-Anfragen werden nicht versiegelt."
          : "Kontakte, Kalender, Einstellungen und Support-Anfragen werden nicht versiegelt."}
      </p>
      {info.davSealed && (
        <p>
          Kontakte und Kalender werden ebenfalls mit dem Schlüssel Ihres Kontos versiegelt: Namen, Adressen, Telefonnummern, Termine und
          Notizen kann der Server ohne Ihr Passwort nicht lesen. Sichtbar bleiben für ihn die Namen der Adressbücher und Kalender in deren
          Adressen (manche Programme verwenden dafür den Anzeigenamen) sowie deren Farbe und Reihenfolge; von jedem Eintrag der Dateiname in
          seiner Adresse, die Kennung (UID), die Art (Kontakt, Termin, Aufgabe), die Größe und die Zeitpunkte von Anlage und Änderung; die
          Zahl der Einträge, der belegte Speicher und 90 Tage lang Name und Zeitpunkt gelöschter Einträge. Eine Einladung trägt in jedem
          Kalender dieselbe Kennung: Haben mehrere Konten bei uns denselben Termin, kann der Server das erkennen. Nutzt ein Programm CardDAV
          oder CalDAV, entsperrt der Server Kontakte und Kalender wie bei IMAP; der entsperrte Schlüssel bleibt bis zu zwei Minuten nach der
          letzten Anfrage im Arbeitsspeicher. Konten, die noch keinen Schlüssel haben (bis zur ersten Anmeldung in der Weboberfläche),
          bleiben unversiegelt.
        </p>
      )}
      <p>
        Unser Team hat feste Rollen mit jeweils nur den Rechten, die die Aufgabe verlangt:
      </p>
      <ul>
        <li>
          <b>Support</b> bearbeitet Support-Anfragen und sieht dafür Kontodaten (Adressen, Kontonummer, Status, Speicherplatz, Tarif, ob die
          Zwei-Faktor-Anmeldung aktiv ist und das Aktivitätsprotokoll). Auf Ihre Bitte kann der Support Ihr Passwort oder Ihre
          Zwei-Faktor-Anmeldung zurücksetzen.
        </li>
        <li>
          <b>Moderation</b> schützt vor Spam und Missbrauch: Sie sieht bei zurückgehaltenen ausgehenden E-Mails nur Verkehrsdaten (Absender,
          Zahl und Domains der Empfänger, Größe, Zeit, Prüfergebnis) und den Inhalt nur mit Erlaubnis des Absenders (Abschnitt 5), in der
          Versandwarteschlange Empfänger-Domains, Größe und Status (keine Betreffzeilen), die Zustellprotokolle und Weiterleitungen an fremde
          Adressen, die eine Prüfung brauchen, und kann den Versand oder Konten sperren – jeweils mit einer Begründung an Sie.
        </li>
        <li>
          <b>Administration</b> betreibt den Dienst technisch und hat darüber hinaus Zugriff auf Einstellungen, Domains, Sicherungen und
          Diagnose.
        </li>
      </ul>
      <p>
        Versiegelte E-Mails kann keine dieser Rollen lesen. Änderungen, die unser Team an einem Konto vornimmt (etwa Sperren, Zurücksetzen
        oder Rollen vergeben), werden im Prüfprotokoll festgehalten (Art. 6 Abs. 1 lit. b und f DSGVO).
      </p>

      <h2>5. Spamprüfung</h2>
      <p>
        Alle ein- und ausgehenden E-Mails werden automatisch auf Spam und Phishing geprüft – mit Spamfiltern, die auf unserem eigenen
        Server laufen. Inhalte werden dafür nicht an Dritte weitergegeben. Einen Virenscanner setzen wir derzeit nicht ein. Ein lernender Spamfilter
        speichert je Konto statistische Merkmale (als Prüfsummen) der E-Mails, die Sie als Spam oder als erwünscht markieren. Auffällige
        E-Mails können markiert, in den Spam-Ordner verschoben oder bei der Annahme abgewiesen werden; wir löschen keine E-Mails
        stillschweigend. Für die Erkennung unerwünschter E-Mails werten wir vor allem Verkehrsdaten aus (z. B. Zahl und Domains der
        Empfänger, Versandmenge, Absenderruf; § 12 Abs. 4 TDDDG). Bei eingehenden E-Mails fragen wir dazu die IP-Adresse des einliefernden
        Mailservers und die in E-Mails enthaltenen Domains bei Sperrlisten-Diensten ab (z. B. Spamhaus, SpamCop, SURBL, URIBL); Ihre
        eigenen Daten werden dabei nicht übermittelt.
      </p>
      <p>
        Hält unsere automatische Prüfung eine ausgehende Nachricht zurück, sieht unser Team nur Verkehrsdaten (Absender, Zahl und Domains der
        Empfänger, Größe, Zeit, Prüfergebnis). Den Inhalt (Betreff, Empfänger, höchstens 1.000 Zeichen Text, Anhangsnamen) nur, wenn Sie die
        Prüfung erlauben; jeder Zugriff wird protokolliert. Sie können die Nachricht auch zurückziehen. Bei wiederholt zurückgehaltenen oder
        abgewiesenen E-Mails wird der Versand gesperrt. Über jede solche Entscheidung erhalten Sie eine Mitteilung mit Begründung; diese
        Mitteilungen speichern wir 400 Tage. Das dient dem Schutz Ihres Postfachs und der Zustellbarkeit für alle Nutzer (Art. 6 Abs. 1
        lit. b und f DSGVO, § 12 Abs. 4 TDDDG). Es findet keine automatisierte Entscheidung mit rechtlicher Wirkung im Sinne von Art. 22 DSGVO
        statt: Eine Versandsperre prüft auf Ihren Einspruch hin ein Mensch und hebt sie gegebenenfalls auf.
      </p>
      <p>
        <b>Rundschreiben freigeschalteter Konten:</b> Konten, die wir für den Versand in großer Zahl freigeschaltet haben (siehe
        Nutzungsbedingungen), versenden solche E-Mails über eigene Server-Adressen. Jede solche E-Mail erhält einen persönlichen
        Abmeldelink; er enthält eine verschlüsselte interne Kontokennung und eine Prüfsumme, nicht die Empfängeradresse. Nach einer Abmeldung oder wenn
        eine Adresse dauerhaft nicht zustellbar ist, speichern wir je versendendem Konto nur einen mit einem geheimen Schlüssel gebildeten
        Hashwert der Adresse (pseudonymisiert), damit dieses Konto sie nicht erneut anschreibt (Art. 6 Abs. 1 lit. c und f DSGVO).
        Abmeldungen bleiben gespeichert, bis das versendende Konto gelöscht wird; Einträge wegen Unzustellbarkeit löschen wir nach 12
        Monaten. Je Server-Adresse zählen wir die versendeten Empfänger pro Tag, ohne Adressen.
      </p>

      <h2>6. Cloudflare: DNS und Schutz vor automatisierten Registrierungen und Buchungen</h2>
      <p>
        Auf der Registrierungsseite und beim Buchen auf Buchungsseiten – und nur dort – verwenden wir Cloudflare Turnstile der Cloudflare,
        Inc., 101 Townsend St., San Francisco, CA 94107, USA, um Missbrauch durch Bots zu verhindern. Turnstile läuft dabei nicht in unserer
        Web-App, sondern in einem eingebetteten Fenster einer eigenen Adresse (Subdomain) von uns; erst dort wird das Turnstile-Skript von
        Cloudflare geladen. Cloudflare verarbeitet insbesondere Ihre IP-Adresse sowie Browser- und Geräteinformationen. Unser Server
        übermittelt Cloudflare zur Prüfung nur das Ergebnis aus Ihrem Browser, nicht Ihre IP-Adresse. Rechtsgrundlage ist Art. 6 Abs. 1
        lit. f DSGVO (Schutz vor massenhaft angelegten Spam-Konten und vor dem Missbrauch von Buchungsseiten für unerwünschte E-Mails). Eine Übermittlung in die USA ist möglich; Cloudflare ist nach dem EU-U.S. Data Privacy Framework zertifiziert
        (Angemessenheitsbeschluss der EU-Kommission, Art. 45 DSGVO). Mehr dazu:{" "}
        <a href="https://www.cloudflare.com/privacypolicy/" target="_blank" rel="noreferrer">Datenschutzerklärung von Cloudflare</a>.
      </p>
      <p>
        Außerdem werden die DNS-Einträge unserer Domains bei Cloudflare verwaltet. Der Datenverkehr der Weboberfläche und alle E-Mails laufen
        nicht über Cloudflare; es werden keine Inhalte Ihrer E-Mails und keine Kontodaten an Cloudflare übermittelt.
      </p>

      <h2>7. Kostenpflichtige Pläne: Zahlungen über Stripe</h2>
      <p>
        Wenn Sie einen kostenpflichtigen Plan (Business oder Business Pro) buchen, wickeln wir die Zahlung über Stripe Payments Europe, Ltd.,
        1 Grand Canal Street Lower, Grand Canal Dock, Dublin, D02 H210, Irland („Stripe“) ab. Ihre Zahlungsdaten geben Sie ausschließlich in
        die Zahlungsfelder von Stripe ein; Kartennummern, Bankverbindungen und andere Zahlungsdaten erreichen unsere Server zu keinem
        Zeitpunkt.
      </p>
      <p>
        <b>Zahlungsseite pay.uplance.email:</b> Die Zahlungsfelder von Stripe binden wir auf unserer eigenen Zahlungsseite pay.uplance.email
        ein, die dafür das Skript Stripe.js von js.stripe.com lädt. Dabei kann Stripe zur Betrugsvermeidung Geräte- und Nutzungsdaten erheben
        (z. B. IP-Adresse, Browser- und Geräteinformationen, Eingabeverhalten im Formular) und dafür Cookies und lokalen Speicher einsetzen.
        Das ist für die von Ihnen gewünschte Zahlung unbedingt erforderlich (§ 25 Abs. 2 Nr. 2 TDDDG); eine Einwilligung ist dafür nicht
        nötig. Die Zahlungsseite ist vom Webmail getrennt (eigene Adresse, kein Zugriff auf Ihr Postfach, Ihre Schlüssel oder Ihre
        Anmeldung): In {BRAND} selbst wird Stripe.js nie geladen. Sie gelangen nur über einen einmaligen, 15 Minuten gültigen Link aus den
        Einstellungen dorthin.
      </p>
      <p>
        <b>Welche Daten Stripe verarbeitet:</b> E-Mail-Adresse für Rechnungen und Belege, Name bzw. Firmenname, Rechnungsanschrift, ggf.
        USt-IdNr., Zahlungsdaten (z. B. Kartennummer, IBAN), Rechnungs- und Zahlungshistorie sowie Daten, die Stripe zur Betrugsvermeidung
        selbst erhebt. Wählen Sie auf der Zahlungsseite Apple Pay, Google Pay, Link, PayPal, Klarna oder Amazon Pay, erhält zusätzlich der
        jeweilige Anbieter die Zahlungs- und Gerätedaten, die er für diese Zahlung braucht; dafür gelten seine Datenschutzbestimmungen. Bei
        einer SEPA-Lastschrift verarbeitet Stripe Ihre IBAN und das Lastschriftmandat. Abrechnungsdaten, die Sie unter „Plan &amp;
        Abrechnung“ ändern, senden wir direkt an Stripe, ohne sie zu speichern.{" "}
        <b>Was wir an Stripe übermitteln:</b> nur den gewählten Plan und eine zufällige Kennung des Bestellvorgangs – nicht Ihre Kontonummer,
        Ihre Wiederherstellungsadresse, Ihren Anzeigenamen oder Inhalte Ihres Postfachs. <b>Was wir speichern:</b> die Kennungen von Stripe
        (Kunden- und Abonnementnummer), Plan, Preis, Status und Laufzeit des Abonnements, bei Rückbuchungen, Erstattungen oder
        Betrugswarnungen deren Kennung, Betrag und Grund; Planänderungen stehen 12 Monate in unserem Protokoll.
      </p>
      <p>
        <b>Ihre Erklärung zum Leistungsbeginn:</b> Wenn Sie beim Kauf verlangen, dass wir vor Ablauf der Widerrufsfrist mit der Leistung
        beginnen, speichern wir, welche Fassung des Textes Sie bestätigt haben und wann (Art. 6 Abs. 1 lit. c DSGVO; Nachweis nach § 356
        Abs. 5, § 357a Abs. 2 BGB). <b>Widerrufs- und Kündigungserklärungen</b> über „Vertrag widerrufen“ und „Verträge hier kündigen“
        speichern wir mit ihrem Inhalt (Name, wenn angegeben, Konto, Vertrag, ggf. Grund und zusätzliche E-Mail-Adresse für die Bestätigung)
        und dem Zeitpunkt des Eingangs drei Jahre lang als Nachweis (Art. 6 Abs. 1 lit. c und f DSGVO); an die zusätzliche Adresse senden wir
        nur die Eingangsbestätigung. Die Vertragsbestätigung legen wir in Ihr Uplance-Postfach.
      </p>
      <p>
        <b>Rechtsgrundlagen und Übermittlung:</b> Art. 6 Abs. 1 lit. b DSGVO (Vertrag über den kostenpflichtigen Plan), lit. c (gesetzliche
        Aufbewahrungspflichten für Rechnungen und Buchungsbelege) und lit. f (sichere Zahlungen). Stripe kann Daten an die Stripe, Inc. in
        den USA übermitteln; Stripe ist nach dem EU-U.S. Data Privacy Framework zertifiziert (Art. 45 DSGVO), ergänzend gelten
        Standardvertragsklauseln. Für eigene Zwecke (z. B. Betrugsvermeidung, Pflichten als Zahlungsdienstleister) ist Stripe selbst
        verantwortlich:{" "}
        <a href="https://stripe.com/de/privacy" target="_blank" rel="noreferrer">Datenschutzerklärung von Stripe</a>.{" "}
        <b>Speicherdauer:</b> Abonnementdaten, solange Ihr Konto besteht; löschen Sie Ihr Konto, kündigen wir laufende Abonnements sofort und
        löschen unsere Einträge. Einträge zu Rückbuchungen und Erstattungen bewahren wir ohne Bezug zu Ihrem Konto bis zu 2 Jahre auf,
        Rechnungen und Buchungsbelege (bei Stripe und in unserer Buchhaltung) für die gesetzliche Frist.
      </p>
      <p>
        <b>Freiwillige Unterstützung:</b> Unterstützen Sie {BRAND} mit einem einmaligen Betrag, übermitteln wir Stripe den Betrag und eine
        zufällige Kennung des Vorgangs; haben Sie einen kostenpflichtigen Plan, ordnet Stripe die Zahlung Ihrem bestehenden Stripe-Kundenkonto
        zu. Stripe verarbeitet die Zahlung wie oben beschrieben. Wir speichern Betrag, Datum und das Konto, von dem die Zahlung kam – bis Sie
        Ihr Konto löschen, danach ohne Bezug zum Konto, insgesamt höchstens 2 Jahre –, dazu wie bei anderen Zahlungen einen Eintrag im
        Prüfprotokoll mit Adresse und Betrag (12 Monate, Abschnitt 3) (Art. 6 Abs. 1 lit. b und f DSGVO; Buchungsbelege nach lit. c für
        die gesetzliche Frist).
      </p>

      <h2>8. Meldungen rechtswidriger Inhalte</h2>
      <p>
        Wer uns über das Formular „Rechtswidrige Inhalte melden“ oder per E-Mail einen Inhalt meldet, gibt uns die Begründung, die Fundstelle
        (z. B. Absenderadresse, Zeitpunkt, Message-ID) und – soweit angegeben – Namen und E-Mail-Adresse. Wir verwenden diese Angaben nur, um
        die Meldung zu prüfen, dem Meldenden den Eingang und unsere Entscheidung mitzuteilen und gesetzliche Pflichten zu erfüllen (Art. 6
        Abs. 1 lit. c DSGVO i. V. m. Art. 16 der Verordnung (EU) 2022/2065; Art. 6 Abs. 1 lit. f DSGVO). Meldungen werden wie
        Support-Anfragen gelöscht (Abschnitt 3).
      </p>

      <h2>9. Datensicherung</h2>
      <p>
        Zum Schutz vor Datenverlust erstellen wir täglich Sicherungskopien der Datenbank und aller E-Mails. Sie werden verschlüsselt, bevor sie
        den Server verlassen, und ebenfalls bei der {HOSTER.de} gespeichert (Art. 6 Abs. 1 lit. b und f DSGVO). Wir bewahren tägliche
        Kopien 7 Tage, wöchentliche 4 Wochen und monatliche 6 Monate auf. Gelöschte Daten können bis dahin noch in diesen Kopien enthalten
        sein; sie werden nur zur Wiederherstellung verwendet. Kopien aus der Zeit vor November 2026 können noch IP-Adressen aus früheren
        Protokollen enthalten; sie werden mit diesem Zyklus gelöscht.
        {info.davSealed
          ? " Ebenso können Kopien aus der Zeit, bevor Kontakte und Kalender versiegelt wurden, diese noch lesbar enthalten; sie werden spätestens nach sechs Monaten gelöscht."
          : null}
      </p>

      <h2>10. Cookies, lokaler Speicher, Tracking und Werbung</h2>
      <p>
        Wir verwenden keine Analyse-, Tracking- oder Werbedienste, keine Social-Media-Plugins und laden keine Schriften oder Skripte von
        fremden Servern – mit Ausnahme von Cloudflare Turnstile beim Registrieren und beim Buchen eines Termins (Abschnitt 6) und Stripe.js auf der Zahlungsseite
        (Abschnitt 7). Auf Ihrem Gerät speichern wir nur, was für den von Ihnen genutzten Dienst unbedingt erforderlich ist (§ 25 Abs. 2
        Nr. 2 TDDDG; für die damit verbundene Verarbeitung Art. 6 Abs. 1 lit. b und f DSGVO). Deshalb gibt es kein Cookie-Banner: Es gäbe
        nichts, worin Sie einwilligen müssten.
      </p>
      <ul>
        <li><b>Sitzungs-Cookie</b> (<code>__Host-um_session</code>, unser eigenes, HttpOnly): hält Sie nach der Anmeldung angemeldet; gesetzt
          erst beim Anmelden, gelöscht beim Abmelden oder nach 30 Tagen ohne Aktivität. Für jedes weitere Konto im selben Browser ein
          eigenes (<code>__Host-um_session_1</code> bis <code>_4</code>), dazu im Sitzungsspeicher <code>uplance.account</code>, <code>uplance.account.prev</code> und im lokalen
          Speicher <code>uplance.account.last</code>: welches Konto dieser Tab zeigt, von welchem aus Sie ein Konto hinzufügen und welches zuletzt ein Tab gezeigt hat (nur Nummern von 0 bis 4);
          für „In neuem Tab öffnen“ kurz eine Einmal-Nummer (<code>uplance.account.open</code>, höchstens eine Minute). Mit
          Push-Benachrichtigungen im Cache-Speicher <code>uplance-push</code> das Kennzeichen des Kontos, dem die Benachrichtigungen dieses
          Browsers gehören (kein Name, keine Adresse), gelöscht beim Abschalten.</li>
        <li><b>Sprache und Anzeige</b> (lokaler Speicher <code>uplance-lang</code>, <code>uplance-effects</code>, Kalenderansicht
          <code>calendar.view</code>, ausgeblendete Kalender <code>calendar.hidden</code>): Ihre gewählten Einstellungen; erst gespeichert,
          wenn Sie sie wählen, ohne Bezug zu Ihrer Person, bis Sie sie ändern oder den Browserspeicher leeren.</li>
        <li><b>Entschlüsselung im Browser</b> (lokaler Speicher <code>uplance.v2.*</code>; Sitzungsspeicher <code>uplance.k.*</code>):
          Hinweise auf das Anmeldeverfahren Ihres Kontos und ein zufälliger Schlüssel, der Ihr entsperrtes Postfach beim Neuladen der Seite
          offen hält; der Sitzungsspeicher endet mit dem Tab bzw. beim Sperren.</li>
        <li><b>Ablauf in diesem Tab</b> (Sitzungsspeicher <code>uplance-chunk-reload</code>, <code>uplance.accountNumberLater</code>,
          <code>uplance.recoveryKeyLater</code>): der Zeitpunkt, zu dem die Seite nach einem Update einmal automatisch neu geladen wurde
          (verhindert Endlosschleifen), und dass Sie einen Hinweis auf „Später“ gestellt haben; endet mit dem Tab. Ebenso
          <code>uplance.termsNoticeHidden</code>: dass Sie den Hinweis auf geänderte Bedingungen für diesen Tab geschlossen haben.</li>
        <li><b>Service Worker</b> (<code>/sw.js</code>) und lokaler Speicher <code>uplance.push.bound</code>: nur wenn Sie
          Push-Benachrichtigungen einschalten; das Merkmal zeigt, dass das Abo dieses Browsers an Ihre Sitzung gebunden ist. Beides wird
          beim Abschalten bzw. Abmelden wieder entfernt.</li>
        <li><b>Einladungen</b> (Sitzungsspeicher <code>um_referral_code</code>; lokaler Speicher <code>um_own_referral_codes</code>): der
          Einladungscode eines geöffneten Einladungslinks bis zur Registrierung in diesem Tab; und die eigenen Einladungscodes von Konten, die
          auf diesem Gerät die Seite „Freunde einladen“ geöffnet haben (höchstens fünf), damit Sie sich nicht versehentlich selbst einladen.</li>
        <li><b>Nur für Administratoren</b> (lokaler Speicher <code>uplance.homePreview</code>): der ungespeicherte Entwurf der Startseite
          für die Vorschau; wird nach einer Stunde nicht mehr verwendet.</li>
        <li><b>Zahlungsseite pay.uplance.email</b>: Cookies und lokaler Speicher von Stripe zur Betrugsvermeidung, nur wenn Sie dort eine
          Zahlung beginnen (Abschnitt 7).</li>
        <li><b>Registrierung und Terminbuchung</b>: Cloudflare Turnstile liest Browsermerkmale aus, um automatisierte Anmeldungen und
          Buchungen zu erkennen; es lädt erst, wenn Sie mit der Registrierung bzw. dem Buchungsformular beginnen (Abschnitt 6).</li>
      </ul>

      <h2>11. Empfänger</h2>
      <p>
        E-Mails, die Sie senden, stellen wir naturgemäß an die Server der Empfänger zu. Darüber hinaus erhalten Daten nur unser
        Hosting-Anbieter, die {HOSTER.de}, als Auftragsverarbeiter (Betrieb des Servers und Speicherung der verschlüsselten
        Sicherungskopien), Cloudflare wie in Abschnitt 6 beschrieben, Stripe bei kostenpflichtigen Plänen wie in Abschnitt 7 beschrieben,
        Sperrlisten-Dienste wie in Abschnitt 5 beschrieben und – wenn Sie Benachrichtigungen nutzen – der Push-Dienst Ihres Browsers. Sofern wir gesetzlich dazu verpflichtet sind, etwa aufgrund behördlicher
        Auskunftsersuchen, geben wir Daten im gesetzlich vorgeschriebenen Umfang heraus (Art. 6 Abs. 1 lit. c DSGVO); IP-Adressen können wir
        dabei nicht herausgeben, weil wir sie nicht speichern. Wir verkaufen keine Daten.
      </p>

      <h2>12. Speicherdauer und Löschung</h2>
      <p>
        Wir speichern Ihre Daten, solange Ihr Konto besteht. Wenn Sie Ihr Konto in den Einstellungen löschen, entfernen wir Postfach, E-Mails,
        Kontakte, Kalender, Einstellungen, Sitzungen, App-Passwörter und Push-Adressen und kündigen laufende kostenpflichtige Pläne.
        Protokolle laufen nach den in Abschnitt 3 genannten Fristen ab (das Prüfprotokoll auch über eine Kontolöschung hinaus),
        Support-Anfragen, Bewerbungen, Buchungen und Meldungen nach den in Abschnitt 3 genannten Fristen, Mitteilungen über Entscheidungen nach 400 Tagen, die
        akzeptierte Fassung der Nutzungsbedingungen mit dem Konto, Widerrufs- und Kündigungserklärungen nach drei Jahren, Sicherungskopien
        mit dem Sicherungszyklus. Daten, die wir aus rechtlichen Gründen aufbewahren müssen, werden bis zum Ablauf der jeweiligen Frist
        gesperrt.
      </p>

      <h2>13. Ihre Rechte</h2>
      <p>Sie haben das Recht auf</p>
      <ul>
        <li>Auskunft über Ihre gespeicherten Daten (Art. 15 DSGVO),</li>
        <li>Berichtigung unrichtiger Daten (Art. 16 DSGVO),</li>
        <li>Löschung (Art. 17 DSGVO) – am einfachsten über „Konto löschen“ in den Einstellungen,</li>
        <li>Einschränkung der Verarbeitung (Art. 18 DSGVO),</li>
        <li>Datenübertragbarkeit (Art. 20 DSGVO) – Ihre E-Mails, Kontakte und Kalender können Sie jederzeit per IMAP, CardDAV und CalDAV abrufen,</li>
        <li><b>Widerspruch</b> gegen Verarbeitungen auf Grundlage von Art. 6 Abs. 1 lit. f DSGVO aus Gründen, die sich aus Ihrer besonderen Situation ergeben (Art. 21 DSGVO),</li>
        <li>Beschwerde bei einer Aufsichtsbehörde (Art. 77 DSGVO) – für den E-Mail-Dienst beim Bundesbeauftragten für den Datenschutz und die
          Informationsfreiheit (BfDI), im Übrigen z. B. bei <Authority info={info} lang="de" />.</li>
      </ul>
      <p>Für alle Anliegen genügt eine formlose Nachricht an die oben genannte Adresse.</p>

      <h2>14. Pflicht zur Bereitstellung</h2>
      <p>
        E-Mail-Adresse und Passwort sind für die Nutzung erforderlich; die Kontonummer erzeugen wir. Ohne diese Angaben können wir kein
        Postfach bereitstellen. Anzeigename und Wiederherstellungsadresse sind freiwillig; ein echter Name wird nicht benötigt.
      </p>

      <h2>15. Änderungen</h2>
      <p>
        Wir passen diese Erklärung an, wenn sich der Dienst oder die Rechtslage ändert. Es gilt die jeweils hier veröffentlichte Fassung.
        Siehe auch die <Link to="/nutzungsbedingungen">Nutzungsbedingungen</Link> und das <Link to="/impressum">Impressum</Link>.
      </p>
    </>
  );
}

function English({ info }: { info: LegalInfo }) {
  return (
    <>
      <p className="legal-pending" style={{ borderStyle: "solid" }}>
        This is a short English summary. The <Link to="/datenschutz?lang=de">German version</Link> is the binding one.
      </p>

      <h2>Controller</h2>
      <Controller info={info} lang="en" />
      <p>
        <b>Telecommunications secrecy and supervision:</b> {BRAND} is a number-independent interpersonal communications service, so
        telecommunications secrecy (§ 3 TDDDG) applies to the content and circumstances of your communication: we and our team may only
        take note of them as far as needed to provide and run the service or protect our systems. The supervisory authority for the email
        service is the Federal Commissioner for Data Protection and Freedom of Information (BfDI, Graurheindorfer Str. 153, 53117 Bonn,
        Germany; § 29 TDDDG). <b>Over Tor</b> we show no operator details and sell nothing; the legal pages are linked to
        https://uplance.email, and no IP addresses are stored there either.
      </p>

      <h2>Where your data lives</h2>
      <p>
        {BRAND} is run from Germany. The mail server runs on a server of {HOSTER.en} in a data centre in Germany; mailboxes, contacts,
        calendars, settings and logs are stored there. 24fire provides the server, storage and network and processes the data only on our
        behalf and instructions (data processing agreement, Art. 28 GDPR).
        {info.hostRamOnly
          ? " The mail server itself runs in memory only; mail and all other data sit on an encrypted volume."
          : " The data is stored on that server's disks."}
      </p>

      <h2>No name, no IP addresses</h2>
      <p>
        Your account is identified by a random 34-character account number, which you sign in to the web app with together with your
        password; no real name is required. Our server <b>does not store IP addresses</b> of its users – not at sign-up, not for sign-ins,
        sessions, activity, audit or delivery logs, and not in its process logs. Mail you send through us (web app or mail app) does not
        contain your IP address. To stop attacks we count requests per IP address, account and account number in memory only, and incoming
        greylisting remembers sending servers in memory only; none of it is ever written to disk. Incoming mail carries, like all email,
        header lines with the names and addresses of the servers it passed (our server adds the one that delivered it); they are part of the
        message. DMARC and TLS reports that other providers send about domains list the addresses of sending mail servers (not of users) and
        are stored to evaluate them; evaluated reports are deleted after 90 days.
      </p>

      <h2>What we process and why</h2>
      <ul>
        <li><b>Account data</b> (account number, addresses, optional display name, a check value derived from your password (never the password itself), optional recovery address, sign-up and last sign-in time, settings, app passwords, two-factor keys) – to provide the service (Art. 6(1)(b) GDPR).</li>
        <li><b>Web sessions</b> (a hash of the session cookie, start, last activity, browser identifier; no IP address) – deleted on sign-out or after 30 days without activity.</li>
        <li><b>Several accounts in one browser</b> – you can keep up to five accounts signed in in one browser or in the desktop app at the same time. Each account has its own session with its own session cookie; keys and decrypted content of one account are never used in another. Because your browser sends the session cookies of all accounts signed in there with every request, our server can tell that these accounts are used on the same device and can thereby link them. For the account overview the app retrieves the address, display name and number of unread inbox messages of the other accounts; this does not extend any session. We do not store this link separately and keep no IP addresses for it. Legal basis: Art. 6(1)(b) GDPR (providing the multi-account function you use). If you do not want your accounts to be linkable, please use them in separate browser profiles.</li>
        <li><b>Mail content and metadata</b> (messages, attachments, sender, recipients, subject, times, delivery status) – to deliver and store your mail (Art. 6(1)(b)). We do not use your mail for ads or profiling.</li>
        <li><b>Contacts and calendars</b> – only to provide them to you, also via CardDAV/CalDAV (Art. 6(1)(b)).</li>
        <li><b>Logs, without IP addresses</b> (Art. 6(1)(f): protecting the service against abuse) – delivery logs are deleted after <b>7 days</b>; activity logs (sign-ins and failed attempts via web, IMAP, SMTP and CalDAV/CardDAV with time, method and browser or app identifier; security changes) after <b>90 days</b>; the audit log of security-relevant and administrative changes after <b>12 months</b>, also after an account is deleted.</li>
        <li><b>Push notifications</b> (optional) – the push endpoint your browser creates; delivered encrypted through your browser vendor's push service; removed when you turn notifications off. Besides its text and link a notification carries only a random-looking tag of your account (neither account number nor address), so that a click opens the right account when several are signed in; the push service cannot read it.</li>
        <li><b>Telegram bot</b> (optional) – after /subscribe only your Telegram chat id and language, to send you news and incident notices; no names, no messages; /unsubscribe or /stop deletes both at once (Art. 6(1)(a)).</li>
        <li><b>Discord link</b> (optional) – only your Discord user ID, to give you roles on our Discord server (such as “Verified”); Discord learns only that you have an Uplance account (the visible role), and no email address is shared; we keep no Discord name, and the access token only in memory while linking; “Disconnect” or deleting your account removes the roles and the ID (Art. 6(1)(a)).</li>
      </ul>

      <h2>Sealed storage and who on our team sees what</h2>
      <p>
        Mail in your mailbox is sealed with your account's key on arrival; the key is protected by your password, which we never learn. In
        the web app your browser decrypts your mail; only a mail app (IMAP) has the server unlock your mailbox for that connection. The server
        always sees senders and recipients, date, size, folder, flags, threading IDs and whether there are attachments; outgoing mail to
        recipients without encryption is readable in the send queue until delivered, as is mail you scheduled.{" "}
        {info.davSealed
          ? "Settings and support requests are not sealed."
          : "Contacts, calendars, settings and support requests are not sealed."}
      </p>
      {info.davSealed && (
        <p>
          Contacts and calendars are sealed with your account's key too: without your password the server cannot read names, addresses,
          phone numbers, events or notes. It still sees the names of address books and calendars in their URLs (some apps use the display
          name there) and their colour and order; for each entry its file name in the URL, its ID (UID), its type (contact, event, task),
          its size and when it was created and changed; the number of entries, the storage used and, for 90 days, the names and times of
          deleted entries. An invitation has the same ID in every calendar: when several of our accounts have the same event, the server
          can tell. When an app uses CardDAV or CalDAV, the server unlocks contacts and calendars as for IMAP; the unlocked key stays in
          memory for up to two minutes after the last request. Accounts that have no key yet (until their first sign-in to the web app)
          stay unsealed.
        </p>
      )}
      <p>
        Our team has fixed roles. <b>Support</b> handles requests and sees account details (addresses, account number, status, storage,
        plan, whether two-factor sign-in is on, the activity log) and can reset your password or two-factor sign-in when you ask.{" "}
        <b>Moderation</b> fights spam and abuse: for held outgoing mail it sees traffic data only (the content only if the sender allows a
        review), the send queue without subjects,
        delivery logs and forwards that need review, and can suspend accounts. <b>Administration</b> runs the service. None of them can read
        sealed mail; changes the team makes to an account are recorded in the audit log.
      </p>
      <p>
        <b>Hide-my-email aliases:</b> we store the alias, your optional label (readable by our server, never shown to senders) and its mail
        count. The server must know which account an alias belongs to; our admin interface does not show that link, but the operator could
        technically make it. A deleted alias is never handed out again; we keep only the bare address for that.{" "}
        <b>Support requests</b> (with attachments) are readable by the support team and deleted 12 months after they are solved, after 30 days
        if they are spam, and at the latest 24 months after the last message.
      </p>

      <h2>Spam scanning</h2>
      <p>
        All incoming and outgoing mail is scanned automatically for spam and phishing (spam filters running on our own server; nothing is
        sent to third parties; there is no virus scanner at the moment). A learning spam filter keeps statistical features (as hashes) of the mail you mark as spam
        or not spam, per account. Suspicious mail may be flagged, moved to spam or rejected on receipt; we never delete mail silently.
        Detection relies mainly on traffic data (number and domains of recipients, volume, sender reputation; § 12(4) TDDDG). For incoming
        mail we look up the delivering server's IP address and the domains in a message on block lists (e.g. Spamhaus, SpamCop, SURBL,
        URIBL); your own data is not sent.
      </p>
      <p>
        If our automated check holds an outgoing message, our team sees traffic data only (sender, number and domains of recipients, size,
        time, check result). It sees the content (subject, recipients, at most 1,000 characters of text, attachment names) only if you allow
        a review; every access is logged. You may also withdraw the message. Repeated holds or rejections block sending. You get a statement
        of reasons for every such decision; these notices are kept 400 days. A human reviews a block on your appeal (Art. 6(1)(b) and (f)
        GDPR, § 12(4) TDDDG).
      </p>
      <p>
        <b>Bulk mail of approved accounts:</b> accounts we approved for sending mail in large numbers (see the terms of use) send such
        mail over their own server addresses. Each such mail gets a personal unsubscribe link; it holds an encrypted internal account ID
        and a checksum, not the recipient address. After an unsubscribe, or when an address is permanently undeliverable, we keep, per sending
        account, only a hash of the address made with a secret key (pseudonymised), so that account does not mail it again (Art. 6(1)(c)
        and (f) GDPR). Unsubscribes are kept until the sending account is deleted; entries for undeliverable addresses are deleted after
        12 months. Per server address we count the recipients sent to per day, without addresses.
      </p>

      <h2>Cloudflare</h2>
      <p>
        The sign-up page and the booking form of booking pages – and only these – use Cloudflare Turnstile (Cloudflare, Inc., USA) to stop
        bots. Turnstile does not run in our web app but in an embedded frame served from a separate address (subdomain) of ours; only there
        is Cloudflare's script loaded. Cloudflare processes your IP address and browser data when the check loads. Our server passes only the check's result to Cloudflare, not your IP address. Data
        may be transferred to the USA; Cloudflare is certified under the EU-U.S. Data Privacy Framework (Art. 45 GDPR). Our DNS is hosted at
        Cloudflare. Web traffic and mail do not go through Cloudflare; no mail content or account data is sent to Cloudflare.
      </p>

      <h2>Paid plans: payments through Stripe</h2>
      <p>
        Payments for Business and Business Pro are handled by Stripe Payments Europe, Ltd., 1 Grand Canal Street Lower, Grand Canal Dock,
        Dublin, D02 H210, Ireland. You enter payment details only into Stripe's fields on our separate payment page pay.uplance.email, which
        loads Stripe.js; Stripe may collect device and usage data there and set cookies or use local storage to prevent fraud (strictly
        necessary for the payment you asked for, § 25(2) no. 2 TDDDG). Stripe.js is never loaded in {BRAND} itself, and card or bank details
        never reach our servers. Stripe processes your invoice e-mail address, name or company, billing address, VAT id, payment details and
        payment history; if you choose Apple Pay, Google Pay, Link, PayPal, Klarna or Amazon Pay on the payment page, that provider also
        receives the payment and device data it needs for the payment, under its own privacy terms; for a SEPA direct debit Stripe
        processes your IBAN and the mandate. Billing details you edit in "Plan & billing" go straight to Stripe and are not stored by us. We send Stripe only the
        plan and a random checkout id (not your account number, recovery address, display name or mailbox content) and store Stripe's
        customer and subscription ids, plan, price, status and term, and records of chargebacks, refunds and fraud warnings. We also store
        which version of the "start now" request you confirmed at purchase and when, and withdrawal and cancellation declarations for three
        years as evidence; the contract confirmation goes to your Uplance mailbox. Legal bases: Art. 6(1)(b), (c) and (f) GDPR. Stripe may
        transfer data to Stripe, Inc. in the US (EU-U.S. Data Privacy Framework, Art. 45 GDPR; standard contractual clauses in addition)
        and is a controller itself for its own purposes:{" "}
        <a href="https://stripe.com/privacy" target="_blank" rel="noreferrer">Stripe's privacy policy</a>. Subscription data is kept while
        your account exists; deleting the account cancels running subscriptions; chargeback and refund records are kept unlinked for up to
        2 years, invoices for the statutory period. For a voluntary support payment we send Stripe the amount and a random id (for a paid
        plan Stripe links it to your existing Stripe customer), and store the amount, the date and the account it came from – until you
        delete the account, then without it, for at most 2 years in total – plus, as for other payments, an audit log entry with the
        address and amount (12 months); Stripe processes the payment as described above.
      </p>

      <h2>Reports of illegal content</h2>
      <p>
        If you report content through "Report illegal content" or by e-mail, we use your explanation, the location (e.g. sender address,
        time, Message-ID) and, if given, your name and e-mail address only to review the report, confirm receipt, tell you our decision and
        meet legal duties (Art. 6(1)(c) GDPR with Art. 16 of Regulation (EU) 2022/2065; Art. 6(1)(f)). Reports are deleted like support
        requests.
      </p>

      <h2>Job applications</h2>
      <p>
        If you apply through our jobs page (/jobs), we store your name, e-mail address, the links you give, your message, the position and
        the time, plus the review status and internal notes of our team, to decide on your application and answer you (Art. 6(1)(b) GDPR,
        Section 26 BDSG). You upload no file, and we do not store your IP address. Applications are not sealed and are readable only by
        the administration. We delete an application 6 months after a rejection and any application at the latest 12 months after its
        last change. After you apply, we send an automatic confirmation of receipt to the e-mail address you gave.
      </p>

      <h2>Referral program ("Invite friends")</h2>
      <p>
        If you sign up through another user's invite link, we store which account invited you and the state of the referral, so we can
        credit you both with extra storage (Art. 6(1)(b) GDPR). To prevent abuse we only check data we already hold (Art. 6(1)(f) GDPR):
        your account's age and status; whether you signed in again at least a day after signing up or sent email after the first day
        (timestamps and daily counts only, never content); whether you signed up in a browser that was signed in to the inviting account;
        and whether your recovery address matches the inviting account's (compared ignoring case, "+…" tags and, for Gmail, dots). No IP
        addresses are stored for this. The inviting account only sees numbers, never who signed up. The invite code stays only in your
        browser's session storage until you sign up, without cookies or tracking. Refused and revoked referrals are deleted 90 days after
        the decision; otherwise the link between the two accounts is kept until one of the accounts is deleted.
      </p>

      <h2>Booking pages</h2>
      <p>
        <b>When you book an appointment.</b> Users of our service can publish booking pages (addresses under /book/). If you book an
        appointment there, we process the chosen time, your name, your e-mail address, your optional note and your time zone and language,
        to arrange the appointment between you and the host and to send you the related e-mails (Art. 6(1)(b) GDPR; towards the host who
        runs the page, Art. 6(1)(f) GDPR). Your name, e-mail address and note are encrypted with the host's key the moment they arrive; only
        the host can read them, we cannot. The host is responsible for how they use your details afterwards.
      </p>
      <p>
        <b>Confirmation by e-mail (double opt-in).</b> After you submit, we hold the time for you for 30 minutes and send you an e-mail with
        a confirm link. It contains only the time and fixed text, nothing the host or you entered. Only when you confirm is the appointment
        booked and the host notified; you then get a confirmation with a calendar file and a cancel link, where applicable a reminder 24
        hours before, and a message if the appointment is cancelled. If you do not confirm, we delete the request with all details after
        30 minutes.
      </p>
      <p>
        <b>Retention.</b> Besides the encrypted copy, we keep your e-mail address, time zone and language readable as long as we have to send
        you e-mails about this appointment: until the appointment is over, until a cancellation, or, for an unconfirmed request, until it
        expires after 30 minutes. In our mail server's queue the address stays until the respective e-mail is done: delivered, finally
        refused (at most 5 days if delivery fails) or, if the spam check holds it for review, released or rejected (at most 7 days). After
        that the queue and the delivery log (7 days) only show the address's domain; we also remove the address from error messages of the
        receiving server. The other booking data (time,
        page, status and the encrypted details) is deleted 90 days after the appointment. The host's notification stays encrypted in their
        mailbox until they delete it. Our encrypted backups may hold this data for up to six months longer.
      </p>
      <p>
        <b>Preventing abuse.</b> So that booking pages cannot be used to send unwanted e-mail, we use Cloudflare Turnstile (see "Cloudflare"),
        a form field people do not see, limits per network and per host held in memory only, and a limit per recipient address. For the
        latter we keep, for 48 hours per request, a hash of the address made with a secret key (HMAC), not the address itself (Art. 6(1)(f)
        GDPR). The "No more booking mail" link in each of these e-mails stops further e-mail from booking pages to your address; for that we
        keep only this hash, permanently; the same link undoes it later. The e-mails are spam-checked like the host's own mail. The
        confirmation, reminder and cancellation count towards the host's sending limits; the first e-mail with the confirm link does not,
        because your address is not confirmed yet.
        We do not store your IP address. On every booking page you can report the page by e-mail to our abuse address.
      </p>
      <p>
        <b>If you run a booking page.</b> Your page's title, description, location and availability are public or shown to people who book,
        so they are not sealed; when you save the page, we check title, description and location for spam and phishing like e-mail. Your
        calendars stay sealed. If you switch on the calendar check for a page, your browser sends us only the start and end of busy times in
        the chosen calendars – no titles or other content, limited to the page's bookable hours within the bookable period (Art. 6(1)(b)
        GDPR). We then know when you are busy at those times. The data is replaced with each upload, deleted when you switch the check off,
        and removed a day after it ends.
      </p>

      <h2>Backups, cookies and local storage, no tracking</h2>
      <p>
        We back up the database and all mail daily; backups are encrypted before they leave the server and are stored at {HOSTER.en}.
        Daily copies are kept 7 days, weekly ones 4 weeks and monthly ones 6 months; deleted data may remain in them until then. Copies from
        before November 2026 may still contain IP addresses from older logs; they expire with this cycle.
        {info.davSealed
          ? " Likewise, copies made before contacts and calendars were sealed may still hold them readable; they are deleted after six months at the latest."
          : null}{" "}
        No analytics, no tracking, no ads, and no third-party scripts except Cloudflare Turnstile when you sign up or book an appointment and Stripe.js on the
        payment page. On your device we store only what the service you use strictly needs (§ 25(2) no. 2 TDDDG), so there is no cookie
        banner: there is nothing to consent to.
      </p>
      <ul>
        <li><b>Session cookie</b> (<code>__Host-um_session</code>, first-party, HttpOnly): keeps you signed in; set at sign-in, removed at sign-out or after 30 days without activity. One more for each further account in the same browser (<code>__Host-um_session_1</code> to <code>_4</code>), plus session storage <code>uplance.account</code>, <code>uplance.account.prev</code> and local storage <code>uplance.account.last</code>: which account this tab shows, which one you added an account from, and which one a tab showed last (only numbers from 0 to 4); for "Open in a new tab" briefly a one-time number (<code>uplance.account.open</code>, one minute at most). With push notifications, Cache Storage <code>uplance-push</code> holds the tag of the account this browser's notifications belong to (no name, no address), deleted when you turn them off.</li>
        <li><b>Language and display</b> (local storage <code>uplance-lang</code>, <code>uplance-effects</code>, calendar view <code>calendar.view</code>, hidden calendars <code>calendar.hidden</code>): your chosen settings, stored only once you choose them.</li>
        <li><b>Decryption in the browser</b> (local storage <code>uplance.v2.*</code>, session storage <code>uplance.k.*</code>): the sign-in scheme of your account and a random key that keeps your unlocked mailbox open across a reload; session storage ends with the tab or when you lock.</li>
        <li><b>This tab only</b> (session storage <code>uplance-chunk-reload</code>, <code>uplance.accountNumberLater</code>, <code>uplance.recoveryKeyLater</code>): when the page last reloaded itself after an update (prevents loops) and that you chose "Later" on a reminder; ends with the tab. Likewise <code>uplance.termsNoticeHidden</code>: that you closed the notice about changed terms for this tab.</li>
        <li><b>Service worker</b> (<code>/sw.js</code>) and local storage <code>uplance.push.bound</code>: only if you turn on push notifications; the flag records that this browser's subscription is bound to your session. Both are removed when you turn them off or sign out.</li>
        <li><b>Invitations</b> (session storage <code>um_referral_code</code>; local storage <code>um_own_referral_codes</code>): the invite code of an opened invite link until you sign up in this tab; and the own invite codes of accounts that opened the "Invite friends" page on this device (at most five), so you do not invite yourself by accident.</li>
        <li><b>Administrators only</b> (local storage <code>uplance.homePreview</code>): the unsaved homepage draft for the preview; no longer used after one hour.</li>
        <li><b>Payment page</b>: Stripe's cookies and local storage for fraud prevention, only when you start a payment there.</li>
        <li><b>Sign-up and booking</b>: Cloudflare Turnstile reads browser features to detect automated sign-ups and bookings; it loads only once you start signing up or filling in the booking form.</li>
      </ul>

      <h2>Recipients, retention, deletion</h2>
      <p>
        Mail you send goes to the recipients' servers. Otherwise only our hosting provider {HOSTER.en} (as processor, also for the encrypted
        backups), Cloudflare and Stripe (as described), block-list services (as described) and, for notifications, your browser's push
        service receive data, and authorities where the law requires it (Art. 6(1)(c)) – we cannot hand over IP addresses because we do not
        store them. Deleting your account removes your mailbox, mail, contacts, calendars, settings, sessions and app passwords and cancels
        paid plans; logs expire after 7 days / 90 days / 12 months (the audit log also after deletion), bookings as described under
        "Booking pages", decision notices after 400 days,
        withdrawal and cancellation declarations after three years, backups with their rotation. We keep the version of the terms you
        accepted, and when, for the life of the account.
      </p>

      <h2>Your rights</h2>
      <p>
        Access, rectification, erasure, restriction, data portability (your mail, contacts and calendars are available via IMAP, CardDAV and
        CalDAV), objection to processing based on legitimate interests (Art. 15–21 GDPR), and the right to complain to a supervisory
        authority (Art. 77) – for the email service the BfDI, otherwise e.g. <Authority info={info} lang="en" />.
      </p>
    </>
  );
}

// The move guide (/umzug, /move). The steps describe what the app really
// offers: no built-in import from Gmail or Outlook (internal/importer is the
// operator's Poste.io migration, run on the server), so mail moves over IMAP
// with a mail app and an app password (docs/E2EE.md "App passwords"; IMAP
// APPEND seals each message like new mail). Contacts and calendars import
// as .vcf and .ics (features/contacts, features/calendar). The steps at
// Gmail and Outlook follow Google's and Microsoft's help pages:
// support.google.com/mail/answer/10957, support.microsoft.com (automatic
// forwarding in Outlook); Thunderbird signs in to both with OAuth
// (support.mozilla.org/kb/tb-oauth).

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "move.kicker": "Move",
  "move.title": "Move from Gmail, Outlook or any IMAP provider",
  "move.lead": "Set up in about ten minutes: copy your mail over IMAP, forward new mail from your old address, and bring your own domain if you have one. With a large mailbox the copying runs on for a while after that.",
  "move.howTitle": "How it works",
  "move.how1": "Uplance Mail has no one-click import from Gmail or Outlook. You move your mail with a mail app that connects to both accounts over IMAP. This guide uses Thunderbird, which is free; any mail app that holds two IMAP accounts and copies between them works the same way.",
  "move.how2": "Every message you copy in is sealed with your own key when it arrives, just like new mail.",
  "move.stepsTitle": "Step by step",

  "move.s1": "Create your Uplance Mail account",
  "move.s1p": "<link>Sign up for free</link>. Your account gets its key when you sign up; from then on every message is sealed with it when it arrives.",

  "move.s2": "Create an app password",
  "move.s2p1": "Mail apps do not sign in with your account password. In the web app open <link>Settings → Password & security</link> and create an app password, for example named “Thunderbird”, allowed for reading mail (IMAP) and, if you want to send from the app, sending mail (SMTP).",
  "move.s2p2": "If mail apps are turned off for your account, turn them on first under Settings → Encryption → “Allow mail apps”.",
  "move.s2p3": "The server names and ports are under <link>Settings → Connect your apps</link>.",

  "move.s3": "Add both accounts to Thunderbird",
  "move.s3p1": "Add your old account first. For Gmail and Outlook.com, Thunderbird opens the provider's own sign-in page. In Gmail, IMAP is always on.",
  "move.s3p2": "Then add your Uplance Mail address with the app password. If Thunderbird does not find the settings by itself, enter the ones from Connect your apps.",

  "move.s4": "Copy your folders",
  "move.s4p1": "Open a folder of your old account, select all messages (Ctrl+A, on a Mac Cmd+A), right-click and choose to copy them to your Uplance Mail account and the folder you want. Start with the inbox and sent mail. Thunderbird has to stay open until it is done.",
  "move.s4p2": "Check the size first: the free plan has {size} of storage. Messages larger than the server's size limit are not accepted.",
  "move.s4p3": "Some providers show the same message in several folders, such as a collected “All Mail” folder. Copy only the folders you need, or you get duplicates.",

  "move.s5": "Forward new mail from your old address",
  "move.s5p": "So that nothing gets lost while people still write to your old address, let your old provider forward new mail to Uplance Mail.",
  "move.s5gmail": "Gmail",
  "move.s5gmailText": "Settings (the gear) → See all settings → Forwarding and POP/IMAP → Add a forwarding address. Gmail sends a confirmation link to your new address: open it in Uplance Mail. Then choose “Forward a copy of incoming mail to” and save the changes.",
  "move.s5outlook": "Outlook.com and Outlook on the web",
  "move.s5outlookText": "Settings → Mail → Forwarding (on Outlook.com: Forwarding and IMAP) → Enable forwarding, enter your new address and save.",
  "move.s5other": "Other providers",
  "move.s5otherText": "Look for “Forwarding” in the settings of their webmail. Some ask your new address to confirm first.",

  "move.s6": "Bring your contacts and calendars",
  "move.s6p": "Export your contacts as a .vcf file and your calendars as .ics files at your old provider. In Uplance Mail import them under <contacts>Contacts → Import</contacts> (vCard files up to 20 MB) and <calendar>Calendar → Import</calendar>.",

  "move.s7": "Move your own domain, if you have one",
  "move.s7a": "Add the domain under <link>Domains → Add a domain</link> and prove that it is yours with one TXT record. That does not change where your mail goes yet.",
  "move.s7b": "Create the same addresses on it: mailboxes, or aliases that forward to an address you already have.",
  "move.s7c": "Then change the records at your DNS provider the way the app shows them: MX, SPF, DKIM and DMARC. Replace the existing MX and SPF records instead of adding a second one.",
  "move.s7d": "Until every server has picked up the new MX record, some mail may still reach your old provider. Keep the old account for a few days and copy over what still arrives there.",
  "move.s7more": "More on your own domain",

  "move.noteTitle": "Good to know",
  "move.note1": "While a mail app is connected, it unlocks your mailbox on the server; the web app unlocks it only in your browser. If you only needed IMAP for the move, you can turn mail apps off again under Settings → Encryption. That deletes your app passwords.",
  "move.note2": "Uplance Mail does not fetch mail from other accounts by itself. Forwarding at the old provider takes care of new mail.",
  "move.note3": "Mail apps work over IMAP, SMTP, CardDAV and CalDAV. Uplance Mail has no POP3.",
} as const;

const de: Translation<typeof en> = {
  "move.kicker": "Umzug",
  "move.title": "Umzug von Gmail, Outlook oder jedem IMAP-Anbieter",
  "move.lead": "In etwa zehn Minuten eingerichtet: Mails per IMAP kopieren, neue Mails von deiner alten Adresse weiterleiten und deine eigene Domain mitnehmen, falls du eine hast. Bei großen Postfächern läuft das Kopieren danach noch eine Weile weiter.",
  "move.howTitle": "So funktioniert es",
  "move.how1": "Uplance Mail hat keinen Import auf Knopfdruck aus Gmail oder Outlook. Du ziehst deine Mails mit einer Mail-App um, die sich per IMAP mit beiden Konten verbindet. Diese Anleitung nutzt das kostenlose Thunderbird; jede Mail-App, die zwei IMAP-Konten verwaltet und zwischen ihnen kopieren kann, geht genauso.",
  "move.how2": "Jede Nachricht, die du hineinkopierst, wird beim Eingang mit deinem eigenen Schlüssel versiegelt, genau wie neue Mails.",
  "move.stepsTitle": "Schritt für Schritt",

  "move.s1": "Uplance-Mail-Konto anlegen",
  "move.s1p": "<link>Registrier dich kostenlos</link>. Dein Konto bekommt seinen Schlüssel bei der Registrierung; ab dann wird jede Nachricht beim Eingang damit versiegelt.",

  "move.s2": "App-Passwort erstellen",
  "move.s2p1": "Mail-Apps melden sich nicht mit deinem Kontopasswort an. Öffne in der Web-App <link>Einstellungen → Passwort & Sicherheit</link> und erstell ein App-Passwort, zum Beispiel mit dem Namen „Thunderbird“, erlaubt für „Mails lesen (IMAP)“ und, wenn du aus der App senden willst, für das Senden (SMTP).",
  "move.s2p2": "Sind Mail-Apps für dein Konto ausgeschaltet, schalte sie vorher unter Einstellungen → Verschlüsselung → „Mail-Apps erlauben“ ein.",
  "move.s2p3": "Servernamen und Ports findest du unter <link>Einstellungen → Apps verbinden</link>.",

  "move.s3": "Beide Konten in Thunderbird einrichten",
  "move.s3p1": "Richte zuerst dein altes Konto ein. Bei Gmail und Outlook.com öffnet Thunderbird dafür die Anmeldeseite des Anbieters. In Gmail ist IMAP immer eingeschaltet.",
  "move.s3p2": "Füg danach deine Uplance-Mail-Adresse mit dem App-Passwort hinzu. Findet Thunderbird die Einstellungen nicht von selbst, trag die Werte aus „Apps verbinden“ ein.",

  "move.s4": "Ordner kopieren",
  "move.s4p1": "Öffne einen Ordner deines alten Kontos, markier alle Nachrichten (Strg+A, auf dem Mac Cmd+A), klick mit der rechten Maustaste und kopier sie in dein Uplance-Mail-Konto und den gewünschten Ordner. Fang mit Posteingang und gesendeten Mails an. Thunderbird muss geöffnet bleiben, bis alles kopiert ist.",
  "move.s4p2": "Prüf vorher die Größe: Der kostenlose Plan hat {size} Speicher. Nachrichten über der Größengrenze des Servers werden nicht angenommen.",
  "move.s4p3": "Manche Anbieter zeigen dieselbe Nachricht in mehreren Ordnern, etwa in einem Sammelordner wie „Alle Nachrichten“. Kopier nur die Ordner, die du brauchst, sonst hast du Duplikate.",

  "move.s5": "Neue Mails von der alten Adresse weiterleiten",
  "move.s5p": "Damit nichts verloren geht, solange dir Leute noch an die alte Adresse schreiben, lass deinen alten Anbieter neue Mails an Uplance Mail weiterleiten.",
  "move.s5gmail": "Gmail",
  "move.s5gmailText": "Einstellungen (Zahnrad) → Alle Einstellungen aufrufen → Weiterleitung & POP/IMAP → Weiterleitungsadresse hinzufügen. Gmail schickt einen Bestätigungslink an deine neue Adresse: Öffne ihn in Uplance Mail. Wähl danach „Eingehende E-Mails weiterleiten an“ und klick auf „Änderungen speichern“.",
  "move.s5outlook": "Outlook.com und Outlook im Web",
  "move.s5outlookText": "Einstellungen → E-Mail → Weiterleitung (bei Outlook.com: Weiterleitung und IMAP) → Weiterleitung aktivieren, neue Adresse eintragen und speichern.",
  "move.s5other": "Andere Anbieter",
  "move.s5otherText": "Such in den Einstellungen ihres Webmailers nach „Weiterleitung“. Manche lassen die neue Adresse die Weiterleitung erst bestätigen.",

  "move.s6": "Kontakte und Kalender mitnehmen",
  "move.s6p": "Exportier deine Kontakte als .vcf-Datei und deine Kalender als .ics-Dateien bei deinem alten Anbieter. In Uplance Mail importierst du sie unter <contacts>Kontakte → Importieren</contacts> (vCard-Dateien bis 20 MB) und <calendar>Kalender → Importieren</calendar>.",

  "move.s7": "Eigene Domain umziehen, falls du eine hast",
  "move.s7a": "Füg die Domain unter <link>Domains → Domain hinzufügen</link> hinzu und weis mit einem TXT-Eintrag nach, dass sie dir gehört. Daran, wohin deine Mails gehen, ändert das noch nichts.",
  "move.s7b": "Leg darauf dieselben Adressen an: Postfächer oder Aliasse, die an eine Adresse weiterleiten, die du schon hast.",
  "move.s7c": "Ändere dann die Einträge bei deinem DNS-Anbieter so, wie die App sie dir zeigt: MX, SPF, DKIM und DMARC. Ersetze vorhandene MX- und SPF-Einträge, statt einen zweiten anzulegen.",
  "move.s7d": "Bis alle Server den neuen MX-Eintrag kennen, landen einzelne Mails eventuell noch beim alten Anbieter. Behalte das alte Konto ein paar Tage und kopier rüber, was dort noch ankommt.",
  "move.s7more": "Mehr zur eigenen Domain",

  "move.noteTitle": "Gut zu wissen",
  "move.note1": "Solange eine Mail-App verbunden ist, entsperrt sie dein Postfach auf dem Server; die Web-App entsperrt es nur in deinem Browser. Brauchtest du IMAP nur für den Umzug, kannst du Mail-Apps unter Einstellungen → Verschlüsselung wieder ausschalten. Dabei werden deine App-Passwörter gelöscht.",
  "move.note2": "Uplance Mail holt keine Mails von anderen Konten ab. Um neue Mails kümmert sich die Weiterleitung beim alten Anbieter.",
  "move.note3": "Mail-Apps verbinden sich über IMAP, SMTP, CardDAV und CalDAV. POP3 gibt es bei Uplance Mail nicht.",
};

export const { useT } = defineMessages(en, de);

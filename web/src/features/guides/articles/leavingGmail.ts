// Leaving Gmail (/ratgeber/wechsel-von-gmail, /guides/leaving-gmail). The
// steps match the move guide (i18nMove.ts): no built-in import, mail moves
// over IMAP with a mail app and an app password, forwarding is set up at
// Gmail, contacts and calendars import as .vcf and .ics. Google's side
// follows its help pages (sources below); Gmail and Workspace facts match
// the comparison (i18n.ts gmail.*), as of December 2026.
import type { ArticleModule } from "./types";

const SOURCES = [
  "https://support.google.com/accounts/answer/3024190",
  "https://support.google.com/mail/answer/10957",
  "https://support.google.com/contacts/answer/7199294",
  "https://support.google.com/calendar/answer/37111",
  "https://support.google.com/googleone/answer/9312312",
  "https://workspace.google.com/intl/de/pricing.html",
];

export const article: ArticleModule = {
  en: {
    title: "Leaving Gmail: a step-by-step move",
    lead: "Gmail is convenient, but your mail lives on a Google address that you cannot take with you. This guide shows how to move to Uplance Mail without losing a single message: back up first, copy your mail, forward what still arrives, bring contacts and calendars, and switch your address at your own pace.",
    sources: SOURCES,
    sections: [
      {
        id: "before",
        title: "Before you start",
        blocks: [
          { p: "A move from Gmail has three parts: your existing mail, the mail that keeps arriving at the old address, and everything that uses your Gmail address as a login. The first two take an afternoon. The third happens over a few weeks, as you go." },
          { ul: [
            "**You keep your Google account.** Leaving Gmail does not mean deleting your Google account. Android, YouTube or Google Drive keep working; you just stop using the mailbox.",
            "**Check how much mail you have.** Google shows the storage you use, shared between Gmail, Drive and Photos, on its storage page. The free plan of Uplance Mail has {freeSize}; [paid plans](pricing) have {bizSize} or {proSize}.",
            "**Decide on your new address.** A free address on @uplance.email works right away. If you want an address you never have to change again, now is the best moment for your own domain; see [encrypted email with your own domain](encDomain).",
          ] },
          { note: "Uplance Mail has no one-click import from Gmail. You move your mail with a mail app that connects to both accounts over IMAP. It takes a few more clicks, but nothing passes through a third party, and every message is sealed with your own key when it arrives." },
        ],
      },
      {
        id: "backup",
        title: "Step 1: Make a backup with Google Takeout",
        blocks: [
          { p: "Before you move anything, keep a copy of your own. At takeout.google.com, deselect everything, then select Mail, Contacts and Calendar. Google prepares an archive and sends you a download link; with a large mailbox this can take hours or days." },
          { p: "The archive holds your mail as an MBOX file, your contacts as vCard and your calendars as iCalendar files. Keep it somewhere safe and offline. It is your safety net if anything goes wrong during the move, and you can open it later with a mail app such as Thunderbird." },
        ],
      },
      {
        id: "copy",
        title: "Step 2: Copy your mail over IMAP",
        blocks: [
          { steps: [
            { title: "Create your Uplance Mail account", body: ["[Sign up for free](/signup) with an account number; no personal data and no payment details. Your account gets its OpenPGP key at sign-up."] },
            { title: "Create an app password", body: ["Mail apps do not sign in with your account password. In the web app, open Settings → Password & security and create an app password for reading mail (IMAP) and, if you want to send from the app, sending mail (SMTP). If mail apps are turned off for your account, turn them on first under Settings → Encryption."] },
            { title: "Add both accounts to Thunderbird", body: ["Thunderbird is free and runs on Windows, macOS and Linux. Add your Gmail account first: Thunderbird opens Google's own sign-in page, so you never type your Google password into a third-party form. IMAP is always on in Gmail. Then add your Uplance Mail address with the app password."] },
            { title: "Copy folder by folder", body: ["Open a Gmail folder, select all messages (Ctrl+A, on a Mac Cmd+A), right-click and copy them to the matching folder of your Uplance Mail account. Start with the inbox and Sent Mail. Keep Thunderbird open until it is done; large mailboxes take a while."] },
          ] },
          { h3: "Labels, All Mail and duplicates" },
          { p: "Gmail has labels instead of folders. Over IMAP, every label appears as a folder, and a message with three labels appears in three folders. The folder “All Mail” holds every message once more. So do not copy everything: copy the inbox, Sent Mail and the labels you really use, and skip All Mail, Important and Starred. Spam and Bin can usually stay behind." },
          { p: "The [move guide](move) shows the same steps for Outlook and other providers, with the server settings." },
        ],
      },
      {
        id: "forward",
        title: "Step 3: Forward new mail",
        blocks: [
          { p: "People will keep writing to your Gmail address for a while. Let Gmail forward it, so nothing gets lost:" },
          { ol: [
            "In Gmail, open Settings (the gear) → See all settings → Forwarding and POP/IMAP.",
            "Choose Add a forwarding address and enter your new address.",
            "Gmail sends a confirmation to the new address. Open it in Uplance Mail and confirm.",
            "Back in Gmail, choose “Forward a copy of incoming mail to”, pick what Gmail should do with its copy, and save the changes.",
          ] },
          { p: "Keep the copy in Gmail at first. Once you are sure everything arrives, you can let Gmail archive or delete its copy. Uplance Mail does not fetch mail from other accounts by itself, so forwarding is the way new mail reaches you." },
        ],
      },
      {
        id: "contacts",
        title: "Step 4: Bring contacts and calendars",
        blocks: [
          { ul: [
            "**Contacts:** in Google Contacts, select the contacts (or all), choose Export and pick vCard. In Uplance Mail, open Contacts → Import and choose the .vcf file (up to 20 MB).",
            "**Calendars:** in Google Calendar, open Settings → Import & export → Export. Google downloads a ZIP with one .ics file per calendar. Unpack it and import each file under Calendar → Import in Uplance Mail.",
            "**On your phone:** contacts and calendars sync over CardDAV and CalDAV. The server settings are in the web app under Settings → Connect your apps.",
          ] },
        ],
      },
      {
        id: "switch",
        title: "Step 5: Switch your address, one service at a time",
        blocks: [
          { p: "This is the part that takes longest, and it does not have to happen in one day. Forwarding keeps you reachable while you work through the list." },
          { ul: [
            "**Start with what matters most:** your bank, insurance, tax office, phone contract, doctors, employer.",
            "**Then logins:** online shops, social networks, streaming. A password manager shows you which accounts use your Gmail address.",
            "**Tell people:** a short message to friends and family, and a new signature. A Gmail auto-reply that names your new address helps those you forget.",
            "**Watch what is still forwarded:** every few weeks, look at which senders still write to the old address and change it there too.",
          ] },
        ],
      },
      {
        id: "compare",
        title: "What changes compared with Gmail",
        blocks: [
          {
            table: {
              head: ["", "Gmail (free)", "Uplance Mail"],
              rows: [
                ["Price", "0 €", "0 € on the free plan; paid plans per account, not per user"],
                ["Storage", "15 GB, shared with Google Drive and Google Photos", "{freeSize} on the free plan, for mail alone"],
                ["Own domain", "Only with Google Workspace, from €6.80 per user a month plus tax (Business Starter)", "Free on every plan, {freeDomains} on the free plan"],
                ["Stored mail", "Encrypted at rest, with Google's keys", "Sealed with your own OpenPGP key when it arrives (zero-access)"],
                ["Ads", "Shown in free Gmail", "None, no tracking, no data sale"],
                ["Mail apps", "IMAP, POP3", "IMAP, SMTP, CardDAV, CalDAV (no POP3)"],
              ],
            },
          },
          { p: "Gmail does a lot well: generous free storage and tight integration with Docs and Drive. If you live in those tools, the full [comparison with Gmail](/compare/gmail) helps you weigh it up honestly." },
        ],
      },
    ],
    faq: [
      { q: "Will I lose any mail?", a: "No, if you copy the folders you need and keep forwarding on for a while. The Takeout backup from step 1 is your safety net on top." },
      { q: "Can I keep my Gmail address?", a: "You keep it as long as you keep your Google account. With forwarding on, mail to it reaches you on Uplance Mail. You cannot move the @gmail.com address itself to another provider; that is what your own domain is for." },
      { q: "Can I import the Takeout MBOX file directly?", a: "Uplance Mail has no MBOX import. Copying over IMAP, as in step 2, is the simplest way. If you only have the MBOX file, you can open it in Thunderbird and copy the messages from there to your Uplance Mail account." },
      { q: "How long does the copying take?", a: "It depends on the size of your mailbox and your connection: a few minutes for a small one, several hours for many gigabytes. Thunderbird has to stay open until it is done." },
      { q: "Should I delete my Gmail account afterwards?", a: "Not right away. Keep forwarding on for a few months, until hardly anyone still writes to the old address. Many people keep the Google account for Android or YouTube and simply stop using the mailbox." },
    ],
  },
  de: {
    title: "Weg von Gmail: Umzug Schritt für Schritt",
    lead: "Gmail ist bequem, aber deine Mails liegen auf einer Google-Adresse, die du nicht mitnehmen kannst. Dieser Ratgeber zeigt, wie du zu Uplance Mail wechselst, ohne eine einzige Nachricht zu verlieren: erst sichern, dann Mails kopieren, Nachzügler weiterleiten, Kontakte und Kalender mitnehmen und deine Adresse in deinem eigenen Tempo umstellen.",
    sources: SOURCES,
    sections: [
      {
        id: "vorher",
        title: "Bevor du anfängst",
        blocks: [
          { p: "Ein Umzug von Gmail hat drei Teile: deine vorhandenen Mails, die Mails, die weiter an die alte Adresse kommen, und alles, was deine Gmail-Adresse als Login nutzt. Die ersten beiden schaffst du an einem Nachmittag. Der dritte zieht sich über ein paar Wochen, ganz nebenbei." },
          { ul: [
            "**Dein Google-Konto bleibt.** Gmail zu verlassen heißt nicht, dein Google-Konto zu löschen. Android, YouTube oder Google Drive funktionieren weiter; du nutzt nur das Postfach nicht mehr.",
            "**Prüf, wie viele Mails du hast.** Google zeigt den belegten Speicher, geteilt zwischen Gmail, Drive und Fotos, auf seiner Speicherseite. Der kostenlose Plan von Uplance Mail hat {freeSize}; [Bezahlpläne](pricing) haben {bizSize} oder {proSize}.",
            "**Leg deine neue Adresse fest.** Eine kostenlose Adresse auf @uplance.email geht sofort. Willst du eine Adresse, die du nie wieder ändern musst, ist jetzt der beste Moment für eine eigene Domain; siehe [verschlüsselte Mail mit eigener Domain](encDomain).",
          ] },
          { note: "Uplance Mail hat keinen Ein-Klick-Import von Gmail. Du ziehst deine Mails mit einem Mailprogramm um, das sich per IMAP mit beiden Konten verbindet. Das sind ein paar Klicks mehr, dafür läuft nichts über Dritte, und jede Nachricht wird beim Eingang mit deinem eigenen Schlüssel versiegelt." },
        ],
      },
      {
        id: "sicherung",
        title: "Schritt 1: Eine Sicherung mit Google Takeout",
        blocks: [
          { p: "Bevor du etwas verschiebst, behalte eine eigene Kopie. Wähl auf takeout.google.com zuerst alles ab und dann Mail, Kontakte und Kalender aus. Google stellt ein Archiv zusammen und schickt dir einen Download-Link; bei einem großen Postfach kann das Stunden oder Tage dauern." },
          { p: "Im Archiv liegen deine Mails als MBOX-Datei, deine Kontakte als vCard und deine Kalender als iCalendar-Dateien. Bewahr es sicher und offline auf. Es ist dein Sicherheitsnetz, falls beim Umzug etwas schiefgeht, und du kannst es später mit einem Mailprogramm wie Thunderbird öffnen." },
        ],
      },
      {
        id: "kopieren",
        title: "Schritt 2: Mails per IMAP kopieren",
        blocks: [
          { steps: [
            { title: "Konto bei Uplance Mail anlegen", body: ["[Registrier dich kostenlos](/signup) mit einer Kontonummer; ohne persönliche Daten und ohne Zahlungsdaten. Dein Konto bekommt bei der Registrierung seinen OpenPGP-Schlüssel."] },
            { title: "App-Passwort erstellen", body: ["Mailprogramme melden sich nicht mit deinem Kontopasswort an. Öffne in der Web-App Einstellungen → Passwort & Sicherheit und erstelle ein App-Passwort zum Lesen von Mails (IMAP) und, wenn du aus dem Programm senden willst, zum Senden (SMTP). Sind Mail-Apps für dein Konto abgeschaltet, schalte sie zuerst unter Einstellungen → Verschlüsselung ein."] },
            { title: "Beide Konten in Thunderbird einrichten", body: ["Thunderbird ist kostenlos und läuft unter Windows, macOS und Linux. Richte zuerst dein Gmail-Konto ein: Thunderbird öffnet Googles eigene Anmeldeseite, du tippst dein Google-Passwort also nie in ein fremdes Formular. IMAP ist in Gmail immer eingeschaltet. Dann richte deine Adresse bei Uplance Mail mit dem App-Passwort ein."] },
            { title: "Ordner für Ordner kopieren", body: ["Öffne einen Gmail-Ordner, markiere alle Nachrichten (Strg+A, am Mac Cmd+A), klick mit rechts und kopier sie in den passenden Ordner deines Kontos bei Uplance Mail. Fang mit dem Posteingang und den gesendeten Mails an. Lass Thunderbird offen, bis alles kopiert ist; große Postfächer brauchen eine Weile."] },
          ] },
          { h3: "Labels, Alle Nachrichten und Doppelte" },
          { p: "Gmail hat Labels statt Ordnern. Per IMAP erscheint jedes Label als Ordner, und eine Nachricht mit drei Labels liegt in drei Ordnern. Der Ordner „Alle Nachrichten“ enthält jede Nachricht noch einmal. Kopier also nicht alles: den Posteingang, die gesendeten Mails und die Labels, die du wirklich nutzt, und lass Alle Nachrichten, Wichtig und Markiert weg. Spam und Papierkorb können meist bleiben, wo sie sind." },
          { p: "Der [Umzugs-Ratgeber](move) zeigt dieselben Schritte für Outlook und andere Anbieter, samt Servereinstellungen." },
        ],
      },
      {
        id: "weiterleiten",
        title: "Schritt 3: Neue Mails weiterleiten",
        blocks: [
          { p: "Eine Weile werden dir Leute noch an deine Gmail-Adresse schreiben. Lass Gmail diese Mails weiterleiten, damit nichts verloren geht:" },
          { ol: [
            "Öffne in Gmail die Einstellungen (das Zahnrad) → Alle Einstellungen aufrufen → Weiterleitung & POP/IMAP.",
            "Wähl Weiterleitungsadresse hinzufügen und gib deine neue Adresse ein.",
            "Gmail schickt eine Bestätigung an die neue Adresse. Öffne sie bei Uplance Mail und bestätige.",
            "Wähl zurück in Gmail „Eingehende E-Mails weiterleiten an“, leg fest, was Gmail mit seiner Kopie tun soll, und klick auf „Änderungen speichern“.",
          ] },
          { p: "Behalte die Kopie in Gmail anfangs. Bist du sicher, dass alles ankommt, kann Gmail seine Kopie archivieren oder löschen. Uplance Mail ruft Mails anderer Konten nicht selbst ab; neue Mails erreichen dich also über die Weiterleitung." },
        ],
      },
      {
        id: "kontakte",
        title: "Schritt 4: Kontakte und Kalender mitnehmen",
        blocks: [
          { ul: [
            "**Kontakte:** Markier in Google Kontakte die Kontakte (oder alle), wähl Exportieren und dann vCard. Öffne bei Uplance Mail Kontakte → Importieren und wähl die .vcf-Datei (bis 20 MB).",
            "**Kalender:** Öffne in Google Kalender Einstellungen → Importieren & Exportieren → Exportieren. Google lädt eine ZIP-Datei mit einer .ics-Datei pro Kalender herunter. Entpack sie und importier jede Datei bei Uplance Mail unter Kalender → Importieren.",
            "**Auf dem Handy:** Kontakte und Kalender synchronisieren über CardDAV und CalDAV. Die Servereinstellungen stehen in der Web-App unter Einstellungen → Apps verbinden.",
          ] },
        ],
      },
      {
        id: "umstellen",
        title: "Schritt 5: Adresse umstellen, ein Dienst nach dem anderen",
        blocks: [
          { p: "Dieser Teil dauert am längsten, und er muss nicht an einem Tag passieren. Die Weiterleitung hält dich erreichbar, während du die Liste abarbeitest." },
          { ul: [
            "**Fang mit dem Wichtigsten an:** Bank, Versicherungen, Finanzamt, Handyvertrag, Ärzte, Arbeitgeber.",
            "**Dann die Logins:** Onlineshops, soziale Netzwerke, Streaming. Ein Passwortmanager zeigt dir, welche Konten deine Gmail-Adresse nutzen.",
            "**Sag Bescheid:** eine kurze Nachricht an Freunde und Familie und eine neue Signatur. Eine automatische Antwort in Gmail, die deine neue Adresse nennt, hilft bei denen, an die du nicht gedacht hast.",
            "**Schau, was noch weitergeleitet wird:** Sieh alle paar Wochen nach, welche Absender noch an die alte Adresse schreiben, und stell sie auch dort um.",
          ] },
        ],
      },
      {
        id: "vergleich",
        title: "Was sich im Vergleich zu Gmail ändert",
        blocks: [
          {
            table: {
              head: ["", "Gmail (kostenlos)", "Uplance Mail"],
              rows: [
                ["Preis", "0 €", "0 € im kostenlosen Plan; Bezahlpläne pro Konto, nicht pro Nutzer"],
                ["Speicher", "15 GB, geteilt mit Google Drive und Google Fotos", "{freeSize} im kostenlosen Plan, nur für Mails"],
                ["Eigene Domain", "Nur mit Google Workspace, ab 6,80 € pro Nutzer und Monat zzgl. MwSt. (Business Starter)", "Kostenlos in jedem Plan, {freeDomains} im kostenlosen Plan"],
                ["Gespeicherte Mails", "Verschlüsselt gespeichert, mit Googles Schlüsseln", "Beim Eingang mit deinem eigenen OpenPGP-Schlüssel versiegelt (Zero-Access)"],
                ["Werbung", "Im kostenlosen Gmail", "Keine, kein Tracking, kein Datenverkauf"],
                ["Mail-Apps", "IMAP, POP3", "IMAP, SMTP, CardDAV, CalDAV (kein POP3)"],
              ],
            },
          },
          { p: "Gmail kann vieles gut: großzügiger kostenloser Speicher und enge Verzahnung mit Docs und Drive. Arbeitest du viel mit diesen Werkzeugen, hilft dir der ausführliche [Vergleich mit Gmail](/vergleich/gmail), ehrlich abzuwägen." },
        ],
      },
    ],
    faq: [
      { q: "Verliere ich Mails?", a: "Nein, wenn du die Ordner kopierst, die du brauchst, und die Weiterleitung eine Weile eingeschaltet lässt. Die Takeout-Sicherung aus Schritt 1 ist dein zusätzliches Sicherheitsnetz." },
      { q: "Kann ich meine Gmail-Adresse behalten?", a: "Du behältst sie, solange du dein Google-Konto behältst. Mit eingeschalteter Weiterleitung erreichen dich Mails an sie bei Uplance Mail. Die @gmail.com-Adresse selbst kannst du nicht zu einem anderen Anbieter mitnehmen; dafür gibt es die eigene Domain." },
      { q: "Kann ich die MBOX-Datei aus Takeout direkt importieren?", a: "Uplance Mail hat keinen MBOX-Import. Am einfachsten ist das Kopieren per IMAP wie in Schritt 2. Hast du nur die MBOX-Datei, kannst du sie in Thunderbird öffnen und die Nachrichten von dort in dein Konto bei Uplance Mail kopieren." },
      { q: "Wie lange dauert das Kopieren?", a: "Das hängt von der Größe deines Postfachs und deiner Verbindung ab: ein paar Minuten bei einem kleinen, mehrere Stunden bei vielen Gigabyte. Thunderbird muss offen bleiben, bis alles kopiert ist." },
      { q: "Soll ich mein Gmail-Konto danach löschen?", a: "Nicht sofort. Lass die Weiterleitung ein paar Monate eingeschaltet, bis kaum noch jemand an die alte Adresse schreibt. Viele behalten das Google-Konto für Android oder YouTube und nutzen das Postfach einfach nicht mehr." },
    ],
  },
};

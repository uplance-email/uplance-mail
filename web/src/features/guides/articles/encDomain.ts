// Encrypted email with your own domain (/ratgeber/verschluesselte-mail-eigene-domain,
// /guides/encrypted-email-own-domain). Facts: docs/E2EE.md (threat model,
// stages A-D, Stage C key lookup, Autocrypt, password-protected mail,
// DANE), internal/domains/dnscheck.go (the records the app asks for: the
// verification TXT, MX priority 10, SPF "v=spf1 include:... -all", DKIM on
// <selector>._domainkey, DMARC p=quarantine, MTA-STS, TLS-RPT, autoconfig
// and autodiscover), docs/BILLING.md (custom domains free for everyone).
import type { ArticleModule } from "./types";

export const article: ArticleModule = {
  en: {
    title: "Encrypted email with your own domain",
    lead: "An address like you@yourname.com that you keep for life, and mail that your provider cannot read: the two go together well. This guide explains what encryption really covers in email, which DNS records your domain needs, and how to set it all up in an afternoon.",
    sections: [
      {
        id: "layers",
        title: "What “encrypted email” can mean",
        blocks: [
          { p: "Almost every provider calls its mail encrypted. That can mean three quite different things, and it helps to keep them apart before you choose a provider for your domain." },
          {
            table: {
              head: ["Layer", "What it protects", "At Uplance Mail"],
              rows: [
                ["In transit", "The connection between your device and the server, and between mail servers. Someone on the network cannot read along.", "TLS for web, IMAP and SMTP; between servers STARTTLS, secured with MTA-STS and DANE where the other side supports it."],
                ["At rest", "The stored mailbox. A copy of the database or a seized disk shows nothing readable.", "Every message is sealed with your own OpenPGP key when it arrives (zero-access storage). The key is locked by your password."],
                ["End to end", "The message itself, from the sender's device to the recipient's. Only the two of them can open it.", "OpenPGP between Uplance Mail users and with PGP users elsewhere; password-protected messages for everyone else."],
              ],
            },
          },
          { p: "The first layer is standard today, and every serious provider has it. The second is where providers differ most: many encrypt their disks, but hold the key themselves. With zero-access storage the key belongs to you. The web app unlocks your mailbox only in your browser; the server never sees your password." },
          { note: "**Honest limits.** Some data cannot be encrypted without breaking email: addresses, date, size and folder stay visible to the server, as with every provider that delivers normal mail. Mail from senders without encryption arrives in plain text and is sealed the moment it arrives. Mail apps that connect over IMAP unlock your mailbox on the server while they are connected; you can turn them off per account. The details are in our [whitepaper](/whitepaper)." },
        ],
      },
      {
        id: "why-domain",
        title: "Why your own domain makes sense",
        blocks: [
          { p: "An address on a provider's domain belongs to the provider. If you ever want to leave, everyone who writes to you has to learn a new address. With your own domain you only change where the mail is delivered; the address stays the same." },
          { ul: [
            "**You can move.** Your address is no longer tied to one company. Switching providers means changing a few DNS records.",
            "**It looks the way you want.** A family name, a small business, a club: one domain, an address for each person, and aliases such as info@ or invoices@.",
            "**Encryption does not suffer.** On Uplance Mail, mail to your domain is sealed with the mailbox's own key, exactly like mail to an @uplance.email address.",
            "**It costs nothing extra.** Custom domains are free on every plan, the free one included ({freeDomains}). You only pay your registrar for the domain itself.",
          ] },
          { p: "You keep the domain where it is. Uplance Mail does not need to become your registrar; it only needs a few entries in the domain's DNS." },
        ],
      },
      {
        id: "dns",
        title: "The DNS records, explained",
        blocks: [
          { p: "DNS records tell the rest of the internet where mail for your domain goes and how to recognise mail that really comes from you. The app shows each record with its exact value and a copy button, and checks them for you. Here is what they do, with `example.com` standing in for your domain:" },
          {
            table: {
              head: ["Record", "Name", "What it does"],
              rows: [
                ["Verification (TXT)", "`example.com`", "Proves that the domain is yours. You can remove it once the domain is verified."],
                ["MX", "`example.com`", "Sends mail for your domain to Uplance Mail (priority 10). Replace your old MX records, do not add a second set."],
                ["SPF (TXT)", "`example.com`", "Names the servers allowed to send as your domain: `v=spf1 include:… -all`. A domain may have only one SPF record; merge, do not duplicate."],
                ["DKIM (TXT)", "`<selector>._domainkey.example.com`", "Publishes the public key that signs your outgoing mail, so receivers can check it was not changed on the way."],
                ["DMARC (TXT)", "`_dmarc.example.com`", "Tells receivers what to do with mail that fails SPF and DKIM. The app suggests `p=quarantine` and a report address."],
                ["MTA-STS, TLS-RPT (optional)", "`_mta-sts`, `_smtp._tls`", "Ask other servers to deliver to you only over a verified, encrypted connection, and to report problems."],
                ["Autoconfig, autodiscover (optional)", "`autoconfig`, `autodiscover`", "Let Thunderbird and Outlook find the server settings by themselves."],
              ],
            },
          },
          { p: "SPF, DKIM and DMARC are not encryption. They are about trust: they prove that a message from `you@example.com` really comes from you. Since 2024 large mailbox providers such as Gmail and Yahoo expect them from bulk senders, and mail without them is far more likely to land in spam. With all three in place, your mail arrives where it should." },
          { p: "DNS changes can take a while to spread, from minutes to a few hours depending on the record's lifetime (TTL). The app checks again by itself every few minutes, so you can close it and come back later." },
        ],
      },
      {
        id: "setup",
        title: "Set it up step by step",
        blocks: [
          { steps: [
            { title: "Create a free account", body: ["[Sign up](/signup) with an account number; you need no personal data and no payment details. Your account gets its OpenPGP key when you sign up."] },
            { title: "Add your domain", body: ["In the app, open Domains → Add a domain and enter the name without www or http. Domains with accents work too."] },
            { title: "Prove that it is yours", body: ["Add the verification TXT record at your DNS provider, usually your registrar. Nothing about your mail changes yet, so this step is safe even while the domain is in use elsewhere."] },
            { title: "Create your addresses", body: ["Create mailboxes for yourself and others, aliases that forward to an existing address, or a catch-all. If you are moving, create the same addresses you have today before the next step."] },
            { title: "Switch MX, SPF, DKIM and DMARC", body: ["Copy the records from the app. Replace the existing MX and SPF records instead of adding new ones. Many DNS providers can also import the records as a zone file, which the app offers too.", "If the domain received mail elsewhere until now, keep the old account for a few days: some servers still deliver there until they pick up the new MX record. The [move guide](move) covers this in detail."] },
            { title: "Check and connect your apps", body: ["Once every required record shows as fine, send a test mail to an address at another provider and reply to it. Then connect your phone or desktop mail app with an app password, or simply use the web app."] },
          ] },
        ],
      },
      {
        id: "e2e",
        title: "End to end with the people you write to",
        blocks: [
          { p: "Zero-access storage protects your mailbox. End-to-end encryption goes further and protects a message on its whole way. How that works depends on the recipient:" },
          { ul: [
            "**Other Uplance Mail users:** the app finds their key by itself (unless they chose not to publish it) and encrypts the message in your browser. Mail on your own domain works the same way.",
            "**PGP users at other providers:** the app looks their key up in the Web Key Directory of their domain, or you import or pin a key. Your outgoing mail carries an Autocrypt header, so their mail app can learn your key too.",
            "**Everyone else:** send a password-protected message. The recipient gets a link, opens the message in the browser with the password you shared another way, and can reply once, encrypted. The message expires after at most 28 days.",
          ] },
          { p: "Encrypted messages are signed, so the recipient can see that the message comes from you and was not changed. The subject line travels inside the encrypted part." },
        ],
      },
      {
        id: "checklist",
        title: "Checklist",
        blocks: [
          { ul: [
            "You have access to your domain's DNS settings (registrar or DNS host).",
            "Old MX and SPF records are replaced, not duplicated.",
            "DKIM and DMARC show as fine in the app.",
            "The addresses you use today exist on Uplance Mail before you switch MX.",
            "A test mail to and from an outside address works.",
            "Your password is strong, and you have saved your recovery key: without your password or recovery key nobody, us included, can open your sealed mail.",
          ] },
          { p: "More on what you get on your domain, including the limits of each plan, is on the page about [free email with your own domain](ownDomain). How we compare with other providers on custom domains is in the [comparison](compare)." },
        ],
      },
    ],
    faq: [
      { q: "Does using my domain on Uplance Mail cost extra?", a: "No. Custom domains are free on every plan. The free plan includes {freeDomains} and {freeSize} of storage; [paid plans](pricing) add more domains, storage and team mailboxes." },
      { q: "Do I have to move my domain to a different registrar?", a: "No. The domain stays with your registrar. You only add or change DNS records there." },
      { q: "Is mail encrypted if the sender does not use encryption?", a: "It travels over TLS when the sending server supports it, and it is sealed with your key the moment it arrives. On the way it is protected by the sender's provider and TLS, not end to end." },
      { q: "Can I use my domain with Outlook, Apple Mail or Thunderbird?", a: "Yes. IMAP, SMTP, CardDAV and CalDAV work on every plan, with an app password. Uplance Mail has no POP3." },
      { q: "What happens to my mail during the switch?", a: "Until the new MX record has spread, some mail may still reach your old provider. Keep the old account a few days, forward it, and copy over what arrives there, as the [move guide](move) shows." },
    ],
  },
  de: {
    title: "Verschlüsselte Mail mit eigener Domain",
    lead: "Eine Adresse wie du@deinname.de, die du ein Leben lang behältst, und Mails, die dein Anbieter nicht lesen kann: Das passt gut zusammen. Dieser Ratgeber erklärt, was Verschlüsselung bei E-Mail wirklich abdeckt, welche DNS-Einträge deine Domain braucht und wie du alles an einem Nachmittag einrichtest.",
    sections: [
      {
        id: "ebenen",
        title: "Was „verschlüsselte Mail“ heißen kann",
        blocks: [
          { p: "Fast jeder Anbieter nennt seine Mails verschlüsselt. Gemeint sind damit drei recht verschiedene Dinge, und es hilft, sie auseinanderzuhalten, bevor du einen Anbieter für deine Domain wählst." },
          {
            table: {
              head: ["Ebene", "Was sie schützt", "Bei Uplance Mail"],
              rows: [
                ["Unterwegs", "Die Verbindung zwischen deinem Gerät und dem Server und zwischen Mailservern. Wer im Netz mithört, kann nicht mitlesen.", "TLS für Web, IMAP und SMTP; zwischen Servern STARTTLS, abgesichert mit MTA-STS und DANE, wo die Gegenseite es unterstützt."],
                ["Gespeichert", "Das gespeicherte Postfach. Eine Kopie der Datenbank oder eine beschlagnahmte Festplatte zeigt nichts Lesbares.", "Jede Nachricht wird beim Eingang mit deinem eigenen OpenPGP-Schlüssel versiegelt (Zero-Access-Speicher). Der Schlüssel ist mit deinem Passwort verschlossen."],
                ["Ende zu Ende", "Die Nachricht selbst, vom Gerät des Absenders bis zu dem des Empfängers. Nur die beiden können sie öffnen.", "OpenPGP zwischen Nutzern von Uplance Mail und mit PGP-Nutzern anderswo; passwortgeschützte Nachrichten für alle anderen."],
              ],
            },
          },
          { p: "Die erste Ebene ist heute Standard, jeder ernsthafte Anbieter hat sie. Bei der zweiten unterscheiden sich Anbieter am stärksten: Viele verschlüsseln ihre Festplatten, halten den Schlüssel aber selbst. Beim Zero-Access-Speicher gehört der Schlüssel dir. Die Web-App entsperrt dein Postfach nur in deinem Browser; dein Passwort sieht der Server nie." },
          { note: "**Ehrliche Grenzen.** Manche Daten lassen sich nicht verschlüsseln, ohne E-Mail kaputtzumachen: Adressen, Datum, Größe und Ordner bleiben für den Server sichtbar, wie bei jedem Anbieter, der normale Mails zustellt. Mails von Absendern ohne Verschlüsselung kommen im Klartext an und werden im Moment des Eingangs versiegelt. Mail-Apps, die sich per IMAP verbinden, entsperren dein Postfach auf dem Server, solange sie verbunden sind; du kannst sie pro Konto abschalten. Die Einzelheiten stehen im [Whitepaper](/whitepaper)." },
        ],
      },
      {
        id: "warum-domain",
        title: "Warum sich eine eigene Domain lohnt",
        blocks: [
          { p: "Eine Adresse auf der Domain eines Anbieters gehört dem Anbieter. Willst du irgendwann wechseln, muss jeder, der dir schreibt, eine neue Adresse lernen. Mit eigener Domain änderst du nur, wohin die Mails zugestellt werden; die Adresse bleibt dieselbe." },
          { ul: [
            "**Du kannst umziehen.** Deine Adresse hängt nicht mehr an einer Firma. Ein Anbieterwechsel heißt: ein paar DNS-Einträge ändern.",
            "**Sie sieht aus, wie du willst.** Ein Familienname, ein kleines Unternehmen, ein Verein: eine Domain, eine Adresse pro Person und Aliasse wie info@ oder rechnungen@.",
            "**Die Verschlüsselung leidet nicht.** Bei Uplance Mail werden Mails an deine Domain mit dem eigenen Schlüssel des Postfachs versiegelt, genau wie Mails an eine Adresse auf @uplance.email.",
            "**Es kostet nichts extra.** Eigene Domains sind in jedem Plan kostenlos, auch im kostenlosen ({freeDomains}). Du bezahlst nur deinen Domain-Anbieter für die Domain selbst.",
          ] },
          { p: "Die Domain bleibt, wo sie ist. Uplance Mail muss nicht dein Domain-Anbieter werden; es braucht nur ein paar Einträge im DNS der Domain." },
        ],
      },
      {
        id: "dns",
        title: "Die DNS-Einträge, erklärt",
        blocks: [
          { p: "DNS-Einträge sagen dem Rest des Internets, wohin Mails für deine Domain gehen und woran man Mails erkennt, die wirklich von dir kommen. Die App zeigt jeden Eintrag mit seinem genauen Wert und einem Kopieren-Knopf und prüft ihn für dich. Das machen sie, mit `example.com` als Platzhalter für deine Domain:" },
          {
            table: {
              head: ["Eintrag", "Name", "Wozu er dient"],
              rows: [
                ["Bestätigung (TXT)", "`example.com`", "Weist nach, dass die Domain dir gehört. Nach der Bestätigung darfst du ihn löschen."],
                ["MX", "`example.com`", "Leitet Mails für deine Domain zu Uplance Mail (Priorität 10). Ersetze deine alten MX-Einträge, statt einen zweiten Satz anzulegen."],
                ["SPF (TXT)", "`example.com`", "Nennt die Server, die im Namen deiner Domain senden dürfen: `v=spf1 include:… -all`. Eine Domain darf nur einen SPF-Eintrag haben; zusammenführen, nicht doppeln."],
                ["DKIM (TXT)", "`<selector>._domainkey.example.com`", "Veröffentlicht den öffentlichen Schlüssel, der deine ausgehenden Mails signiert, damit Empfänger prüfen können, dass unterwegs nichts verändert wurde."],
                ["DMARC (TXT)", "`_dmarc.example.com`", "Sagt Empfängern, was sie mit Mails tun sollen, die bei SPF und DKIM durchfallen. Die App schlägt `p=quarantine` und eine Berichtsadresse vor."],
                ["MTA-STS, TLS-RPT (optional)", "`_mta-sts`, `_smtp._tls`", "Bitten andere Server, nur über eine geprüfte, verschlüsselte Verbindung zuzustellen und Probleme zu melden."],
                ["Autoconfig, Autodiscover (optional)", "`autoconfig`, `autodiscover`", "Lassen Thunderbird und Outlook die Servereinstellungen selbst finden."],
              ],
            },
          },
          { p: "SPF, DKIM und DMARC sind keine Verschlüsselung. Es geht um Vertrauen: Sie belegen, dass eine Nachricht von `du@example.com` wirklich von dir kommt. Seit 2024 erwarten große Postfachanbieter wie Gmail und Yahoo sie von Massenversendern, und Mails ohne sie landen deutlich öfter im Spam. Sind alle drei eingerichtet, kommen deine Mails dort an, wo sie hingehören." },
          { p: "DNS-Änderungen brauchen etwas, bis sie überall angekommen sind: je nach Gültigkeitsdauer des Eintrags (TTL) Minuten bis einige Stunden. Die App prüft alle paar Minuten von selbst nach, du kannst sie also schließen und später wiederkommen." },
        ],
      },
      {
        id: "einrichtung",
        title: "Schritt für Schritt einrichten",
        blocks: [
          { steps: [
            { title: "Kostenloses Konto anlegen", body: ["[Registrier dich](/signup) mit einer Kontonummer; du brauchst keine persönlichen Daten und keine Zahlungsdaten. Dein Konto bekommt bei der Registrierung seinen OpenPGP-Schlüssel."] },
            { title: "Domain hinzufügen", body: ["Öffne in der App Domains → Domain hinzufügen und gib den Namen ohne www oder http ein. Domains mit Umlauten gehen auch."] },
            { title: "Nachweisen, dass sie dir gehört", body: ["Leg den Bestätigungs-Eintrag (TXT) bei deinem DNS-Anbieter an, meist bei deinem Domain-Anbieter. An deinen Mails ändert sich dadurch noch nichts; der Schritt ist also auch dann sicher, wenn die Domain gerade anderswo genutzt wird."] },
            { title: "Adressen anlegen", body: ["Leg Postfächer für dich und andere an, Aliasse, die an eine vorhandene Adresse weiterleiten, oder einen Catch-all. Ziehst du um, leg vor dem nächsten Schritt dieselben Adressen an, die du heute hast."] },
            { title: "MX, SPF, DKIM und DMARC umstellen", body: ["Kopier die Einträge aus der App. Ersetze die vorhandenen MX- und SPF-Einträge, statt neue hinzuzufügen. Viele DNS-Anbieter können die Einträge auch als Zonendatei importieren; die bietet die App ebenfalls an.", "Hat die Domain bisher woanders Mails empfangen, behalte das alte Konto noch ein paar Tage: Manche Server stellen dorthin zu, bis sie den neuen MX-Eintrag kennen. Der [Umzugs-Ratgeber](move) beschreibt das genauer."] },
            { title: "Prüfen und Apps verbinden", body: ["Sobald alle nötigen Einträge als in Ordnung angezeigt werden, schick eine Testmail an eine Adresse bei einem anderen Anbieter und antworte darauf. Dann verbinde dein Handy oder dein Mailprogramm mit einem App-Passwort, oder nutz einfach die Web-App."] },
          ] },
        ],
      },
      {
        id: "ende-zu-ende",
        title: "Ende zu Ende mit den Menschen, denen du schreibst",
        blocks: [
          { p: "Der Zero-Access-Speicher schützt dein Postfach. Ende-zu-Ende-Verschlüsselung geht weiter und schützt eine Nachricht auf ihrem ganzen Weg. Wie das funktioniert, hängt vom Empfänger ab:" },
          { ul: [
            "**Andere Nutzer von Uplance Mail:** Die App findet ihren Schlüssel selbst (außer sie veröffentlichen ihn nicht) und verschlüsselt die Nachricht in deinem Browser. Mit deiner eigenen Domain geht das genauso.",
            "**PGP-Nutzer bei anderen Anbietern:** Die App sucht ihren Schlüssel im Web Key Directory ihrer Domain, oder du importierst oder pinnst einen Schlüssel. Deine ausgehenden Mails tragen einen Autocrypt-Header, so kann auch ihr Mailprogramm deinen Schlüssel kennenlernen.",
            "**Alle anderen:** Schick eine passwortgeschützte Nachricht. Der Empfänger bekommt einen Link, öffnet die Nachricht im Browser mit dem Passwort, das du ihm auf anderem Weg gegeben hast, und kann einmal verschlüsselt antworten. Die Nachricht verfällt nach höchstens 28 Tagen.",
          ] },
          { p: "Verschlüsselte Nachrichten werden signiert, so sieht der Empfänger, dass sie von dir kommen und nicht verändert wurden. Die Betreffzeile reist im verschlüsselten Teil mit." },
        ],
      },
      {
        id: "checkliste",
        title: "Checkliste",
        blocks: [
          { ul: [
            "Du hast Zugriff auf die DNS-Einstellungen deiner Domain (Domain-Anbieter oder DNS-Hoster).",
            "Alte MX- und SPF-Einträge sind ersetzt, nicht gedoppelt.",
            "DKIM und DMARC werden in der App als in Ordnung angezeigt.",
            "Die Adressen, die du heute nutzt, gibt es bei Uplance Mail, bevor du den MX-Eintrag umstellst.",
            "Eine Testmail an und von einer externen Adresse funktioniert.",
            "Dein Passwort ist stark, und du hast deinen Wiederherstellungsschlüssel gesichert: Ohne Passwort oder Wiederherstellungsschlüssel kann niemand deine versiegelten Mails öffnen, auch wir nicht.",
          ] },
          { p: "Mehr dazu, was du auf deiner Domain bekommst, samt den Limits jedes Plans, steht auf der Seite über [kostenlose E-Mail mit eigener Domain](ownDomain). Wie wir bei eigenen Domains im Vergleich zu anderen Anbietern dastehen, zeigt der [Vergleich](compare)." },
        ],
      },
    ],
    faq: [
      { q: "Kostet meine Domain bei Uplance Mail extra?", a: "Nein. Eigene Domains sind in jedem Plan kostenlos. Der kostenlose Plan enthält {freeDomains} und {freeSize} Speicher; [Bezahlpläne](pricing) bringen mehr Domains, Speicher und Team-Postfächer." },
      { q: "Muss ich meine Domain zu einem anderen Anbieter umziehen?", a: "Nein. Die Domain bleibt bei deinem Domain-Anbieter. Du legst dort nur DNS-Einträge an oder änderst sie." },
      { q: "Ist eine Mail verschlüsselt, wenn der Absender keine Verschlüsselung nutzt?", a: "Sie reist über TLS, wenn der sendende Server es unterstützt, und wird im Moment des Eingangs mit deinem Schlüssel versiegelt. Unterwegs schützen sie der Anbieter des Absenders und TLS, nicht Ende zu Ende." },
      { q: "Kann ich meine Domain mit Outlook, Apple Mail oder Thunderbird nutzen?", a: "Ja. IMAP, SMTP, CardDAV und CalDAV gehen in jedem Plan, mit einem App-Passwort. POP3 bietet Uplance Mail nicht an." },
      { q: "Was passiert während der Umstellung mit meinen Mails?", a: "Bis sich der neue MX-Eintrag verbreitet hat, können noch Mails bei deinem alten Anbieter ankommen. Behalte das alte Konto ein paar Tage, leite es weiter und kopier herüber, was dort ankommt, wie im [Umzugs-Ratgeber](move) beschrieben." },
    ],
  },
};

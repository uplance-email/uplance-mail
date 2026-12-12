// Email and quantum computers (/ratgeber/quantensichere-mail,
// /guides/quantum-safe-email). Facts: TLS uses Go's crypto/tls with no
// CurvePreferences set (internal/tlsprov), so X25519MLKEM768 is offered by
// default (go.dev/doc/go1.24); server backups: hybrid age keys, ML-KEM-768
// + X25519 (docs/BACKUP.md, internal/backup/pq_test.go, release notes
// v1.13.3); the account keys are OpenPGP v4 Ed25519/Curve25519 (docs/E2EE.md
// "Keys"), not post-quantum. Plan: a hybrid ML-KEM subkey once OpenPGP.js
// supports it (it does not as of its December 2026 releases); no date.
// Password-protected mail: SKESK with Argon2 and AEAD (docs/E2EE.md).
// Proton (opt-in, new mail only) and Tuta (TutaCrypt) per their pages,
// as of December 2026.
import type { ArticleModule } from "./types";

const SOURCES = [
  "https://csrc.nist.gov/pubs/fips/203/final",
  "https://www.bsi.bund.de/EN/Service-Navi/Presse/Pressemitteilungen/Presse2024/241127_Post-Quantum_Cryptography.html",
  "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
  "https://go.dev/doc/go1.24",
  "https://github.com/openpgpjs/openpgpjs/releases",
  "https://proton.me/support/mail-post-quantum-protection",
  "https://tuta.com/encryption",
];

export const article: ArticleModule = {
  en: {
    title: "Is your email safe from quantum computers?",
    lead: "Quantum computers that can break today's encryption do not exist yet. But mail that is copied today could be opened later, once they do. This guide explains the risk without drama: what is already post-quantum at Uplance Mail, what is not yet, and what you can do today.",
    sources: SOURCES,
    sections: [
      {
        id: "risk",
        title: "What quantum computers have to do with email",
        blocks: [
          { p: "Most encryption on the internet rests on two kinds of building blocks. **Symmetric ciphers** such as AES lock data with a secret key that both sides share. **Public-key methods** such as RSA or elliptic curves (X25519, Ed25519) let two parties agree on that secret key without ever having met, and let anyone check a signature." },
          { p: "A large enough quantum computer running Shor's algorithm could break the public-key methods: from a public key it could work out the private one. Symmetric ciphers are far less affected; with long keys they stay strong. Email relies on public-key methods at two points: when a connection is set up (TLS), and when a message is encrypted end to end (OpenPGP, S/MIME)." },
          { p: "Nobody can say reliably when such a machine will exist. That is exactly why standards bodies are not waiting: in August 2024 the US standards institute NIST published ML-KEM (FIPS 203), a key exchange designed to resist quantum computers, and Germany's BSI recommends moving to post-quantum methods early." },
        ],
      },
      {
        id: "harvest",
        title: "Harvest now, decrypt later",
        blocks: [
          { p: "The real risk today is not a quantum computer reading your mail tomorrow. It is someone recording encrypted traffic or copying encrypted data now and keeping it until it can be decrypted. This is called “harvest now, decrypt later”; the BSI calls it “store now, decrypt later”." },
          { p: "Whether that matters to you depends on how long your mail needs to stay secret. A delivery notice from last week loses its value quickly. Medical letters, contracts, legal correspondence, source material from journalists or business plans can matter for ten years or more. For such content it is worth asking where post-quantum protection is already in place." },
          { note: "Post-quantum protection is usually **hybrid**: a new method such as ML-KEM is combined with a proven classic one such as X25519. An attacker has to break both. If a flaw is ever found in the new method, the classic one still protects you, and the other way around." },
        ],
      },
      {
        id: "status",
        title: "Where Uplance Mail stands",
        blocks: [
          { p: "We would rather tell you exactly what is protected than put a “quantum-safe” badge on everything. As of December 2026:" },
          {
            table: {
              head: ["Part", "Status", "Details"],
              rows: [
                ["Connections (web, IMAP, SMTP)", "Post-quantum (hybrid)", "With current browsers and mail apps, connections use the hybrid key exchange X25519MLKEM768. Recorded traffic stays closed even to a future quantum computer. Older apps fall back to a classic key exchange."],
                ["Mail between servers", "Depends on the other server", "When another mail server delivers to us or receives from us, the hybrid key exchange is used if that server supports it. Many still use classic key exchange."],
                ["Server backups", "Post-quantum (hybrid)", "Backups are encrypted with a hybrid age key (ML-KEM-768 + X25519). The mail inside was already sealed with your own key; this adds a quantum-resistant outer layer."],
                ["Your stored mail and end-to-end mail", "Not yet post-quantum", "Your mail is sealed with your OpenPGP key, which uses elliptic curves (Ed25519, Curve25519). That protects well against today's attackers, but not against a future quantum computer."],
                ["Password-protected messages", "Symmetric", "The message is encrypted with a key derived from the password, without public-key methods. With a long password this is not the weak point Shor's algorithm targets. The reply to you is sealed with your OpenPGP key."],
              ],
            },
          },
          { h3: "Why the OpenPGP part is not post-quantum yet" },
          { p: "Your mail is encrypted and decrypted in your browser by OpenPGP.js, a widely used open-source library. The OpenPGP standard has a post-quantum extension that combines ML-KEM with X25519, but OpenPGP.js does not support it yet. Encryption we cannot carry out in the browser would break zero-access: the server would have to hold your key." },
          { p: "Our plan is a hybrid ML-KEM subkey next to your existing key, as soon as OpenPGP.js supports it. New mail would then be sealed post-quantum, while your existing key keeps working for older mail and for PGP users at other providers. We do not promise a date, because it depends on that library. Our code is open source under the AGPL-3.0, so anyone can follow the progress on [GitHub](https://github.com/uplance-email/uplance-mail)." },
          { h3: "And the others?" },
          { p: "Tuta encrypts mail with its own protocol, TutaCrypt, which is designed to be post-quantum, but it does not use OpenPGP and offers no IMAP. Proton offers post-quantum OpenPGP keys as an opt-in setting; according to Proton they protect only new messages, and encrypted forwarding is paused while they are on. More on the differences is in our [comparison](compare)." },
        ],
      },
      {
        id: "today",
        title: "What you can do today",
        blocks: [
          { ol: [
            "**Keep your software up to date.** The post-quantum key exchange only works if your browser, operating system and mail app support it. Current versions of the major browsers do; old mail apps often do not.",
            "**Prefer the web app or a current mail app.** Both reach Uplance Mail over the hybrid connection. If you only needed a mail app for a move, you can turn mail apps off again under Settings → Encryption.",
            "**Do not keep long-lived secrets in your mailbox.** Passwords, scans of ID documents or recovery codes are better kept in a password manager than in an old message. Delete what you no longer need: mail that does not exist cannot be decrypted later.",
            "**Share sensitive documents with a password.** For something that must stay secret for years, a password-protected message with a long password, shared another way (in person, by phone), avoids the public-key step on its way to the recipient.",
            "**Think about the other side.** End-to-end protection is only as good as both ends. If your contact's provider stores mail in plain text, the content is exposed there, quantum computer or not.",
            "**Watch for honest statements.** A provider that says exactly which parts are post-quantum, and which are not, is easier to trust than one with a blanket promise.",
          ] },
        ],
      },
      {
        id: "summary",
        title: "In short",
        blocks: [
          { ul: [
            "Quantum computers that break today's public-key methods do not exist yet; when they will is open.",
            "The risk today is mail being stored now and decrypted later.",
            "At Uplance Mail the connections and the backups are already post-quantum (hybrid).",
            "The OpenPGP encryption of your mail is not post-quantum yet; a hybrid ML-KEM subkey is planned once OpenPGP.js supports it.",
          ] },
          { p: "How encryption fits together with your own domain is explained in the guide on [encrypted email with your own domain](encDomain). All plans, the free one included, get the same encryption: see the [pricing](pricing)." },
        ],
      },
    ],
    faq: [
      { q: "Can quantum computers read my email today?", a: "No. No quantum computer today can break the encryption used for email. The concern is data that is copied now and decrypted years from now." },
      { q: "Is Uplance Mail quantum-safe?", a: "Partly, and we say which parts. Connections (web, IMAP, SMTP with current apps) and server backups use hybrid post-quantum encryption. The OpenPGP encryption of your stored and end-to-end mail does not yet." },
      { q: "Will my old mail be re-encrypted when post-quantum keys arrive?", a: "We will explain how existing mail is handled once the feature is built, and we do not promise anything before then. New mail would be sealed with the new subkey." },
      { q: "Is AES broken by quantum computers?", a: "Not in a practical sense. Grover's algorithm weakens symmetric ciphers, but long keys keep them strong. The methods at risk are the public-key ones, such as RSA and elliptic curves." },
      { q: "Do I need to do anything?", a: "Keep your browser and mail apps up to date so they use the post-quantum connection, and do not store long-lived secrets in your mailbox. When post-quantum keys come to Uplance Mail, we will announce it in our news and changelog." },
    ],
  },
  de: {
    title: "Ist deine E-Mail sicher vor Quantencomputern?",
    lead: "Quantencomputer, die heutige Verschlüsselung knacken können, gibt es noch nicht. Aber Mails, die heute kopiert werden, könnten später geöffnet werden, sobald es sie gibt. Dieser Ratgeber erklärt das Risiko ohne Alarm: was bei Uplance Mail schon post-quanten-sicher ist, was noch nicht und was du heute tun kannst.",
    sources: SOURCES,
    sections: [
      {
        id: "risiko",
        title: "Was Quantencomputer mit E-Mail zu tun haben",
        blocks: [
          { p: "Die meiste Verschlüsselung im Internet beruht auf zwei Arten von Bausteinen. **Symmetrische Verfahren** wie AES verschließen Daten mit einem geheimen Schlüssel, den beide Seiten teilen. **Public-Key-Verfahren** wie RSA oder elliptische Kurven (X25519, Ed25519) lassen zwei Seiten diesen geheimen Schlüssel vereinbaren, ohne sich je getroffen zu haben, und lassen jeden eine Signatur prüfen." },
          { p: "Ein ausreichend großer Quantencomputer mit dem Shor-Algorithmus könnte die Public-Key-Verfahren brechen: Aus einem öffentlichen Schlüssel könnte er den privaten errechnen. Symmetrische Verfahren sind viel weniger betroffen; mit langen Schlüsseln bleiben sie stark. E-Mail braucht Public-Key-Verfahren an zwei Stellen: beim Aufbau einer Verbindung (TLS) und wenn eine Nachricht Ende zu Ende verschlüsselt wird (OpenPGP, S/MIME)." },
          { p: "Wann es eine solche Maschine geben wird, kann niemand verlässlich sagen. Genau deshalb warten die Normungsstellen nicht: Im August 2024 hat das US-Normungsinstitut NIST ML-KEM veröffentlicht (FIPS 203), einen Schlüsselaustausch, der Quantencomputern standhalten soll, und das BSI empfiehlt, früh auf Post-Quanten-Verfahren umzusteigen." },
        ],
      },
      {
        id: "harvest",
        title: "Harvest now, decrypt later",
        blocks: [
          { p: "Das eigentliche Risiko heute ist nicht, dass ein Quantencomputer morgen deine Mails liest. Es ist, dass jemand verschlüsselten Verkehr jetzt mitschneidet oder verschlüsselte Daten jetzt kopiert und aufbewahrt, bis sie sich entschlüsseln lassen. Das heißt „Harvest now, decrypt later“; das BSI nennt es „Store now, decrypt later“." },
          { p: "Ob dich das betrifft, hängt davon ab, wie lange deine Mails geheim bleiben müssen. Eine Versandbestätigung von letzter Woche verliert schnell an Wert. Arztbriefe, Verträge, anwaltliche Korrespondenz, Material von Quellen für Journalisten oder Geschäftspläne können zehn Jahre und länger wichtig sein. Für solche Inhalte lohnt die Frage, wo schon Post-Quanten-Schutz besteht." },
          { note: "Post-Quanten-Schutz ist meist **hybrid**: Ein neues Verfahren wie ML-KEM wird mit einem bewährten klassischen wie X25519 kombiniert. Ein Angreifer muss beide brechen. Sollte im neuen Verfahren je eine Schwäche gefunden werden, schützt dich weiter das klassische, und umgekehrt." },
        ],
      },
      {
        id: "stand",
        title: "Wo Uplance Mail steht",
        blocks: [
          { p: "Wir sagen dir lieber genau, was geschützt ist, als auf alles ein Siegel „quantensicher“ zu kleben. Stand Dezember 2026:" },
          {
            table: {
              head: ["Teil", "Stand", "Einzelheiten"],
              rows: [
                ["Verbindungen (Web, IMAP, SMTP)", "Post-quanten-sicher (hybrid)", "Mit aktuellen Browsern und Mail-Apps nutzen Verbindungen den hybriden Schlüsselaustausch X25519MLKEM768. Mitgeschnittener Verkehr bleibt auch für einen künftigen Quantencomputer verschlossen. Ältere Apps fallen auf einen klassischen Schlüsselaustausch zurück."],
                ["Mails zwischen Servern", "Hängt vom anderen Server ab", "Wenn ein anderer Mailserver bei uns zustellt oder von uns Mails bekommt, wird der hybride Schlüsselaustausch genutzt, sofern dieser Server ihn unterstützt. Viele nutzen noch den klassischen."],
                ["Server-Backups", "Post-quanten-sicher (hybrid)", "Backups werden mit einem hybriden age-Schlüssel verschlüsselt (ML-KEM-768 + X25519). Die Mails darin waren schon mit deinem eigenen Schlüssel versiegelt; das ergänzt eine quantenresistente äußere Schicht."],
                ["Gespeicherte Mails und Ende-zu-Ende-Mails", "Noch nicht post-quanten-sicher", "Deine Mails sind mit deinem OpenPGP-Schlüssel versiegelt, der elliptische Kurven nutzt (Ed25519, Curve25519). Das schützt gut gegen heutige Angreifer, aber nicht gegen einen künftigen Quantencomputer."],
                ["Passwortgeschützte Nachrichten", "Symmetrisch", "Die Nachricht wird mit einem Schlüssel verschlüsselt, der aus dem Passwort abgeleitet ist, ohne Public-Key-Verfahren. Mit einem langen Passwort ist das nicht die Schwachstelle, auf die der Shor-Algorithmus zielt. Die Antwort an dich wird mit deinem OpenPGP-Schlüssel versiegelt."],
              ],
            },
          },
          { h3: "Warum der OpenPGP-Teil noch nicht post-quanten-sicher ist" },
          { p: "Deine Mails werden in deinem Browser von OpenPGP.js ver- und entschlüsselt, einer weit verbreiteten Open-Source-Bibliothek. Der OpenPGP-Standard hat eine Post-Quanten-Erweiterung, die ML-KEM mit X25519 kombiniert, aber OpenPGP.js unterstützt sie noch nicht. Verschlüsselung, die wir nicht im Browser ausführen können, würde Zero-Access aushebeln: Der Server müsste deinen Schlüssel halten." },
          { p: "Unser Plan ist ein hybrider ML-KEM-Unterschlüssel neben deinem bestehenden Schlüssel, sobald OpenPGP.js das unterstützt. Neue Mails würden dann post-quanten-sicher versiegelt, während dein bisheriger Schlüssel für ältere Mails und für PGP-Nutzer bei anderen Anbietern weiter funktioniert. Ein Datum versprechen wir nicht, weil es von dieser Bibliothek abhängt. Unser Code ist quelloffen unter der AGPL-3.0, so kann jeder den Fortschritt auf [GitHub](https://github.com/uplance-email/uplance-mail) verfolgen." },
          { h3: "Und die anderen?" },
          { p: "Tuta verschlüsselt Mails mit einem eigenen Protokoll, TutaCrypt, das post-quanten-sicher ausgelegt ist, nutzt dafür aber kein OpenPGP und bietet kein IMAP. Proton bietet Post-Quanten-Schlüssel für OpenPGP als Einstellung zum Einschalten an; nach Angaben von Proton schützen sie nur neue Nachrichten, und verschlüsselte Weiterleitung pausiert, solange sie aktiv sind. Mehr zu den Unterschieden steht in unserem [Vergleich](compare)." },
        ],
      },
      {
        id: "heute",
        title: "Was du heute tun kannst",
        blocks: [
          { ol: [
            "**Halte deine Software aktuell.** Der Post-Quanten-Schlüsselaustausch funktioniert nur, wenn Browser, Betriebssystem und Mail-App ihn unterstützen. Aktuelle Versionen der großen Browser tun das; alte Mail-Apps oft nicht.",
            "**Nutz die Web-App oder eine aktuelle Mail-App.** Beide erreichen Uplance Mail über die hybride Verbindung. Hast du eine Mail-App nur für den Umzug gebraucht, kannst du Mail-Apps unter Einstellungen → Verschlüsselung wieder abschalten.",
            "**Bewahr keine langlebigen Geheimnisse im Postfach auf.** Passwörter, Ausweisscans oder Wiederherstellungscodes sind in einem Passwortmanager besser aufgehoben als in einer alten Nachricht. Lösch, was du nicht mehr brauchst: Eine Mail, die es nicht gibt, kann später niemand entschlüsseln.",
            "**Teil sensible Dokumente mit Passwort.** Für etwas, das jahrelang geheim bleiben muss, umgeht eine passwortgeschützte Nachricht mit langem Passwort, das du auf anderem Weg weitergibst (persönlich, am Telefon), den Public-Key-Schritt auf dem Weg zum Empfänger.",
            "**Denk an die Gegenseite.** Ende-zu-Ende-Schutz ist nur so gut wie beide Enden. Speichert der Anbieter deines Gegenübers Mails im Klartext, liegt der Inhalt dort offen, mit oder ohne Quantencomputer.",
            "**Achte auf ehrliche Angaben.** Einem Anbieter, der genau sagt, welche Teile post-quanten-sicher sind und welche nicht, lässt sich leichter vertrauen als einem mit einem Pauschalversprechen.",
          ] },
        ],
      },
      {
        id: "kurz",
        title: "Kurz gesagt",
        blocks: [
          { ul: [
            "Quantencomputer, die heutige Public-Key-Verfahren brechen, gibt es noch nicht; wann es sie gibt, ist offen.",
            "Das Risiko heute: Mails werden jetzt gespeichert und später entschlüsselt.",
            "Bei Uplance Mail sind die Verbindungen und die Backups schon post-quanten-sicher (hybrid).",
            "Die OpenPGP-Verschlüsselung deiner Mails ist es noch nicht; ein hybrider ML-KEM-Unterschlüssel ist geplant, sobald OpenPGP.js ihn unterstützt.",
          ] },
          { p: "Wie Verschlüsselung und eigene Domain zusammenpassen, erklärt der Ratgeber zu [verschlüsselter Mail mit eigener Domain](encDomain). Alle Pläne, auch der kostenlose, bekommen dieselbe Verschlüsselung: siehe die [Preise](pricing)." },
        ],
      },
    ],
    faq: [
      { q: "Können Quantencomputer heute meine Mails lesen?", a: "Nein. Kein heutiger Quantencomputer kann die Verschlüsselung brechen, die für E-Mail genutzt wird. Die Sorge gilt Daten, die jetzt kopiert und in Jahren entschlüsselt werden." },
      { q: "Ist Uplance Mail quantensicher?", a: "Teilweise, und wir sagen, welche Teile. Verbindungen (Web, IMAP, SMTP mit aktuellen Apps) und Server-Backups nutzen hybride Post-Quanten-Verschlüsselung. Die OpenPGP-Verschlüsselung deiner gespeicherten und Ende-zu-Ende-Mails noch nicht." },
      { q: "Werden meine alten Mails neu verschlüsselt, wenn Post-Quanten-Schlüssel kommen?", a: "Wie vorhandene Mails behandelt werden, erklären wir, sobald die Funktion gebaut ist; vorher versprechen wir nichts. Neue Mails würden mit dem neuen Unterschlüssel versiegelt." },
      { q: "Brechen Quantencomputer AES?", a: "Nicht in einem praktischen Sinn. Der Grover-Algorithmus schwächt symmetrische Verfahren, aber lange Schlüssel halten sie stark. Gefährdet sind die Public-Key-Verfahren wie RSA und elliptische Kurven." },
      { q: "Muss ich etwas tun?", a: "Halte Browser und Mail-Apps aktuell, damit sie die Post-Quanten-Verbindung nutzen, und bewahr keine langlebigen Geheimnisse im Postfach auf. Wenn Post-Quanten-Schlüssel zu Uplance Mail kommen, kündigen wir das in unseren News und im Changelog an." },
    ],
  },
};

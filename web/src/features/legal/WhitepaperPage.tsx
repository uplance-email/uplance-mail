import type { ReactNode } from "react";
import { Link } from "react-router";
import { Button } from "@/components/ui";
import { BRAND } from "@/lib/brand";
import { HOSTER, LegalLayout, Loading, SERVICE, useLang, useLegalInfo, type Lang } from "./LegalLayout";
import { SecurityContact, useTransparency } from "./TransparencyPage";
import type { LegalInfo, TransparencyInfo } from "./types";
import "./whitepaper.css";

const STAND = { de: "Stand: November 2026 · v1.10.4", en: "Last updated: November 2026 · v1.10.4" };

// Whitepaper: Daten & Sicherheit. Every sentence must match what v1.10.4 does
// live; anything not released goes to section 10 (Roadmap), never elsewhere.
// Change this page together with the code. Sources per section:
//
//   Auf einen Blick  the sections below (keep the bullets in step with them).
//   1 Grundsätze     docs/ARCHITECTURE.md 5a (no IP address on disk, account
//                    numbers), PrivacyPage 6 + 8 (Cloudflare Turnstile on
//                    /signup only, DNS at Cloudflare, no trackers, own fonts).
//   2 Konto          internal/accountnum (34 characters); internal/auth/password.go
//                    (MinPasswordLength 10, MaxPasswordBytes 1024) and
//                    passwordpolicy.go (common/sequence/repeated/personal, no
//                    composition rules); docs/E2EE.md "Sign-in v2" (Argon2id 64 MiB,
//                    t=3, p=1; authKey, server keeps sha256; prelogin fake salt),
//                    "Keys" (recovery key 160 bits, app passwords >= 100 bits),
//                    "Mail apps off", "Reset by someone else"; PrivacyPage 3
//                    (sessions: cookie hash, user agent, 30 days; 2FA data).
//   3 Verschlüsselung docs/E2EE.md stages A-C: "Threat model" (always visible),
//                    "Keys", "Sealed messages", "Reading in the browser",
//                    "Surviving a reload", stage C (key lookup, PGP/MIME,
//                    password messages: 1-28 days, securemsg.max_attempts
//                    default 5, aliases unsigned), the stage C table, "Aliases
//                    and the operator", "Support"; internal/notify/module.go
//                    (push: sender + subject, or "New message" when private).
//   4 Web            internal/httpapi/spa.go (appCSP, TrustedTypesPolicies),
//                    internal/httpapi/httpapi.go (securityHeaders, apiCSP),
//                    docs/E2EE.md "Trusted Types", "Remote images and trackers",
//                    "CSS in the frame", stage D image proxy.
//   5 Transport      internal/tlsprov + internal/acme (MinVersion TLS 1.2),
//                    httpapi HSTS max-age=31536000; internal/imap/module.go and
//                    internal/outbound/submission.go (AUTH only over TLS);
//                    docs/E2EE.md stage D (DANE in/out, WKD, Autocrypt);
//                    internal/domains/mtasts.go (published mode: testing today),
//                    internal/outbound/mtasts.go; ARCHITECTURE 5a (no client IP
//                    in sent mail).
//   6 Infrastruktur  docs/RAMOS.md intro, 4-6 (LUKS2 aes-xts 512, Argon2id; logs
//                    in a RAM ring buffer emptied hourly; sshd LogLevel QUIET),
//                    8 (signed releases, downgrade refusal, rollback), 11 (no
//                    swap), 12, 13 (tamper watcher), 15 (ports); internal/backup
//                    (age, KEEP_* 7/4/6); external uptime monitor + /status
//                    (internal/news). The RAM-only/LUKS text appears only with
//                    info.hostRamOnly (UPLANCEMAIL_HOST_RAM_ONLY=1).
//   Contacts and calendars are called sealed (sections 1, 4, 9; the roadmap item
//                    goes) only with info.davSealed (setting dav.seal = 1):
//                    docs/E2EE.md stage D, "What the server stores and sees",
//                    phase 3; DAV logins keep the keyring 2 min (internal/dav/auth.go).
//   7 Team           docs/TEAM.md (roles, permissions, ranks, alias exception,
//                    domain owners, owner handover needs 2FA, audit log).
//   8 Speicherdauer  PrivacyPage retention comment (logs.retention_days 7 (max 30),
//                    logs.activity_retention_days 90, store.AuditRetention 12
//                    months, sessions 30 days, backups 7/4/6, support
//                    internal/support/retention.go 30 days / 12 / 24 months),
//                    internal/securemsg (1-28 days), ARCHITECTURE 5b
//                    (aliases_issued), ARCHITECTURE 5a (IP exceptions: Received
//                    lines, DMARC reports).
//   9 Grenzen        docs/E2EE.md "Threat model" (compromised server, accounts
//                    without a key, meta/blob pairing not covered here), "Personal
//                    spam learning"; docs/RAMOS.md 12 (hypervisor, no SEV-SNP, no
//                    measured boot) and 13 "What it cannot do"; PrivacyPage 7
//                    (backups before November 2026 may hold IP addresses).
//  10 Roadmap        docs/E2EE.md stage D "Later" (sealed contacts/calendars,
//                    .onion live since 2026-11-27, section 5); docs/RAMOS.md 13a;
//                    SMTPUTF8 receiving (internal/*/eai_test.go, v1.6.0; sending to EAI refused);
//                    MTA-STS enforce. Move an item up only once it is live.
//   Payments (4, 7, 8) docs/BILLING.md (pay origin pay.uplance.email, Stripe.js
//                    only there, single-use 15-minute token in the URL fragment,
//                    "Voluntary support", "Consumers": withdrawal/cancellation
//                    forms, declarations 3 years); internal/billing retention
//                    (risks 2 years, support 2 years); PrivacyPage 7 and 10.
//   Held mail (7)    docs/TEAM.md "Held mail" (traffic data only, content after
//                    the sender's consent, audited), internal/notices (statement
//                    of reasons, 400 days); bulk mail (5) docs/BULK.md.
//   Bookkeeping (3.6, 7, 8, 9) docs/BOOKS.md (owner only; journal and summary
//                    from the whole Stripe account, no names or e-mail
//                    addresses, pseudonymous Stripe IDs; stored unsealed until
//                    the end of the creation year + 10 + 1 years), E2EE.md
//                    "Bookkeeping".
//  11 Kontakt        GET /api/legal/transparency securityContact
//                    (UPLANCEMAIL_SECURITY_CONTACT), /.well-known/security.txt.

/** /whitepaper — data & security whitepaper. One path; the text follows the app's language (or ?lang=). */
export function WhitepaperPage() {
  const lang = useLang();
  const info = useLegalInfo();
  const tr = useTransparency();
  const de = lang === "de";
  return (
    <LegalLayout
      page="/whitepaper"
      className="wp"
      title={de ? "Whitepaper: Daten & Sicherheit" : "Whitepaper: data & security"}
      stand={STAND[lang]}
      actions={(
        <Button icon="pdf" className="wp-print" onClick={() => window.print()}>
          {de ? "Als PDF drucken" : "Print as PDF"}
        </Button>
      )}
    >
      {!info ? <Loading /> : <Paper lang={lang} info={info} tr={tr} />}
    </LegalLayout>
  );
}

/** The absolute URL of a path on this site, shown after the link when printed. */
function abs(path: string): string {
  return typeof window === "undefined" ? path : window.location.origin + path;
}

function PageLink({ to, children }: { to: string; children: ReactNode }) {
  return <Link to={to} data-url={abs(to)}>{children}</Link>;
}

const SECTIONS = [
  { de: "Grundsätze", en: "Principles" },
  { de: "Konto & Anmeldung", en: "Account & sign-in" },
  { de: "Verschlüsselung", en: "Encryption" },
  { de: "Web-Sicherheit", en: "Web security" },
  { de: "Transport & Domain-Sicherheit", en: "Transport & domain security" },
  { de: "Infrastruktur", en: "Infrastructure" },
  { de: "Team & Zugriffe", en: "Team & access" },
  { de: "Protokolle & Speicherdauer", en: "Logs & retention" },
  { de: "Grenzen", en: "Limits" },
  { de: "Roadmap", en: "Roadmap" },
  { de: "Sicherheitslücken melden & Kontakt", en: "Reporting vulnerabilities & contact" },
] as const;

function H2({ n, lang }: { n: number; lang: Lang }) {
  return (
    <h2 id={`wp-${n}`} className="wp-h2">
      <span className="wp-n">{n}</span>
      {SECTIONS[n - 1][lang]}
    </h2>
  );
}

/**
 * A table that stays a table on wider screens and in print, and becomes one
 * card per row on phones (each cell labelled with its column). The first
 * cell of a row is its header.
 */
function Table({ head, rows, label }: { head: readonly string[]; rows: ReactNode[][]; label: string }) {
  return (
    <div className="wp-scroll" role="region" aria-label={label} tabIndex={0}>
      <table className="wp-table">
        <thead>
          <tr>{head.map(h => <th key={h} scope="col">{h}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((c, j) => j === 0
                ? <th key={j} scope="row">{c}</th>
                : <td key={j} data-label={head[j]}>{c}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Paper({ lang, info, tr }: { lang: Lang; info: LegalInfo; tr: TransparencyInfo | null }) {
  const de = lang === "de";
  const L = (d: ReactNode, e: ReactNode) => (de ? d : e);
  const ram = info.hostRamOnly;
  const sealedDav = info.davSealed;

  return (
    <>
      <p className="wp-lead">
        {L(
          <>Dieses Papier beschreibt, wie {BRAND} ({SERVICE.host}) mit deinen Daten umgeht: was wir verschlüsseln, was unser Server sehen kann und was nicht, auf welcher Infrastruktur der Dienst läuft, wer im Team worauf zugreifen kann, wie lange wir was aufbewahren – und wo der Schutz endet. Es beschreibt nur, was heute live ist. Was noch kommt, steht getrennt in der Roadmap (Abschnitt 10).</>,
          <>This paper describes how {BRAND} ({SERVICE.host}) handles your data: what we encrypt, what our server can and cannot see, the infrastructure the service runs on, who on the team can access what, how long we keep what – and where the protection ends. It covers only what is live today. What is still to come is listed separately in the roadmap (section 10).</>,
        )}
      </p>

      <section className="wp-summary" aria-labelledby="wp-summary">
        <h2 id="wp-summary">{L("Auf einen Blick", "At a glance")}</h2>
        <ul>
          <li>{L(
            <><b>Versiegelte Postfächer.</b> Gespeicherte E-Mails sind mit dem OpenPGP-Schlüssel deines Kontos versiegelt. Ein Datenträger, eine Kopie der Datenbank oder eine Sicherung allein reicht nicht, um sie zu lesen.</>,
            <><b>Sealed mailboxes.</b> Stored mail is sealed with your account's OpenPGP key. A disk, a copy of the database or a backup alone is not enough to read it.</>,
          )}</li>
          <li>{L(
            <><b>Dein Passwort bleibt im Browser.</b> Die Web-App entschlüsselt in deinem Browser; der Server bekommt nur einen daraus abgeleiteten Prüfwert.</>,
            <><b>Your password stays in the browser.</b> The web app decrypts in your browser; the server only gets a check value derived from it.</>,
          )}</li>
          <li>{L(
            <><b>Ende-zu-Ende, wo es geht.</b> An Empfänger mit PGP-Schlüssel automatisch, an alle anderen auf Wunsch als passwortgeschützte Nachricht. Normale E-Mails an Empfänger ohne Schlüssel sind auf dem Weg nur per TLS geschützt.</>,
            <><b>End to end where possible.</b> Automatically to recipients with a PGP key, and on request as a password-protected message to everyone else. Ordinary mail to recipients without a key is protected only by TLS in transit.</>,
          )}</li>
          <li>{L(
            <><b>Kein Name, keine IP-Adressen.</b> Dein Konto ist eine zufällige Kontonummer, und unser Server speichert keine IP-Adressen von Nutzerinnen und Nutzern.</>,
            <><b>No name, no IP addresses.</b> Your account is a random account number, and our server stores no IP addresses of its users.</>,
          )}</li>
          {ram && <li>{L(
            <><b>Server nur im Arbeitsspeicher.</b> Der Server in Frankfurt am Main läuft nur im Arbeitsspeicher; die Daten liegen auf einem verschlüsselten Datenträger, dessen Schlüssel nach jedem Neustart von Hand eingegeben wird.</>,
            <><b>A server that runs in memory.</b> The server in Frankfurt am Main runs in memory only; the data sits on an encrypted volume whose key is typed in by hand after every reboot.</>,
          )}</li>}
          <li>{L(
            <><b>Offen gesagt.</b> Absender, Empfänger, Datum und Größe sieht der Server immer.{" "}
              {sealedDav
                ? "Bei Kontakten und Kalendern sieht er Kennungen, Größen und Zeitpunkte; den Inhalt nur, während eine Mail-App über CardDAV oder CalDAV damit arbeitet."
                : "Kontakte und Kalender sind heute noch nicht versiegelt."}</>,
            <><b>Said plainly.</b> The server always sees sender, recipients, date and size.{" "}
              {sealedDav
                ? "For contacts and calendars it sees IDs, sizes and times; the content only while a mail app works with them over CardDAV or CalDAV."
                : "Contacts and calendars are not sealed yet."}</>,
          )}</li>
          <li>{L(
            <><b>Feste Rollen im Team.</b> Keine Rolle kann versiegelte E-Mails lesen, und jede Änderung an einem Konto steht im Prüfprotokoll. Hält unsere Prüfung eine E-Mail von dir zurück, sieht das Team nur Verkehrsdaten – den Inhalt nur, wenn du es erlaubst.</>,
            <><b>Fixed team roles.</b> No role can read sealed mail, and every change to an account is in the audit log. If our check holds back a message of yours, the team sees traffic data only – the content only if you allow it.</>,
          )}</li>
          <li>{L(
            <><b>Bezahlen getrennt vom Postfach.</b> Bezahlte Pläne und freiwillige Unterstützung laufen über eine eigene Zahlungsseite mit Stripe. Dort wird nichts von deinem Postfach, deinen Schlüsseln oder deiner Anmeldung geladen, und Kartendaten erreichen unsere Server nie.</>,
            <><b>Paying apart from your mailbox.</b> Paid plans and voluntary support run on a payment page of their own, with Stripe. Nothing of your mailbox, your keys or your sign-in is loaded there, and card details never reach our servers.</>,
          )}</li>
        </ul>
      </section>

      <nav className="wp-toc" aria-label={de ? "Inhalt" : "Contents"}>
        <p className="wp-toc-title">{L("Inhalt", "Contents")}</p>
        <ol>
          {SECTIONS.map((s, i) => <li key={s.en}><a href={`#wp-${i + 1}`}>{s[lang]}</a></li>)}
        </ol>
      </nav>

      {/* 1 ─────────────────────────────────────────────────────────────── */}
      <H2 n={1} lang={lang} />
      <ul>
        <li>{L(
          <><b>Zero-Access.</b> Was wir für den Betrieb nicht lesen müssen, sollen wir gar nicht lesen können. Deshalb versiegeln wir E-Mails mit einem Schlüssel, den nur dein Passwort (oder dein Wiederherstellungsschlüssel) öffnet.</>,
          <><b>Zero access.</b> What we do not need to read to run the service, we should not be able to read at all. So we seal mail with a key that only your password (or your recovery key) opens.</>,
        )}</li>
        <li>{L(
          <><b>Datensparsamkeit.</b> Kein echter Name, keine IP-Adressen auf dem Datenträger – auch nicht in Protokollen –, keine Analyse-, Tracking- oder Werbedienste und keine Schriften oder Skripte von fremden Servern. Ausnahmen sind Cloudflare Turnstile, das erst lädt, wenn du mit der Registrierung beginnst, und Stripe auf der getrennten Zahlungsseite. Auf deinem Gerät speichern wir nur, was der genutzte Dienst braucht; den Service Worker nur, wenn du Push-Benachrichtigungen einschaltest. Ein Cookie-Banner gibt es deshalb nicht: Es gäbe nichts, worin du einwilligen müsstest.</>,
          <><b>Data minimisation.</b> No real name, no IP addresses on disk (not in logs either), no analytics, tracking or ad services and no fonts or scripts from other servers. The exceptions are Cloudflare Turnstile, which loads only once you start signing up, and Stripe on the separate payment page. On your device we store only what the service you use needs; the service worker only if you turn on push notifications. So there is no cookie banner: there is nothing to consent to.</>,
        )}</li>
        <li>{L(
          <><b>Standort.</b> Betrieb aus Deutschland, auf einem Server der {HOSTER.de}. Bei Cloudflare liegen nur unsere DNS-Einträge; Web-App und E-Mails laufen nicht über Cloudflare. Zahlungen wickelt Stripe Payments Europe (Irland) ab.</>,
          <><b>Location.</b> Run from Germany, on a server of {HOSTER.en}. Only our DNS records are at Cloudflare; the web app and mail do not pass through Cloudflare. Payments are handled by Stripe Payments Europe (Ireland).</>,
        )}</li>
        <li>{L(
          <><b>Ehrlichkeit.</b> Wir sagen, was der Server sieht (Abschnitt 3) und wo der Schutz endet (Abschnitt 9). Etwas Geplantes nennen wir erst umgesetzt, wenn es live ist.</>,
          <><b>Honesty.</b> We say what the server sees (section 3) and where the protection ends (section 9). We call something done only once it is live.</>,
        )}</li>
      </ul>

      {/* 2 ─────────────────────────────────────────────────────────────── */}
      <H2 n={2} lang={lang} />
      <ul>
        <li>{L(
          <><b>Kontonummer statt Name.</b> Dein Konto wird durch eine zufällige, 34-stellige Kontonummer identifiziert; mit ihr meldest du dich in der Web-App an. Anzeigename und Wiederherstellungsadresse sind freiwillig.</>,
          <><b>An account number, not a name.</b> Your account is identified by a random 34-character account number, which you sign in to the web app with. A display name and a recovery address are optional.</>,
        )}</li>
        <li>{L(
          <><b>Passwort-Regeln.</b> Neue Passwörter brauchen mindestens 10 Zeichen. Abgelehnt werden häufige Passwörter (auch in Varianten wie „Passwort123“ oder „P4ssw0rt“), Folgen auf der Tastatur oder im Alphabet („1234567890“, „qwertzuiop“), Wiederholungen und Passwörter, die deine Adresse, Kontonummer oder deinen Namen enthalten. Vorgaben wie „mindestens ein Sonderzeichen“ gibt es nicht (nach NIST SP 800-63B): Ein paar Wörter hintereinander sind ideal.</>,
          <><b>Password rules.</b> New passwords need at least 10 characters. We refuse common passwords (also in variants such as “Password123” or “P4ssw0rd”), runs on the keyboard or in the alphabet (“1234567890”, “qwertyuiop”), repetitions and passwords that contain your address, account number or name. There are no rules like “at least one symbol” (following NIST SP 800-63B): a few words in a row are ideal.</>,
        )}</li>
        <li>{L(
          <><b>Anmelden, ohne das Passwort zu senden.</b> Dein Browser leitet aus Passwort und Salz mit Argon2id (64 MiB Speicher, 3 Durchläufe) zwei Schlüssel ab: einen Anmeldeschlüssel, von dem der Server nur eine SHA-256-Prüfsumme speichert, und einen Schlüssel, der deinen Kontoschlüssel öffnet. Das Passwort selbst erreicht den Server nicht. Ausnahme: Ein Konto, das unser Team angelegt hat oder das aus der Zeit vor diesem Verfahren stammt, sendet das Passwort bei seiner ersten Anmeldung in der Web-App einmal (über TLS), damit der Server es umstellt; danach nie wieder. Die Vorabfrage des Salzes verrät nicht, ob ein Konto existiert.</>,
          <><b>Signing in without sending the password.</b> Your browser derives two keys from your password and a salt with Argon2id (64 MiB of memory, 3 passes): a sign-in key, of which the server stores only a SHA-256 hash, and a key that opens your account key. The password itself never reaches the server. One exception: an account our team created, or one from before this scheme, sends the password once (over TLS) at its first sign-in to the web app, so the server can switch it over; never again after that. Asking for the salt does not reveal whether an account exists.</>,
        )}</li>
        <li>{L(
          <><b>Wiederherstellungsschlüssel.</b> Beim Einrichten zeigt die Web-App einmalig einen Wiederherstellungsschlüssel (160 Bit). Nur er oder dein Passwort öffnen deine E-Mails.</>,
          <><b>Recovery key.</b> At setup the web app shows a recovery key (160 bits) once. Only it or your password opens your mail.</>,
        )}</li>
        <li>{L(
          <><b>Zwei-Faktor-Anmeldung.</b> Optional mit einer Authentifizierungs-App (TOTP) oder mit Passkeys; Wiederherstellungscodes speichern wir nur als Hash.</>,
          <><b>Two-factor sign-in.</b> Optional, with an authenticator app (TOTP) or passkeys; recovery codes are stored as hashes only.</>,
        )}</li>
        <li>{L(
          <><b>Sitzungen.</b> Je Sitzung speichert der Server eine Prüfsumme des Sitzungs-Cookies, Beginn, letzte Aktivität und die Browserkennung – keine IP-Adresse. Das Cookie ist HttpOnly, Secure und SameSite=Lax. Eine Sitzung endet beim Abmelden oder nach 30 Tagen ohne Aktivität; in den Einstellungen siehst und beendest du jede einzeln.</>,
          <><b>Sessions.</b> For each session the server stores a hash of the session cookie, start, last activity and the browser identifier – no IP address. The cookie is HttpOnly, Secure and SameSite=Lax. A session ends at sign-out or after 30 days without activity; you can see and end each one in the settings.</>,
        )}</li>
        <li>{L(
          <><b>Mail-Apps (IMAP, SMTP, CalDAV/CardDAV).</b> Mail-Apps melden sich mit deiner Adresse und einem App-Passwort an; das Kontopasswort kennt der Server gar nicht. Nur ein noch nicht umgestelltes Konto (siehe oben) kann sich bis zur ersten Anmeldung in der Web-App auch mit dem Kontopasswort anmelden, außer mit Zwei-Faktor-Anmeldung. App-Passwörter erzeugt der Server zufällig (mindestens 100 Bit), zeigt sie einmal an und speichert sie nur als Hash. Du kannst Mail-Apps für dein Konto ganz abschalten; dann werden alle App-Passwörter gelöscht.</>,
          <><b>Mail apps (IMAP, SMTP, CalDAV/CardDAV).</b> Mail apps sign in with your address and an app password; the server does not even know the account password. Only an account not yet switched over (see above) can also use the account password until its first sign-in to the web app, unless two-factor sign-in is on. App passwords are generated at random by the server (at least 100 bits), shown once and stored as hashes only. You can turn mail apps off for your account; all app passwords are then deleted.</>,
        )}</li>
        <li>{L(
          <><b>Schutz vor Rateversuchen.</b> Anmeldeversuche zählen wir je IP-Adresse, Konto und Kontonummer, nur im Arbeitsspeicher. Mail-Apps bekommen auf ein falsches Passwort und ein unbekanntes Konto dieselbe Antwort.</>,
          <><b>Protection against guessing.</b> Sign-in attempts are counted per IP address, account and account number, in memory only. Mail apps get the same answer for a wrong password and an unknown account.</>,
        )}</li>
        <li>{L(
          <><b>Zurücksetzen durch andere.</b> Setzt jemand anderes dein Passwort zurück – unser Support auf deine Bitte oder die Verwaltung deiner eigenen Domain –, kann das Konto nichts anderes tun, bis du ein eigenes Passwort gewählt hast; dabei erzeugt dein Browser einen neuen Schlüssel. App-Passwörter und andere Sitzungen enden mit dem Zurücksetzen, und danach zeigt dir die App, was seitdem angelegt oder geändert wurde.</>,
          <><b>Resets by someone else.</b> When someone else resets your password – our support at your request, or whoever administers your own domain – the account can do nothing else until you have chosen a password of your own; your browser then makes a new key. App passwords and other sessions end with the reset, and afterwards the app shows you what was created or changed since.</>,
        )}</li>
      </ul>

      {/* 3 ─────────────────────────────────────────────────────────────── */}
      <H2 n={3} lang={lang} />
      <h3>{L("3.1 Schlüssel", "3.1 Keys")}</h3>
      <p>{L(
        <>Jedes Konto hat ein OpenPGP-Schlüsselpaar (Ed25519 zum Signieren, Curve25519 zum Verschlüsseln); neue Konten erzeugen es im Browser. Der private Schlüssel liegt auf dem Server nur verschlüsselt (AES-256-GCM) mit einem zufälligen Kontoschlüssel, und diesen Kontoschlüssel öffnen nur dein Passwort, deine App-Passwörter und dein Wiederherstellungsschlüssel – keiner davon ist auf dem Server gespeichert.</>,
        <>Every account has an OpenPGP key pair (Ed25519 for signing, Curve25519 for encryption); new accounts generate it in the browser. The private key is stored on the server only encrypted (AES-256-GCM) with a random account key, and that account key is opened only by your password, your app passwords and your recovery key – none of which is stored on the server.</>,
      )}</p>

      <h3>{L("3.2 Versiegelte Speicherung", "3.2 Sealed storage")}</h3>
      <p>{L(
        <>Jede E-Mail wird mit dem öffentlichen Schlüssel deines Kontos versiegelt, bevor sie gespeichert wird; Betreff und Vorschau werden getrennt mitversiegelt. Kommt eine E-Mail unverschlüsselt an – wie fast alle E-Mails im Internet –, prüft der Server sie im Arbeitsspeicher (Spam, Filterregeln, Weiterleitungen, Abwesenheitsnotiz) und versiegelt sie, bevor etwas auf den Datenträger geschrieben wird. Entwürfe und die Kopien gesendeter E-Mails werden ebenfalls versiegelt. Der Suchindex des Servers enthält bei versiegelten E-Mails nur Absender und Empfänger.</>,
        <>Every message is sealed with your account's public key before it is stored; subject and preview are sealed separately with it. When a message arrives unencrypted – like almost all email on the internet – the server checks it in memory (spam, filter rules, forwarding, vacation reply) and seals it before anything is written to disk. Drafts and the copies of sent mail are sealed as well. For sealed mail the server's search index holds only senders and recipients.</>,
      )}</p>

      <h3>{L("3.3 Web-App", "3.3 Web app")}</h3>
      <p>{L(
        <>Die Web-App entschlüsselt in deinem Browser (OpenPGP.js). Die entsperrten Schlüssel liegen nur im Arbeitsspeicher des Tabs. Damit ein Neuladen nicht wieder nach dem Passwort fragt, liegt ein zufälliger Tab-Schlüssel im Sitzungsspeicher des Browsers und eine damit verschlüsselte Kopie auf dem Server – keiner der beiden Teile öffnet allein etwas, und Abmelden löscht beide. Die Suche baut ihren Index im Browser.</>,
        <>The web app decrypts in your browser (OpenPGP.js). The unlocked keys live only in the tab's memory. So that a reload does not ask for the password again, a random tab key is kept in the browser's session storage and a copy encrypted with it on the server – neither part opens anything alone, and signing out deletes both. Search builds its index in the browser.</>,
      )}</p>

      <h3>{L("3.4 Mail-Apps", "3.4 Mail apps")}</h3>
      <p>{L(
        <>Mail-Apps sprechen kein OpenPGP. Deshalb entsperrt der Server dein Postfach mit dem App-Passwort für die Dauer der Verbindung und hält den Schlüssel so lange im Arbeitsspeicher. Wer vollen Zero-Access-Schutz will, schaltet Mail-Apps für sein Konto ab.</>,
        <>Mail apps do not speak OpenPGP. So the server unlocks your mailbox with the app password for the length of the connection and holds the key in memory for that time. If you want full zero-access protection, turn mail apps off for your account.</>,
      )}</p>

      <h3>{L("3.5 Ende-zu-Ende-Versand", "3.5 End-to-end sending")}</h3>
      <ul>
        <li>{L(
          <><b>Schlüsselsuche.</b> Beim Schreiben sucht der Server für jede Adresse einen öffentlichen Schlüssel: bei unseren eigenen Nutzerinnen und Nutzern, per WKD bei der Domain des Empfängers und unter den Schlüsseln, die du selbst importiert hast. Der Server fragt, nicht dein Browser – so erfährt die Domain des Empfängers deine IP-Adresse nicht.</>,
          <><b>Key lookup.</b> While you write, the server looks for a public key for every address: among our own users, via WKD at the recipient's domain and among the keys you imported yourself. The server asks, not your browser – so the recipient's domain does not learn your IP address.</>,
        )}</li>
        <li>{L(
          <><b>PGP/MIME.</b> Haben alle Empfänger einen Schlüssel, signiert und verschlüsselt dein Browser die Nachricht samt Betreff (geschützte Kopfzeilen) und Anhängen; die Anhänge kommen dabei nie unverschlüsselt auf den Server. Fehlt ein Schlüssel, wählst du vor dem Senden: mit Passwort schützen, normal senden oder den Empfänger entfernen. Ohne deine Wahl wird nichts herabgestuft.</>,
          <><b>PGP/MIME.</b> When every recipient has a key, your browser signs and encrypts the message including the subject (protected headers) and attachments; the attachments never reach the server unencrypted. When a key is missing, you choose before sending: protect with a password, send normally or remove the recipient. Nothing is downgraded without your choice.</>,
        )}</li>
        <li>{L(
          <><b>Passwortgeschützte Nachrichten.</b> Dein Browser verschlüsselt die Nachricht mit einem Passwort, das du dem Empfänger auf anderem Weg mitteilst. Der Empfänger bekommt einen Link, entschlüsselt im Browser und kann einmal verschlüsselt antworten. Das Passwort braucht mindestens 10 Zeichen und nach einer groben Schätzung etwa 50 Bit Stärke (Wiederholungen und Folgen wie „aaa“ oder „123“ zählen kaum); schwächere nimmt die App nicht an. Die Nachricht läuft nach höchstens 28 Tagen ab, und nach wenigen falschen Versuchen (Standard: 5) ist der Link gesperrt.</>,
          <><b>Password-protected messages.</b> Your browser encrypts the message with a password that you give the recipient another way. The recipient gets a link, decrypts in the browser and can reply once, encrypted. The password needs at least 10 characters and about 50 bits of strength by a rough estimate (repeats and runs such as “aaa” or “123” count for little); the app does not accept weaker ones. The message expires after 28 days at most, and after a few wrong attempts (default: 5) the link is locked.</>,
        )}</li>
        <li>{L(
          <><b>Autocrypt und WKD.</b> Deine ausgehenden E-Mails tragen deinen öffentlichen Schlüssel im Autocrypt-Kopfeintrag, und andere Anbieter finden ihn per WKD. Beides kannst du abschalten. Der Schlüssel trägt deine Anmeldeadresse als Benutzer-ID. Liegt deine Adresse auf uplance.cloud oder uplance.email, trägt er auch die gekoppelte Adresse (name@uplance.cloud und name@uplance.email); dein Browser fügt sie mit deinem privaten Schlüssel hinzu, wenn du dein Postfach das nächste Mal in der Web-App entsperrst. Der Server prüft die Unterschrift und dass sich sonst nichts am Schlüssel ändert, auch nicht Ablaufdatum, Verwendungszweck oder Algorithmen. Weitere Adressen, Identitäten auf eigenen Domains und versteckte Adressen kommen nie in den Schlüssel, damit sie nicht über denselben Fingerabdruck mit deinem Konto verknüpft werden. Veröffentlicht wird je Adresse nur ihre eigene Benutzer-ID.</>,
          <><b>Autocrypt and WKD.</b> Your outgoing mail carries your public key in an Autocrypt header, and other providers find it via WKD. You can turn both off. The key carries your sign-up address as a user ID. If your address is on uplance.cloud or uplance.email, the key also carries the paired address (name@uplance.cloud and name@uplance.email); your browser adds it with your private key the next time you unlock your mailbox in the web app. The server checks the signature and that nothing else about the key changes, including its expiry, usage flags and algorithms. Other addresses, identities on your own domains and hide-my-email aliases never go into the key, so the same fingerprint does not link them to your account. Each address is published with its own user ID only.</>,
        )}</li>
        <li>{L(
          <><b>Von versteckten Adressen</b> wird nicht signiert und nicht an deinen eigenen Schlüssel verschlüsselt, damit nichts in der Nachricht die Adresse mit deinem Konto verknüpft.</>,
          <><b>From hide-my-email aliases</b> messages are not signed and not encrypted to your own key, so that nothing in the message ties the alias to your account.</>,
        )}</li>
        <li>{L(
          <><b>Eingehende PGP-Nachrichten</b> entschlüsselt und prüft die Web-App; eine Signatur gilt nur dann als geprüft, wenn sie zum angezeigten Absender passt.</>,
          <><b>Incoming PGP messages</b> are decrypted and verified by the web app; a signature counts as verified only when it matches the sender shown.</>,
        )}</li>
      </ul>

      <h3 id="wp-sees">{L("3.6 Was der Server sieht – und was nicht", "3.6 What the server sees – and what it does not")}</h3>
      <Table
        label={de ? "Was der Server sieht" : "What the server sees"}
        head={de ? ["Bereich", "Der Server sieht", "Der Server sieht nicht"] : ["Area", "The server sees", "The server does not see"]}
        rows={[
          [
            L("Gespeicherte E-Mails", "Stored mail"),
            L("Absender und Empfänger (Umschlag sowie Von, An, Cc), Datum, Größe, Ordner, Markierungen, Kennungen für Antwortverläufe, ob es Anhänge gibt",
              "Sender and recipients (envelope and From, To, Cc), date, size, folder, flags, threading IDs, whether there are attachments"),
            L("Betreff, Text, Anhänge", "Subject, body, attachments"),
          ],
          [
            L("Eingang unverschlüsselter E-Mails", "Incoming unencrypted mail"),
            L("Den vollständigen Inhalt, kurz im Arbeitsspeicher (Spam-Prüfung, Filter, Weiterleitung), bevor er versiegelt wird",
              "The full content, briefly in memory (spam check, filters, forwarding), before it is sealed"),
            L("Danach nur noch die Metadaten wie oben", "Afterwards only the metadata above"),
          ],
          [
            L("Normal senden (Empfänger ohne Schlüssel)", "Sending normally (recipients without a key)"),
            L("Den vollständigen Inhalt, bis die E-Mail zugestellt ist (Versandwarteschlange), ebenso bei geplantem Versand",
              "The full content until the message is delivered (send queue), also for scheduled sends"),
            L("Die Kopie in deinem Ordner „Gesendet“ (versiegelt)", "The copy in your Sent folder (sealed)"),
          ],
          [
            L("Ende-zu-Ende-Versand", "End-to-end sending"),
            L("Umschlag (alle Empfänger, auch Bcc), äußere Von-, An- und Cc-Zeilen, Kennungen, Größe, Zeitpunkt, Zahl der Schlüssel",
              "Envelope (every recipient, Bcc too), outer From, To and Cc lines, IDs, size, time, number of keys"),
            L("Betreff, Text, Anhänge, Dateinamen", "Subject, body, attachments, file names"),
          ],
          [
            L("Passwort­geschützte Nachricht", "Password-protected message"),
            L("Absender, Empfänger, Größe, Ablaufdatum, Passworthinweis, wann ein Link geöffnet oder beantwortet wurde, Fehlversuche",
              "Sender, recipients, size, expiry, password hint, when a link was opened or answered, wrong attempts"),
            L("Passwort, Inhalt, Anhänge, Inhalt der Antwort", "Password, content, attachments, content of the reply"),
          ],
          [
            L("Schlüsselsuche", "Key lookup"),
            L("Welche Adresse du nachschlägst", "Which address you look up"),
            L("Deine IP-Adresse gegenüber der Domain des Empfängers (sie sieht unseren Server)", "Your IP address towards the recipient's domain (it sees our server)"),
          ],
          [
            L("Web-App", "Web app"),
            L("Dass eine versiegelte Nachricht abgerufen wird; beim Anmelden den aus deinem Passwort abgeleiteten Anmeldeschlüssel (gespeichert wird nur seine Prüfsumme)",
              "That a sealed message is fetched; at sign-in the sign-in key derived from your password (only its hash is stored)"),
            L("Dein Passwort, deine privaten Schlüssel, den entschlüsselten Inhalt", "Your password, your private keys, the decrypted content"),
          ],
          [
            L("Mail-Apps (IMAP, SMTP, DAV)", "Mail apps (IMAP, SMTP, DAV)"),
            L("Während der Verbindung: das App-Passwort, den entsperrten Schlüssel und alles, was die App liest oder sendet",
              "During the connection: the app password, the unlocked key and everything the app reads or sends"),
            L("Dein Kontopasswort", "Your account password"),
          ],
          ...(sealedDav ? [
            [
              L("Kontakte und Kalender", "Contacts and calendars"),
              L("Die Namen der Adressbücher und Kalender in ihren Adressen (manche Apps nehmen dafür den Anzeigenamen), Farbe und Reihenfolge; je Eintrag Dateiname, Kennung (UID), Art, Größe, Anlage- und Änderungszeit; Zahl der Einträge, belegter Speicher, gelöschte Einträge (90 Tage). Bei einer Mail-App (CardDAV/CalDAV) den Inhalt, solange sie arbeitet; den entsperrten Schlüssel bis zu 2 Minuten nach der letzten Anfrage",
                "The names of address books and calendars in their URLs (some apps use the display name there), colour and order; per entry its file name, ID (UID), type, size, creation and change time; the number of entries, storage used, deleted entries (90 days). With a mail app (CardDAV/CalDAV) the content while it works; the unlocked key for up to 2 minutes after the last request"),
              L("Namen, Anschriften, Telefonnummern, Termine, Notizen und die Namen der Adressbücher und Kalender (versiegelt)",
                "Names, addresses, phone numbers, events, notes and the names of address books and calendars (sealed)"),
            ],
            [
              L("Einstellungen (heute)", "Settings (today)"),
              L(<>Alles: Sie werden heute <b>lesbar</b> gespeichert{ram ? " (auf dem verschlüsselten Datenträger)" : ""}.</>,
                <>Everything: they are stored <b>readable</b> today{ram ? " (on the encrypted volume)" : ""}.</>),
              "–",
            ],
          ] : [[
            L("Kontakte, Kalender, Einstellungen (heute)", "Contacts, calendars, settings (today)"),
            L(<>Alles: Sie werden heute <b>lesbar</b> gespeichert{ram ? " (auf dem verschlüsselten Datenträger)" : ""}. Die Versiegelung ist geplant (Abschnitt 10).</>,
              <>Everything: they are stored <b>readable</b> today{ram ? " (on the encrypted volume)" : ""}. Sealing them is planned (section 10).</>),
            "–",
          ]]),
          [
            L("Versteckte Adressen", "Hide-my-email aliases"),
            L("Zu welchem Konto eine Adresse gehört (nötig für die Zustellung), deine Bezeichnung, wie viele E-Mails sie bekommt. Die Verwaltungsoberfläche zeigt die Zuordnung auch dem Team nicht; der Betreiber kann sie technisch herstellen.",
              "Which account an alias belongs to (needed for delivery), your label, how much mail it gets. The admin interface does not show the link to the team either; the operator can technically make it."),
            L("– (für die Menschen, denen du schreibst, bleibt die Adresse unverknüpft)", "– (for the people you write to, the alias stays unlinked)"),
          ],
          [
            L("Support-Anfragen", "Support requests"),
            L("Alles: Support-Anfragen sind absichtlich nicht versiegelt, damit unser Team sie lesen und beantworten kann",
              "Everything: support requests are deliberately not sealed so that our team can read and answer them"),
            "–",
          ],
          [
            L("Bezahlte Pläne und Unterstützung", "Paid plans and support payments"),
            L("Stripe-Kennungen, Plan, Beträge und Zeitpunkte, nie Karten- oder Kontodaten. Daraus erstellt der Server für den Inhaber die Buchhaltung: monatliche Buchungslisten mit Stripe-Kennung, Produkt und Beträgen, ohne Namen und E-Mail-Adressen",
              "Stripe IDs, plan, amounts and times, never card or account details. From them the server builds the owner's bookkeeping: monthly journals with Stripe ID, product and amounts, without names or e-mail addresses"),
            "–",
          ],
          [
            L("Push-Benachrichtigungen", "Push notifications"),
            L("Absender und Betreff neuer E-Mails, die verschlüsselt an dein Gerät gehen; mit der Einstellung „Nur ‚Neue Nachricht‘“ nur diesen Text",
              "Sender and subject of new mail, sent encrypted to your device; with the setting “Only ‘New message’” just that text"),
            "–",
          ],
        ]}
      />

      {/* 4 ─────────────────────────────────────────────────────────────── */}
      <H2 n={4} lang={lang} />
      <ul>
        <li>{L(
          <><b>Strenge Content-Security-Policy.</b> Skripte kommen nur von unserem eigenen Server, Inline-Skripte nur, wenn ihr Hash fest erlaubt ist; Cloudflare Turnstile wird nur auf der Registrierungsseite geladen, und erst, wenn du mit der Registrierung beginnst. Bilder kommen nur von uns selbst, Schriften liegen auf unserem Server, und keine fremde Seite kann die App einbetten.</>,
          <><b>A strict Content Security Policy.</b> Scripts come only from our own server, inline scripts only when their hash is allowed; Cloudflare Turnstile is loaded on the sign-up page only, and only once you start signing up. Images come only from us, fonts are on our server, and no other site can embed the app.</>,
        )}</li>
        <li>{L(
          <><b>Trusted Types.</b> In Browsern, die Trusted Types unterstützen, nimmt die App HTML und Skript-Adressen nur über fest benannte Richtlinien an, die jeweils einem Modul gehören. Code, der den Sanitizer umgeht, kann kein HTML in die App schreiben – wichtig, weil im selben Dokument deine entsperrten Schlüssel liegen.</>,
          <><b>Trusted Types.</b> In browsers that support Trusted Types, the app accepts HTML and script URLs only through fixed, named policies, each owned by one module. Code that skips the sanitizer cannot write HTML into the app – which matters because your unlocked keys live in the same document.</>,
        )}</li>
        <li>{L(
          <><b>Abgeschottete Nachrichten.</b> E-Mail-HTML wird mit DOMPurify unter einer strengen Positivliste bereinigt und in einem eigenen Rahmen ohne Skripte und ohne Zugriff auf die App angezeigt. Dieser Rahmen hat eine eigene Policy und kann nichts nachladen, nicht einmal von unserem Server.</>,
          <><b>Isolated messages.</b> Mail HTML is cleaned by DOMPurify under a strict allow-list and shown in a frame of its own, without scripts and without access to the app. That frame has its own policy and cannot load anything, not even from our server.</>,
        )}</li>
        <li>{L(
          <><b>Bilder und Tracker.</b> Externe Bilder bleiben blockiert, bis du „Bilder laden“ wählst. Dann holt die App sie über unseren Bild-Proxy, mit signierten Links, die an deine Sitzung gebunden sind – der Absender sieht unseren Server, nicht deine IP-Adresse. Tracking-Pixel werden entfernt, Tracking-Parameter (etwa utm_*, fbclid, gclid) aus Links gestrichen, und CSS-Hintergrundbilder bleiben immer blockiert.</>,
          <><b>Images and trackers.</b> Remote images stay blocked until you choose “Load images”. The app then fetches them through our image proxy, with signed links bound to your session – the sender sees our server, not your IP address. Tracking pixels are removed, tracking parameters (such as utm_*, fbclid, gclid) are stripped from links, and CSS background images always stay blocked.</>,
        )}</li>
        <li>{L(
          <><b>Ungefährliche Anhänge.</b> Anhänge bekommen einen neutralen Dateityp (außer PNG, JPEG, GIF, WebP und PDF), damit der Browser keinen aktiven Inhalt daraus ausführt.</>,
          <><b>Harmless attachments.</b> Attachments get a neutral file type (except PNG, JPEG, GIF, WebP and PDF), so the browser runs no active content from them.</>,
        )}</li>
        <li>{L(
          <><b>Weitere Schichten.</b> HSTS, CSRF-Schutz für jede ändernde Anfrage, Referrer-Policy „no-referrer“, Cross-Origin-Opener-Policy, und Antworten der API sind als Seite wirkungslos. Das Sitzungs-Cookie trägt das Präfix „__Host-“: nur über HTTPS, fest an genau diese Adresse gebunden und für Skripte unsichtbar. Was der Browser blockiert, meldet er uns nur der Form nach – nie mit Inhalt, Adresse oder Suchbegriff.</>,
          <><b>More layers.</b> HSTS, CSRF protection on every request that changes something, Referrer-Policy “no-referrer”, Cross-Origin-Opener-Policy, and API responses are inert as pages. The session cookie carries the “__Host-” prefix: HTTPS only, bound to exactly this address and invisible to scripts. What the browser blocks is reported to us by shape only – never with content, an address or a query.</>,
        )}</li>
        <li>{L(
          <><b>Getrennte Zahlungsseite.</b> Bezahlt wird auf einer eigenen Adresse (pay.uplance.email), nie in der Web-App: Stripes Skript läuft nur dort, die App lädt es nie. Die App schickt dich mit einem einmaligen Link hin, der 15 Minuten gilt; sein Schlüssel steht hinter dem „#“ der Adresse und erreicht so keinen Server und keinen Referer. Die Zahlungsseite hat eine eigene, strenge Content-Security-Policy und keinen Zugriff auf Postfach, Schlüssel oder Anmeldung. Karten- und Kontodaten gibst du nur in Stripes Felder ein; Apple Pay und andere Wallets laufen ebenfalls über Stripe. Ob eine Zahlung durch ist, erfahren wir nur über signierte Webhooks von Stripe und lesen den Stand dann bei Stripe nach – die Adresse der Rückkehrseite allein beweist nichts. Über Tor wird nichts verkauft.</>,
          <><b>A separate payment page.</b> You pay on an address of its own (pay.uplance.email), never in the web app: Stripe's script runs only there, the app never loads it. The app sends you there with a single-use link valid for 15 minutes; its key sits after the “#” in the address, so it reaches no server and no referrer. The payment page has its own strict Content Security Policy and no access to your mailbox, keys or sign-in. You enter card and account details only in Stripe's fields; Apple Pay and other wallets also run through Stripe. Whether a payment went through we learn only from signed webhooks from Stripe and then read the state at Stripe – the return page's address alone proves nothing. Nothing is sold over Tor.</>,
        )}</li>
      </ul>

      {/* 5 ─────────────────────────────────────────────────────────────── */}
      <H2 n={5} lang={lang} />
      <ul>
        <li>{L(
          <><b>Nur verschlüsselt.</b> Die Web-App läuft ausschließlich über HTTPS mit HSTS (ein Jahr), mit TLS 1.3 (mindestens TLS 1.2). IMAP und SMTP nehmen Anmeldungen nur über eine verschlüsselte Verbindung an.</>,
          <><b>Encrypted only.</b> The web app runs over HTTPS only, with HSTS (one year) and TLS 1.3 (TLS 1.2 at least). IMAP and SMTP accept sign-ins only over an encrypted connection.</>,
        )}</li>
        <li>{L(
          <><b>DNSSEC und DANE.</b> Unsere Zone ist mit DNSSEC signiert, und ein TLSA-Eintrag für den Mailserver lässt andere Server unser Zertifikat prüfen, ohne einer Zertifizierungsstelle vertrauen zu müssen. Beim Versand prüft unser Server DANE beim Empfänger: Hat er gültige TLSA-Einträge, liefern wir nur verschlüsselt an das passende Zertifikat aus und stufen nie herab.</>,
          <><b>DNSSEC and DANE.</b> Our zone is signed with DNSSEC, and a TLSA record for the mail server lets other servers check our certificate without trusting a certificate authority. When sending, our server checks the recipient's DANE: if it has valid TLSA records, we deliver only encrypted, to the matching certificate, and never downgrade.</>,
        )}</li>
        <li>{L(
          <><b>MTA-STS und TLS-Berichte.</b> Wir veröffentlichen eine MTA-STS-Richtlinie, derzeit im Modus „testing“, und empfangen TLS-Berichte (TLS-RPT). Beim Versand beachtet unser Server die MTA-STS-Richtlinien der Empfänger.</>,
          <><b>MTA-STS and TLS reports.</b> We publish an MTA-STS policy, currently in “testing” mode, and receive TLS reports (TLS-RPT). When sending, our server follows the recipients' MTA-STS policies.</>,
        )}</li>
        <li>{L(
          <><b>SPF, DKIM, DMARC.</b> Ausgehende E-Mails sind mit DKIM signiert; eingehende prüfen wir mit SPF, DKIM und DMARC.</>,
          <><b>SPF, DKIM, DMARC.</b> Outgoing mail is DKIM-signed; incoming mail is checked with SPF, DKIM and DMARC.</>,
        )}</li>
        <li>{L(
          <><b>Keine Geräteadresse in E-Mails.</b> E-Mails, die du über uns versendest – per Web-App oder Mail-App –, enthalten deine IP-Adresse nicht.</>,
          <><b>No device address in mail.</b> Mail you send through us – from the web app or a mail app – does not contain your IP address.</>,
        )}</li>
        {info.onionHost && <li>{L(
          <><b>Zugang über Tor.</b> Die Web-App ist auch als Onion-Dienst erreichbar: <code className="wp-onion">http://{info.onionHost}</code>. Tor Browser bietet die Adresse auf unserer Seite von selbst an. Über Tor sieht unser Server keine IP-Adresse, nur eine Nummer für die Tor-Verbindung, die er nirgends speichert; Tor verschlüsselt die Verbindung bis zu uns.{ram ? " Der Schlüssel der Adresse liegt auf dem verschlüsselten Datenträger." : ""} Mail-Apps (IMAP, SMTP) erreichen uns nicht über Tor. Über den Onion-Dienst zeigen wir keine Angaben zum Betreiber; die Rechtstexte verlinken auf uplance.email.</>,
          <><b>Access over Tor.</b> The web app is also reachable as an onion service: <code className="wp-onion">http://{info.onionHost}</code>. Tor Browser offers the address on our site by itself. Over Tor our server sees no IP address, only a number for the Tor connection, which it stores nowhere; Tor encrypts the connection all the way to us.{ram ? " The address's key is on the encrypted volume." : ""} Mail apps (IMAP, SMTP) do not reach us over Tor. Over the onion service we show no operator details; the legal pages link to uplance.email.</>,
        )}</li>}
        <li>{L(
          <><b>Massenversand getrennt.</b> Konten, die wir für Rundschreiben freischalten, versenden über eigene Server-Adressen, die langsam aufgewärmt werden; persönliche E-Mails behalten so ihren guten Ruf. Jede solche E-Mail hat einen Abmeldelink mit einem Klick (RFC 8058). Abmeldungen speichern wir je Absender nur als mit einem geheimen Schlüssel gebildeten Hashwert, nie als Adresse.</>,
          <><b>Bulk mail kept apart.</b> Accounts we approve for newsletters send over server addresses of their own, which warm up slowly; personal mail keeps its good reputation that way. Every such mail has a one-click unsubscribe link (RFC 8058). Unsubscribes are stored per sender only as a hash made with a secret key, never as an address.</>,
        )}</li>
      </ul>

      {/* 6 ─────────────────────────────────────────────────────────────── */}
      <H2 n={6} lang={lang} />
      {ram ? (
        <ul>
          <li>{L(
            <><b>Standort.</b> Ein virtueller Server (KVM) der {HOSTER.de} in einem Rechenzentrum in Frankfurt am Main, der nur {BRAND} betreibt. 24fire verarbeitet Daten nur in unserem Auftrag (Art. 28 DSGVO).</>,
            <><b>Location.</b> A virtual server (KVM) of {HOSTER.en} in a data centre in Frankfurt am Main that runs nothing but {BRAND}. 24fire processes data only on our behalf (Art. 28 GDPR).</>,
          )}</li>
          <li>{L(
            <><b>Nur im Arbeitsspeicher.</b> Das Betriebssystem (Alpine Linux) startet bei jedem Boot frisch in den Arbeitsspeicher, und auch das Programm läuft von dort. Protokolle, temporäre Dateien und Verläufe gibt es nur im Arbeitsspeicher: Das Systemprotokoll ist ein kleiner Ringpuffer, der stündlich geleert wird und beim Neustart verschwindet. Es gibt keinen Swap. Der SSH-Zugang nimmt nur Schlüssel an und protokolliert nichts.</>,
            <><b>Memory only.</b> The operating system (Alpine Linux) starts fresh into memory at every boot, and the program runs from there too. Logs, temporary files and histories exist only in memory: the system log is a small ring buffer that is emptied every hour and is gone at reboot. There is no swap. SSH accepts keys only and logs nothing.</>,
          )}</li>
          <li>{L(
            <><b>Verschlüsselter Datenträger.</b> E-Mails, Datenbank und Einstellungen liegen auf einem LUKS2-Volume (AES-XTS mit 512 Bit, Argon2id). Den Schlüssel geben wir nach jedem Neustart von Hand ein; auf dem Server ist er nie gespeichert. Bis dahin ist der Dienst gesperrt – eingehende E-Mails warten beim Absender, der es tagelang erneut versucht.</>,
            <><b>Encrypted volume.</b> Mail, database and settings sit on a LUKS2 volume (AES-XTS with 512 bits, Argon2id). We type the key in by hand after every reboot; it is never stored on the server. Until then the service is locked – incoming mail waits at the sender, which keeps retrying for days.</>,
          )}</li>
          <li>{L(
            <><b>Manipulations-Wächter.</b> Taucht am laufenden Server neue Hardware auf – ein USB-Gerät, eine Festplatte, ein PCI-Gerät oder ein eingelegtes Medium –, löscht er sofort den Schlüssel des Datenträgers aus dem Arbeitsspeicher, stoppt den Dienst und benachrichtigt uns. Gelingt das Sperren nicht, schaltet er den Server hart aus.</>,
            <><b>Tamper watcher.</b> When new hardware appears on the running server – a USB device, a disk, a PCI device or an inserted medium –, it wipes the volume key from memory at once, stops the service and notifies us. If locking fails, it powers the server off hard.</>,
          )}</li>
          <li>{L(
            <><b>Signierte Releases.</b> Der Server startet nur Programmversionen, die mit unserem Release-Schlüssel signiert sind. Signatur, Prüfsumme und Version werden vor jedem Start geprüft, ältere Versionen abgelehnt. Antwortet eine neue Version nicht, kommt automatisch die vorige zurück.</>,
            <><b>Signed releases.</b> The server starts only program versions signed with our release key. Signature, hash and version are checked before every start, and older versions are refused. If a new version does not answer, the previous one is put back automatically.</>,
          )}</li>
          <li>{L(
            <><b>Sicherungen.</b> Täglich, und mit age verschlüsselt, bevor sie den Server verlassen – an Schlüssel, die nicht auf dem Server liegen. Auch ein kompromittierter Server kann alte Sicherungen deshalb nicht lesen. Sie liegen ebenfalls bei der {HOSTER.de}; wie lange, steht in Abschnitt 8.</>,
            <><b>Backups.</b> Daily, and encrypted with age before they leave the server – to keys that are not on the server. So even a compromised server cannot read old backups. They are also stored at {HOSTER.en}; for how long is in section 8.</>,
          )}</li>
          <li>{L(
            <><b>Netz.</b> Offen sind nur die Mail- und Web-Ports und SSH. Die Firewall protokolliert keine Verbindungen und der DNS-Resolver keine Anfragen.</>,
            <><b>Network.</b> Only the mail and web ports and SSH are open. The firewall logs no connections and the DNS resolver no queries.</>,
          )}</li>
          <li>{L(
            <><b>Überwachung.</b> Ein externer Dienst prüft jede Minute die Web-App und die Mail-Ports 25, 465 und 993. Die Verfügbarkeit steht auf der <PageLink to="/status">Statusseite</PageLink>; dein Browser kontaktiert dafür keinen fremden Dienst.</>,
            <><b>Monitoring.</b> An external service checks the web app and the mail ports 25, 465 and 993 every minute. Availability is on the <PageLink to="/status">status page</PageLink>; your browser contacts no other service for it.</>,
          )}</li>
        </ul>
      ) : (
        <p>{L(
          <>Der Mailserver läuft auf einem Server der {HOSTER.de} in einem Rechenzentrum in Deutschland. Sicherungen werden täglich mit age verschlüsselt, bevor sie den Server verlassen, an Schlüssel, die nicht auf dem Server liegen. Die Verfügbarkeit steht auf der <PageLink to="/status">Statusseite</PageLink>.</>,
          <>The mail server runs on a server of {HOSTER.en} in a data centre in Germany. Backups are encrypted daily with age before they leave the server, to keys that are not on the server. Availability is on the <PageLink to="/status">status page</PageLink>.</>,
        )}</p>
      )}

      {/* 7 ─────────────────────────────────────────────────────────────── */}
      <H2 n={7} lang={lang} />
      <p>{L(
        "Wer den Dienst betreibt, ist von den Kundinnen und Kunden getrennt: Jedes Teammitglied hat genau eine Rolle, und jede Rolle hat nur die Rechte, die ihre Aufgabe verlangt.",
        "The people who run the service are separate from its customers: every team member has exactly one role, and every role has only the rights its task needs.",
      )}</p>
      <Table
        label={de ? "Rollen im Team" : "Team roles"}
        head={de ? ["Rolle", "Aufgabe", "Darf und sieht"] : ["Role", "Task", "May do and see"]}
        rows={[
          [
            L("Inhaber", "Owner"),
            L("Verantwortet den Dienst; genau eine Person", "Responsible for the service; exactly one person"),
            L("Alles; vergibt als Einziger die Admin-Rolle und übergibt die Inhaberschaft (nur an ein Konto mit Zwei-Faktor-Anmeldung); sieht als Einziger die Buchhaltung",
              "Everything; the only one who gives the admin role and hands ownership over (only to an account with two-factor sign-in); the only one who sees the bookkeeping"),
          ],
          [
            L("Admin", "Admin"),
            L("Technischer Betrieb", "Technical operation"),
            L("Plattform-Domains, Tarife, Abrechnung (Plan von Hand setzen, Widerruf erfassen), Einstellungen, Sicherungen, Diagnose, Neuigkeiten und Status, Rechtstexte, Prüfprotokoll, Konten unterhalb von Admin",
              "Platform domains, plans, billing (setting a plan by hand, entering a withdrawal), settings, backups, diagnostics, news and status, legal pages, the audit log, accounts below admin"),
          ],
          [
            L("Moderation", "Moderator"),
            L("Spam und Missbrauch", "Spam and abuse"),
            L("Zurückgehaltene ausgehende E-Mails freigeben oder ablehnen – dabei nur Verkehrsdaten (Absender, Zahl und Domains der Empfänger, Größe, Zeit, Prüfergebnis), den Inhalt nur mit Erlaubnis des Absenders –, Versandsperren, Versandwarteschlange (ohne Betreff), Zustellprotokoll, Weiterleitungsprüfungen, Kundenkonten sperren",
              "Approve or reject held outgoing mail – traffic data only (sender, number and domains of recipients, size, time, check result), the content only with the sender's permission –, sending suspensions, the send queue (without subjects), the delivery log, forward reviews, suspending customer accounts"),
          ],
          [
            L("Support", "Support"),
            L("Kundensupport", "Customer support"),
            L("Support-Anfragen, Konten nachschlagen (Adressen, Kontonummer, Status, Speicher, Tarif, ob die Zwei-Faktor-Anmeldung aktiv ist, Aktivitätsprotokoll), auf deine Bitte Passwort oder Zwei-Faktor-Anmeldung zurücksetzen",
              "Support requests, looking accounts up (addresses, account number, status, storage, plan, whether two-factor sign-in is on, activity log), resetting your password or two-factor sign-in at your request"),
          ],
        ]}
      />
      <ul>
        <li>{L(
          <><b>Rangfolge.</b> Inhaber vor Admin vor Moderation und Support vor Kundschaft. Wer an einem fremden Konto etwas ändert – sperren, löschen, zurücksetzen, Rolle ändern –, braucht einen höheren Rang. Support und Moderation handeln also nur an Kundenkonten.</>,
          <><b>Ranks.</b> Owner above admin above moderator and support above customers. Changing someone else's account – suspending, deleting, resetting, changing the role – needs a higher rank. So support and moderators act only on customer accounts.</>,
        )}</li>
        <li>{L(
          <><b>Auch E-Mails folgen dem Rang.</b> Zurückgehaltene E-Mails, Warteschlange und Prüfungen zeigen nur E-Mails von Konten, für die man handeln darf. Ausnahme: E-Mails von versteckten Adressen sieht jede Moderation, sonst würde die Auswahl verraten, wem die Adresse gehört.</>,
          <><b>Mail follows the rank too.</b> Held mail, the queue and reviews show only mail of accounts one may act on. The exception is mail from hide-my-email aliases: every moderator sees it, because otherwise the selection would reveal whose alias it is.</>,
        )}</li>
        <li>{L(
          <><b>Einblick nur mit Erlaubnis.</b> Hält die automatische Prüfung eine ausgehende E-Mail zurück, fragen wir den Absender, ob die Moderation den Inhalt (Betreff, Empfänger, höchstens 1.000 Zeichen Text, Anhangsnamen) ansehen darf; er kann die E-Mail stattdessen zurückziehen. Jeder Blick in den Inhalt steht im Prüfprotokoll. Solange eine E-Mail zurückgehalten ist, zeigt auch das Zustellprotokoll ihre Empfänger nur als „…@domain“.</>,
          <><b>A look only with permission.</b> If the automated check holds back an outgoing message, we ask the sender whether moderation may look at the content (subject, recipients, at most 1,000 characters of text, attachment names); the sender may withdraw the message instead. Every look at the content is in the audit log. While a message is held, the delivery log also shows its recipients only as “…@domain”.</>,
        )}</li>
        <li>{L(
          <><b>Begründung und Einspruch.</b> Halten wir eine E-Mail zurück, sperren den Versand oder schränken ein Konto ein, bekommst du eine Mitteilung in der App und im Postfach: was wir entschieden haben, warum, nach welcher Regel und ob automatisierte Mittel beteiligt waren. Gegen jede Entscheidung kannst du Einspruch einlegen; ihn prüft ein Mensch.</>,
          <><b>Reasons and appeal.</b> If we hold a message, block sending or restrict an account, you get a notice in the app and in your mailbox: what we decided, why, under which rule and whether automated means were involved. You can appeal every decision; a human reviews the appeal.</>,
        )}</li>
        <li>{L(
          <><b>Domains bleiben bei Admins.</b> Der Support setzt keine Passwörter von Konten zurück, die eine eigene Domain besitzen oder verwalten.</>,
          <><b>Domains stay with admins.</b> Support does not reset the passwords of accounts that own or administer a domain.</>,
        )}</li>
        <li>{L(
          <><b>Nachvollziehbar.</b> Keine dieser Rollen kann in der App versiegelte E-Mails lesen. Jede Änderung, die unser Team an einem Konto vornimmt, auch jede Rollenänderung, steht 12 Monate im Prüfprotokoll. Zum technischen Zugriff auf den Server siehe Abschnitt 9.</>,
          <><b>Accountable.</b> None of these roles can read sealed mail in the app. Every change our team makes to an account, every role change included, stays in the audit log for 12 months. For technical access to the server, see section 9.</>,
        )}</li>
      </ul>

      {/* 8 ─────────────────────────────────────────────────────────────── */}
      <H2 n={8} lang={lang} />
      <p>{L(
        "Die Fristen in dieser Tabelle sind die eingestellten Standardwerte. Ändern wir eine, passen wir dieses Papier und die Datenschutzerklärung an.",
        "The periods in this table are the configured defaults. If we change one, we update this paper and the privacy policy.",
      )}</p>
      <Table
        label={de ? "Speicherdauer" : "Retention"}
        head={de ? ["Daten", "Inhalt", "Wie lange"] : ["Data", "Content", "How long"]}
        rows={[
          ...(ram ? [[
            L("System­protokoll des Servers", "Server system log"),
            L("Technische Meldungen, ohne IP-Adressen", "Technical messages, without IP addresses"),
            L("Nur im Arbeitsspeicher, stündlich geleert, weg beim Neustart", "In memory only, emptied hourly, gone at reboot"),
          ]] : []),
          [
            L("Zustell­protokoll", "Delivery log"),
            L("Zeitpunkt, Absender- und Empfängeradresse, Message-ID, Größe, beteiligte Mailserver, Ergebnis", "Time, sender and recipient address, Message-ID, size, mail servers involved, result"),
            L("7 Tage", "7 days"),
          ],
          [
            L("Aktivitäts­protokoll", "Activity log"),
            L("Anmeldungen über Web, IMAP, SMTP und CalDAV/CardDAV, auch Fehlversuche, mit Zeitpunkt, Verfahren und Browser- bzw. App-Kennung; Sicherheitsänderungen",
              "Sign-ins via web, IMAP, SMTP and CalDAV/CardDAV, failed ones too, with time, method and browser or app identifier; security changes"),
            L("90 Tage", "90 days"),
          ],
          [
            L("Prüf­protokoll", "Audit log"),
            L("Sicherheitsrelevante Änderungen und Vorgänge des Teams", "Security-relevant changes and team actions"),
            L("12 Monate, auch nach einer Kontolöschung", "12 months, also after an account is deleted"),
          ],
          [
            L("Web-Sitzungen", "Web sessions"),
            L("Prüfsumme des Cookies, Beginn, letzte Aktivität, Browserkennung", "Cookie hash, start, last activity, browser identifier"),
            L("Bis zum Abmelden, höchstens 30 Tage ohne Aktivität", "Until sign-out, at most 30 days without activity"),
          ],
          [
            L("Zähler gegen Angriffe, Greylisting", "Attack counters, greylisting"),
            L("Anfragen je IP-Adresse, Konto und Kontonummer; einliefernde Mailserver", "Requests per IP address, account and account number; sending mail servers"),
            L("Nur im Arbeitsspeicher, nie auf dem Datenträger", "In memory only, never on disk"),
          ],
          [
            L("Versand­warte­schlange", "Send queue"),
            L("Ausgehende E-Mails an Empfänger ohne Verschlüsselung", "Outgoing mail to recipients without encryption"),
            L("Bis zur Zustellung; den Betreff nur, bis die Nachricht erledigt ist", "Until delivered; the subject only until the message is done"),
          ],
          [
            L("Passwort­geschützte Nachrichten", "Password-protected messages"),
            L("Die verschlüsselte Nachricht, Hinweis, Fehlversuche", "The encrypted message, hint, wrong attempts"),
            L("Bis zum Ablauf (1 bis 28 Tage, wählt der Absender) oder Widerruf", "Until expiry (1 to 28 days, chosen by the sender) or revocation"),
          ],
          [
            L("Support-Anfragen", "Support requests"),
            L("Nachrichten, Anhänge, Antworten, interne Notizen", "Messages, attachments, replies, internal notes"),
            L("12 Monate nach Abschluss, Spam 30 Tage, spätestens 24 Monate nach der letzten Nachricht", "12 months after they are solved, spam 30 days, at the latest 24 months after the last message"),
          ],
          [
            L("Sicherungs­kopien", "Backups"),
            L("Datenbank und alle E-Mails, verschlüsselt", "Database and all mail, encrypted"),
            L("Tägliche 7 Tage, wöchentliche 4 Wochen, monatliche 6 Monate", "Daily ones 7 days, weekly ones 4 weeks, monthly ones 6 months"),
          ],
          [
            L("DMARC- und TLS-Berichte", "DMARC and TLS reports"),
            L("Berichte anderer Mailanbieter über unsere Domains, mit Adressen sendender Mailserver", "Other providers' reports about our domains, with addresses of sending mail servers"),
            L("Ausgewertete Berichte 90 Tage", "Evaluated reports 90 days"),
          ],
          [
            L("Mitteilungen über Entscheidungen", "Decision notices"),
            L("Begründungen zu zurückgehaltenen E-Mails, Versandsperren und Einschränkungen", "Statements of reasons for held mail, sending blocks and restrictions"),
            L("400 Tage", "400 days"),
          ],
          [
            L("Abrechnung", "Billing"),
            L("Stripe-Kennungen, Plan, Preis, Status und Laufzeit; Rückbuchungen und Erstattungen; Zahlungsdaten liegen nur bei Stripe",
              "Stripe IDs, plan, price, status and term; chargebacks and refunds; payment details are only at Stripe"),
            L("Solange das Konto besteht; Rückbuchungen und Erstattungen ohne Kontobezug bis 2 Jahre; Rechnungen für die gesetzliche Frist",
              "While the account exists; chargebacks and refunds unlinked for up to 2 years; invoices for the statutory period"),
          ],
          [
            L("Freiwillige Unterstützung", "Voluntary support"),
            L("Betrag, Datum, Konto", "Amount, date, account"),
            L("Höchstens 2 Jahre, nach einer Kontolöschung ohne Kontobezug", "At most 2 years, without the account after it is deleted"),
          ],
          [
            L("Widerruf und Kündigung über die Formulare", "Withdrawal and cancellation forms"),
            L("Die Erklärung mit Zeitpunkt des Eingangs, als Nachweis", "The declaration with its time of receipt, as evidence"),
            L("3 Jahre", "3 years"),
          ],
          [
            L("Buchhaltung des Betreibers", "Operator bookkeeping"),
            L("Monatliche Buchungsliste und Übersicht aus den Stripe-Zahlungen: Datum, Stripe-Kennung, Produkt, Beträge; keine Namen oder E-Mail-Adressen",
              "Monthly journal and summary from the Stripe payments: date, Stripe ID, product, amounts; no names or e-mail addresses"),
            L("Gesetzliche Aufbewahrung (§ 147 AO): bis zum Ende des elften Jahres nach dem Jahr der Erstellung",
              "Statutory retention (§ 147 AO): until the end of the eleventh year after the year it was made"),
          ],
          [
            L("Gelöschte versteckte Adressen", "Deleted aliases"),
            L("Nur die Adresse selbst, ohne Bezug zu einem Konto", "Only the address itself, without any link to an account"),
            L("Dauerhaft, damit sie nie neu vergeben wird", "For good, so it is never handed out again"),
          ],
          [
            L("Dein Konto", "Your account"),
            L("Postfach, E-Mails, Kontakte, Kalender, Einstellungen, Sitzungen, App-Passwörter", "Mailbox, mail, contacts, calendars, settings, sessions, app passwords"),
            L("Bis du es löschst; Protokolle und Sicherungen laufen danach nach ihren Fristen ab", "Until you delete it; logs and backups then expire on their own schedule"),
          ],
          [
            L("IP-Adressen", "IP addresses"),
            L("Von Nutzerinnen und Nutzern: keine. Gespeichert werden nur Adressen von Mailservern – in den Received-Zeilen eingehender E-Mails und in DMARC-Berichten.",
              "Of users: none. Only addresses of mail servers are stored – in the Received lines of incoming mail and in DMARC reports."),
            L("Werden nicht gespeichert", "Not stored"),
          ],
        ]}
      />
      <p>{L(
        <>Die vollständige Aufstellung samt Rechtsgrundlagen steht in der <PageLink to="/datenschutz">Datenschutzerklärung</PageLink>.</>,
        <>The full list with legal bases is in the <PageLink to="/privacy">privacy policy</PageLink>.</>,
      )}</p>

      {/* 9 ─────────────────────────────────────────────────────────────── */}
      <H2 n={9} lang={lang} />
      <p>{L("Verschlüsselung schützt nicht vor allem. Das hier können wir nicht oder nur teilweise verhindern:", "Encryption does not protect against everything. This is what we cannot prevent, or only in part:")}</p>
      <ul>
        <li>{L(
          <><b>Metadaten.</b> Absender, Empfänger, Zeitpunkte und Größen muss der Server kennen, um E-Mails zuzustellen. Auch die Mailserver anderer Anbieter sehen sie.</>,
          <><b>Metadata.</b> The server has to know senders, recipients, times and sizes to deliver mail. Other providers' mail servers see them too.</>,
        )}</li>
        <li>{L(
          <><b>E-Mails ohne Ende-zu-Ende-Verschlüsselung.</b> Eine unverschlüsselt eingehende E-Mail ist beim Eingang kurz im Klartext im Arbeitsspeicher. Was du normal an Empfänger ohne Schlüssel sendest, liegt bis zur Zustellung lesbar in der Warteschlange und danach beim Anbieter des Empfängers.</>,
          <><b>Mail without end-to-end encryption.</b> An unencrypted incoming message is briefly in plaintext in memory when it arrives. What you send normally to recipients without a key is readable in the queue until delivered, and afterwards at the recipient's provider.</>,
        )}</li>
        <li>{L(
          <><b>Mail-Apps.</b> Solange eine Mail-App verbunden ist, hält der Server dein Postfach entsperrt.</>,
          <><b>Mail apps.</b> While a mail app is connected, the server keeps your mailbox unlocked.</>,
        )}</li>
        <li>{L(
          <><b>Ein kompromittierter Server.</b> Wer den laufenden Server übernimmt, sieht alles, was er in dieser Zeit verarbeitet: neu eingehende E-Mails vor dem Versiegeln, normale Sendungen, verbundene Mail-Apps. Weil die Web-App von unserem Server geladen wird, könnte er außerdem veränderten Code ausliefern. Gespeicherte versiegelte E-Mails bleiben ohne dein Passwort verschlossen, und alte Sicherungen kann er nicht lesen.</>,
          <><b>A compromised server.</b> Whoever takes over the running server sees everything it processes in that time: new incoming mail before it is sealed, normal sends, connected mail apps. Because the web app is loaded from our server, it could also serve altered code. Stored sealed mail stays locked without your password, and it cannot read old backups.</>,
        )}</li>
        {ram && <li>{L(
          <><b>Der Hosting-Anbieter.</b> Unser Server ist eine virtuelle Maschine. Wer den Host darunter betreibt, könnte den Arbeitsspeicher des laufenden Servers auslesen, samt Schlüssel des Datenträgers – von innen nicht erkennbar; der Manipulations-Wächter bemerkt nur neue Geräte. Verschlüsselter Datenträger und RAM-only-Betrieb schützen vor allem, solange der Server gesperrt oder ausgeschaltet ist. Eine Speicherverschlüsselung gegen den Host (AMD SEV-SNP) und einen geprüften Systemstart (Secure Boot) gibt es auf diesem Server nicht.</>,
          <><b>The hosting provider.</b> Our server is a virtual machine. Whoever runs the host underneath could read the running server's memory, including the volume key – undetectable from inside; the tamper watcher notices only new devices. The encrypted volume and running from memory protect above all while the server is locked or switched off. Memory encryption against the host (AMD SEV-SNP) and a verified boot (Secure Boot) are not available on this server.</>,
        )}</li>}
        <li>{L(
          <><b>Behördliche Anordnungen.</b> Gespeicherte versiegelte E-Mails könnten wir nur verschlüsselt herausgeben, IP-Adressen haben wir nicht. Was der Server im Klartext verarbeitet – unverschlüsselt eingehende E-Mails, normale Sendungen, Sitzungen von Mail-Apps –, könnte eine Anordnung für die Zukunft aber erfassen. Was wir erhalten, steht im <PageLink to="/transparenz">Transparenzbericht</PageLink>.</>,
          <><b>Orders from authorities.</b> Stored sealed mail we could only hand over encrypted, and we have no IP addresses. What the server processes in plaintext – unencrypted incoming mail, normal sends, mail app sessions – could, however, be covered by an order for the future. What we receive is in the <PageLink to="/transparency">transparency report</PageLink>.</>,
        )}</li>
        <li>{L(
          <><b>Konten ohne Schlüssel.</b> Ein Konto bekommt seinen Schlüssel bei der Registrierung oder bei der ersten vollständigen Anmeldung in der Web-App. Bis dahin werden eingehende E-Mails unversiegelt gespeichert: bei Postfächern, die unser Team oder die Verwaltung einer Domain angelegt hat, und bei älteren Konten, die sich bisher nur mit Mail-Apps angemeldet haben.</>,
          <><b>Accounts without a key.</b> An account gets its key at sign-up or at its first complete sign-in to the web app. Until then incoming mail is stored unsealed: for mailboxes created by our team or by whoever administers a domain, and for older accounts that have so far only signed in with mail apps.</>,
        )}</li>
        <li>{L(
          <><b>Unversiegelte Bereiche.</b> {sealedDav ? "Einstellungen" : "Kontakte, Kalender, Einstellungen"} (auch Signaturen und Filterregeln), Support-Anfragen und die Buchhaltung des Betreibers sind heute lesbar gespeichert{ram ? ", auf dem verschlüsselten Datenträger" : ""}. Versteckte Adressen kann der Betreiber technisch deinem Konto zuordnen.</>,
          <><b>Unsealed areas.</b> {sealedDav ? "Settings" : "Contacts, calendars, settings"} (signatures and filter rules too), support requests and the operator's bookkeeping are stored readable today{ram ? ", on the encrypted volume" : ""}. The operator can technically link aliases to your account.</>,
        )}</li>
        {sealedDav && <li>{L(
          <><b>Kontakte und Kalender.</b> Versiegelt bleiben Kennungen, Dateinamen, Größen und Zeiten sichtbar (Abschnitt 4). Eine Einladung trägt in jedem Kalender dieselbe Kennung: Haben mehrere Konten bei uns denselben Termin, kann der Server das erkennen. Konten ohne Schlüssel bleiben unversiegelt, und Sicherungskopien von vor der Versiegelung enthalten Kontakte und Kalender noch lesbar, bis sie nach spätestens 6 Monaten ablaufen.</>,
          <><b>Contacts and calendars.</b> Sealed, their IDs, file names, sizes and times stay visible (section 4). An invitation has the same ID in every calendar: when several of our accounts have the same event, the server can tell. Accounts without a key stay unsealed, and backups from before sealing still hold contacts and calendars readable until they expire after 6 months at the latest.</>,
        )}</li>}
        <li>{L(
          <><b>Spam-Lernen.</b> Der lernende Spamfilter speichert je Konto Prüfsummen von Wörtern aus den E-Mails, die du als Spam oder erwünscht markierst. Das ist kein Klartext, kann aber verraten, welche Wörter darin vorkamen.</>,
          <><b>Spam learning.</b> The learning spam filter keeps, per account, hashes of words from the mail you mark as spam or not spam. That is not plaintext, but it can reveal which words occurred.</>,
        )}</li>
        <li>{L(
          <><b>Ältere Sicherungen.</b> Gelöschte Daten können bis zum Ende des Sicherungszyklus in Sicherungskopien stehen. Kopien aus der Zeit vor November 2026 können noch IP-Adressen aus früheren Protokollen enthalten; sie laufen spätestens nach 6 Monaten ab.</>,
          <><b>Older backups.</b> Deleted data can remain in backups until the end of the backup cycle. Copies from before November 2026 may still contain IP addresses from older logs; they expire after 6 months at the latest.</>,
        )}</li>
        <li>{L(
          <><b>Dein Gerät und dein Passwort.</b> Ist dein Gerät oder Browser kompromittiert, hilft keine Verschlüsselung. Verlierst du Passwort und Wiederherstellungsschlüssel, können auch wir deine E-Mails nicht wiederherstellen.</>,
          <><b>Your device and your password.</b> If your device or browser is compromised, no encryption helps. If you lose both your password and your recovery key, we cannot recover your mail either.</>,
        )}</li>
      </ul>

      {/* 10 ────────────────────────────────────────────────────────────── */}
      <H2 n={10} lang={lang} />
      <p>{L(
        "Diese Punkte sind noch nicht live. Bis sie es sind, gilt die Beschreibung in den Abschnitten oben.",
        "These items are not live yet. Until they are, the description in the sections above applies.",
      )}</p>
      <ul className="wp-roadmap">
        {!sealedDav && <li>
          <span className="wp-chip">{L("In Arbeit", "In progress")}</span>
          <span>{L(
            <><b>Versiegelte Kontakte und Kalender.</b> Heute werden sie lesbar gespeichert; künftig werden sie wie E-Mails mit dem Schlüssel deines Kontos versiegelt, und die Web-App ver- und entschlüsselt sie selbst. Die Technik dafür ist gebaut, eingeschaltet ist sie noch nicht.</>,
            <><b>Sealed contacts and calendars.</b> Today they are stored readable; they will be sealed with your account's key, like mail, and the web app will encrypt and decrypt them itself. The technology is built but not switched on yet.</>,
          )}</span>
        </li>}
        <li>
          <span className="wp-chip">{L("In Arbeit", "In progress")}</span>
          <span>{L(
            <><b>Senden an internationale Adressen (SMTPUTF8).</b> E-Mails von Adressen mit Umlauten oder anderen Schriftzeichen vor dem @ kommen seit v1.6.0 an; an solche Adressen senden kannst du noch nicht.</>,
            <><b>Sending to international addresses (SMTPUTF8).</b> Mail from addresses with accented letters or other scripts before the @ arrives since v1.6.0; sending to such addresses is not possible yet.</>,
          )}</span>
        </li>
        <li>
          <span className="wp-chip">{L("Geplant", "Planned")}</span>
          <span>{L(
            <><b>MTA-STS im Modus „enforce“.</b> Heute „testing“: Andere Server melden Probleme, liefern aber noch nicht zwingend nur verschlüsselt an uns aus.</>,
            <><b>MTA-STS in “enforce” mode.</b> Today “testing”: other servers report problems but are not yet required to deliver to us encrypted only.</>,
          )}</span>
        </li>
      </ul>

      {/* 11 ────────────────────────────────────────────────────────────── */}
      <H2 n={11} lang={lang} />
      <p>
        {L("Sicherheitslücken meldest du bitte vertraulich an ", "Please report security vulnerabilities confidentially to ")}
        {tr?.securityContact ? <SecurityContact to={tr.securityContact} /> : L(<>die im <PageLink to="/impressum">Impressum</PageLink> genannte Adresse</>, <>the address in the <PageLink to="/imprint">imprint</PageLink></>)}
        {L(". Die maschinenlesbaren Angaben stehen in ", ". The machine-readable details are in ")}
        <a href="/.well-known/security.txt" data-url={abs("/.well-known/security.txt")}>security.txt</a>.
      </p>
      <p>{L(
        <>Anfragen von Behörden und unsere Warrant Canary findest du im <PageLink to="/transparenz">Transparenzbericht</PageLink>, die Anbieterangaben im <PageLink to="/impressum">Impressum</PageLink> und alle Einzelheiten zur Verarbeitung personenbezogener Daten in der <PageLink to="/datenschutz">Datenschutzerklärung</PageLink>.</>,
        <>Requests from authorities and our warrant canary are in the <PageLink to="/transparency">transparency report</PageLink>, the provider details in the <PageLink to="/imprint">imprint</PageLink> and every detail on how personal data is processed in the <PageLink to="/privacy">privacy policy</PageLink>.</>,
      )}</p>

      <p className="legal-note">{L(
        "Dieses Whitepaper beschreibt v1.10.4, Stand November 2026. Ändert sich etwas, passen wir es an. Für die Verarbeitung personenbezogener Daten ist die Datenschutzerklärung maßgeblich.",
        "This whitepaper describes v1.10.4, as of November 2026. When something changes, we update it. For the processing of personal data, the privacy policy is authoritative.",
      )}</p>
    </>
  );
}

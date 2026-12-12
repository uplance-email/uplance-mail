// Email for small teams without per-user fees (/ratgeber/team-postfach-ohne-nutzergebuehr,
// /guides/team-email-no-per-user-fees). Uplance Mail: docs/BILLING.md
// "Plans" (price per account, team mailboxes share the storage, custom
// domains free, § 19 UStG), internal/domains (mailboxes with quotas, aliases
// with up to 20 targets, catch-all, domain administrators: admins.go),
// docs/E2EE.md (a mailbox's own key; a reset without the recovery key starts
// a new key generation). The others' prices from their official pages
// (sources below), as of December 2026, consistent with the comparison
// (i18n.ts). Microsoft 365's euro prices could not be confirmed from
// Microsoft's own pages, so none are quoted.
import type { ArticleModule } from "./types";

const SOURCES = [
  "https://workspace.google.com/intl/de/pricing.html",
  "https://www.microsoft.com/de-de/microsoft-365/business/compare-all-microsoft-365-business-products",
  "https://proton.me/business/plans",
  "https://proton.me/mail/pricing",
  "https://tuta.com/business",
];

export const article: ArticleModule = {
  en: {
    title: "Email for small teams without per-user fees",
    lead: "Most business email is priced per user. For a small team, a club or a family business, that adds up quickly, and every new colleague makes the bill bigger. This guide shows what per-user pricing really costs, what you get for it, and how team mailboxes work at one price per account.",
    sources: SOURCES,
    sections: [
      {
        id: "per-user",
        title: "How per-user pricing works",
        blocks: [
          { p: "With Google Workspace, Microsoft 365, Proton for Business or Tuta's business plans, you pay a monthly fee for each person who has a mailbox. As of December 2026, the entry plans cost:" },
          {
            table: {
              head: ["Provider", "Entry plan for teams", "Storage"],
              rows: [
                ["Google Workspace", "Business Starter: €6.80 per user a month plus tax, on an annual plan", "30 GB per user"],
                ["Google Workspace", "Business Standard: €13.60 per user a month plus tax, on an annual plan", "2 TB per user"],
                ["Microsoft 365", "Business plans priced per user a month (see Microsoft's current price list)", "Mailbox per user"],
                ["Proton", "Mail Essentials: $6.99 per user a month on a 12-month plan", "15 GB per user"],
                ["Tuta", "Essential: €6 per user a month, paid yearly, plus tax", "50 GB"],
                ["Uplance Mail", "Free: 0 € per account. Business: {bizMonth} a month or {bizYear} a year per account", "{freeSize} or {bizSize}, shared by the whole team"],
              ],
            },
          },
          { p: "The idea behind per-user pricing is fair enough: each person gets a full package of storage and, often, office apps. But for a team that mainly needs email, the fee grows with every person, whether they write ten mails a day or ten a month." },
        ],
      },
      {
        id: "example",
        title: "An example: a team of ten",
        blocks: [
          { p: "Take a small office with ten people who each need an address on the company domain. Per year, before any tax:" },
          { ul: [
            "**Google Workspace Business Starter:** 10 × €6.80 × 12 = €816 a year, plus VAT.",
            "**Tuta Essential:** 10 × €6 × 12 = €720 a year, plus tax.",
            "**Proton Mail Essentials:** 10 × $6.99 × 12 = $838.80 a year.",
            "**Uplance Mail:** {freeMailboxes} are included on the free plan, sharing {freeSize}. If the team needs more room, Business costs {bizYear} a year for the whole account, with {bizSize} and {bizMailboxes}.",
          ] },
          { p: "The eleventh colleague costs nothing extra on Uplance Mail, as long as the plan's mailboxes and storage are enough. Our prices are final prices: no VAT is added, under the German small business scheme." },
          { note: "**A fair comparison.** Per-user plans often include more than email: Workspace and Microsoft 365 come with office apps, video calls and a lot of storage per person. If your team works in Docs, Drive or Teams every day, that is part of what you pay for. Uplance Mail is email, contacts and calendars, nothing more, and it is built so that we cannot read your mail." },
        ],
      },
      {
        id: "how",
        title: "How team mail works on Uplance Mail",
        blocks: [
          { p: "Everything starts with your own domain, which is free on every plan. On it you create the addresses your team needs:" },
          { ul: [
            "**Team mailboxes:** one for each person, with its own sign-in, its own key and its own address on your domain. All mailboxes share the plan's storage, and you can give each one a quota so nobody fills it alone.",
            "**Aliases for shared addresses:** info@, support@ or invoices@ forward to up to 20 addresses at once. Everyone on the list gets their own copy, sealed with their own key.",
            "**A catch-all:** takes mail for addresses that do not exist, so a misspelled name still arrives.",
            "**Domain administrators:** give a colleague administrator rights for the domain. They can create and suspend mailboxes, set quotas, manage aliases and reset passwords, but they cannot delete the domain or change who administers it.",
          ] },
          { p: "Each person uses the web app or connects Outlook, Apple Mail, Thunderbird or their phone over IMAP, SMTP, CardDAV and CalDAV, with an app password." },
          { h3: "Privacy inside the team" },
          { p: "Every mailbox is sealed with its owner's key. Not even an administrator can read the mail already in a colleague's mailbox. An administrator can reset a forgotten password; that starts a new key, and mail sealed before the reset stays closed unless the person still has their recovery key. Make sure everyone saves their recovery key when they first sign in." },
        ],
      },
      {
        id: "setup",
        title: "Set up your team in five steps",
        blocks: [
          { steps: [
            { title: "Create the account", body: ["[Sign up for free](/signup). The account that adds the domain owns it and pays for the plan, if you choose one."] },
            { title: "Add and verify your domain", body: ["Add the domain, prove it is yours with a TXT record and set the MX, SPF, DKIM and DMARC records the app shows. The guide on [encrypted email with your own domain](encDomain) explains each record."] },
            { title: "Create the mailboxes", body: ["One per person. Each mailbox gets its key at its first sign-in to the web app, so ask everyone to sign in once soon after you create it."] },
            { title: "Create the shared addresses", body: ["Set up aliases such as info@ or office@ and choose who receives them. Add a catch-all if you want."] },
            { title: "Bring the old mail", body: ["If the team moves from another provider, each person copies their mail over IMAP. The [move guide](move) and the guide on [leaving Gmail](leavingGmail) show how."] },
          ] },
        ],
      },
      {
        id: "plan",
        title: "Which plan fits your team?",
        blocks: [
          {
            table: {
              head: ["Plan", "Price per account", "For"],
              rows: [
                ["Free", "0 €", "Up to {freeMailboxes}, {freeDomains}, {freeSize} shared. Good for families, clubs and small teams with modest mail."],
                ["Business", "{bizMonth} a month or {bizYear} a year", "{bizMailboxes}, {bizDomains}, {bizSize} shared, higher sending limits."],
                ["Business Pro", "{proMonth} a month or {proYear} a year", "{proMailboxes}, {proSize} shared."],
              ],
            },
          },
          { p: "You can start on the free plan and upgrade later without moving anything. All plans and limits are on the [pricing page](pricing); larger teams can ask for a custom plan." },
        ],
      },
    ],
    faq: [
      { q: "Is it really one price for the whole team?", a: "Yes. The price is per account, not per user. The team mailboxes share the plan's storage, up to the plan's number of mailboxes." },
      { q: "Do custom domains cost extra?", a: "No. Custom domains are free on every plan, the free one included." },
      { q: "Is there a shared inbox that several people sign in to?", a: "Each mailbox has its own sign-in and its own key. For a shared address, use an alias that forwards to several mailboxes: everyone gets their own sealed copy." },
      { q: "Can the account owner read the team's mail?", a: "Not the mail in their mailboxes: each mailbox is sealed with its owner's key. Administrators manage mailboxes, aliases and quotas, not the content. A password reset starts a new key and does not open earlier mail." },
      { q: "Are the prices with or without VAT?", a: "Our prices are final prices. No VAT is charged under the German small business scheme (§ 19 UStG). The other providers' prices in this guide are mostly quoted without tax." },
    ],
  },
  de: {
    title: "E-Mail für kleine Teams ohne Gebühr pro Nutzer",
    lead: "Geschäftliche E-Mail wird meist pro Nutzer abgerechnet. Für ein kleines Team, einen Verein oder einen Familienbetrieb summiert sich das schnell, und jede neue Person im Team macht die Rechnung größer. Dieser Ratgeber zeigt, was Preise pro Nutzer wirklich kosten, was du dafür bekommst und wie Team-Postfächer zu einem Preis pro Konto funktionieren.",
    sources: SOURCES,
    sections: [
      {
        id: "pro-nutzer",
        title: "So funktionieren Preise pro Nutzer",
        blocks: [
          { p: "Bei Google Workspace, Microsoft 365, Proton for Business oder den Business-Plänen von Tuta zahlst du jeden Monat eine Gebühr für jede Person mit Postfach. Stand Dezember 2026 kosten die Einstiegspläne:" },
          {
            table: {
              head: ["Anbieter", "Einstiegsplan für Teams", "Speicher"],
              rows: [
                ["Google Workspace", "Business Starter: 6,80 € pro Nutzer und Monat zzgl. MwSt., im Jahresplan", "30 GB pro Nutzer"],
                ["Google Workspace", "Business Standard: 13,60 € pro Nutzer und Monat zzgl. MwSt., im Jahresplan", "2 TB pro Nutzer"],
                ["Microsoft 365", "Business-Pläne pro Nutzer und Monat (siehe die aktuelle Preisliste von Microsoft)", "Postfach pro Nutzer"],
                ["Proton", "Mail Essentials: 6,99 $ pro Nutzer und Monat im 12-Monats-Plan", "15 GB pro Nutzer"],
                ["Tuta", "Essential: 6 € pro Nutzer und Monat, jährlich bezahlt, zzgl. Steuern", "50 GB"],
                ["Uplance Mail", "Free: 0 € pro Konto. Business: {bizMonth} im Monat oder {bizYear} im Jahr pro Konto", "{freeSize} oder {bizSize}, geteilt vom ganzen Team"],
              ],
            },
          },
          { p: "Die Idee hinter Preisen pro Nutzer ist nachvollziehbar: Jede Person bekommt ein volles Paket aus Speicher und oft Office-Apps. Für ein Team, das vor allem E-Mail braucht, wächst die Gebühr aber mit jeder Person, ob sie zehn Mails am Tag schreibt oder zehn im Monat." },
        ],
      },
      {
        id: "beispiel",
        title: "Ein Beispiel: ein Team aus zehn Leuten",
        blocks: [
          { p: "Nimm ein kleines Büro mit zehn Leuten, die je eine Adresse auf der Firmendomain brauchen. Pro Jahr, vor Steuern:" },
          { ul: [
            "**Google Workspace Business Starter:** 10 × 6,80 € × 12 = 816 € im Jahr, zzgl. MwSt.",
            "**Tuta Essential:** 10 × 6 € × 12 = 720 € im Jahr, zzgl. Steuern.",
            "**Proton Mail Essentials:** 10 × 6,99 $ × 12 = 838,80 $ im Jahr.",
            "**Uplance Mail:** {freeMailboxes} sind im kostenlosen Plan enthalten und teilen sich {freeSize}. Braucht das Team mehr Platz, kostet Business {bizYear} im Jahr für das ganze Konto, mit {bizSize} und {bizMailboxes}.",
          ] },
          { p: "Die elfte Person kostet bei Uplance Mail nichts extra, solange Postfächer und Speicher des Plans reichen. Unsere Preise sind Endpreise: Als Kleinunternehmen berechnen wir keine Umsatzsteuer." },
          { note: "**Ein fairer Vergleich.** Pläne pro Nutzer enthalten oft mehr als E-Mail: Workspace und Microsoft 365 bringen Office-Apps, Videokonferenzen und viel Speicher pro Person mit. Arbeitet dein Team jeden Tag in Docs, Drive oder Teams, ist das Teil dessen, wofür du bezahlst. Uplance Mail ist E-Mail, Kontakte und Kalender, nicht mehr, und so gebaut, dass wir deine Mails nicht lesen können." },
        ],
      },
      {
        id: "so-gehts",
        title: "So funktioniert Team-Mail bei Uplance Mail",
        blocks: [
          { p: "Alles beginnt mit deiner eigenen Domain, die in jedem Plan kostenlos ist. Darauf legst du die Adressen an, die dein Team braucht:" },
          { ul: [
            "**Team-Postfächer:** eines pro Person, mit eigener Anmeldung, eigenem Schlüssel und eigener Adresse auf deiner Domain. Alle Postfächer teilen sich den Speicher des Plans, und du kannst jedem ein Kontingent geben, damit niemand ihn allein füllt.",
            "**Aliasse für gemeinsame Adressen:** info@, support@ oder rechnungen@ leiten an bis zu 20 Adressen gleichzeitig weiter. Jeder auf der Liste bekommt eine eigene Kopie, versiegelt mit dem eigenen Schlüssel.",
            "**Ein Catch-all:** nimmt Mails an Adressen an, die es nicht gibt, damit auch ein falsch geschriebener Name ankommt.",
            "**Domain-Administratoren:** Gib einer Kollegin Administratorrechte für die Domain. Sie kann Postfächer anlegen und sperren, Kontingente setzen, Aliasse verwalten und Passwörter zurücksetzen, aber die Domain nicht löschen und nicht ändern, wer sie verwaltet.",
          ] },
          { p: "Jede Person nutzt die Web-App oder verbindet Outlook, Apple Mail, Thunderbird oder ihr Handy per IMAP, SMTP, CardDAV und CalDAV, mit einem App-Passwort." },
          { h3: "Privatsphäre im Team" },
          { p: "Jedes Postfach ist mit dem Schlüssel der Person versiegelt, der es gehört. Nicht einmal ein Administrator kann die Mails lesen, die schon im Postfach einer anderen Person liegen. Ein Administrator kann ein vergessenes Passwort zurücksetzen; das startet einen neuen Schlüssel, und Mails, die vor dem Zurücksetzen versiegelt wurden, bleiben verschlossen, außer die Person hat noch ihren Wiederherstellungsschlüssel. Sorg dafür, dass alle ihren Wiederherstellungsschlüssel bei der ersten Anmeldung sichern." },
        ],
      },
      {
        id: "einrichtung",
        title: "Dein Team in fünf Schritten einrichten",
        blocks: [
          { steps: [
            { title: "Konto anlegen", body: ["[Registrier dich kostenlos](/signup). Das Konto, das die Domain hinzufügt, besitzt sie und bezahlt den Plan, wenn du einen wählst."] },
            { title: "Domain hinzufügen und bestätigen", body: ["Füg die Domain hinzu, weise mit einem TXT-Eintrag nach, dass sie dir gehört, und leg die MX-, SPF-, DKIM- und DMARC-Einträge an, die die App zeigt. Der Ratgeber zu [verschlüsselter Mail mit eigener Domain](encDomain) erklärt jeden Eintrag."] },
            { title: "Postfächer anlegen", body: ["Eines pro Person. Jedes Postfach bekommt seinen Schlüssel bei der ersten Anmeldung in der Web-App; bitte also alle, sich bald nach dem Anlegen einmal anzumelden."] },
            { title: "Gemeinsame Adressen anlegen", body: ["Richte Aliasse wie info@ oder buero@ ein und leg fest, wer sie bekommt. Füg auf Wunsch einen Catch-all hinzu."] },
            { title: "Alte Mails mitnehmen", body: ["Zieht das Team von einem anderen Anbieter um, kopiert jede Person ihre Mails per IMAP. Der [Umzugs-Ratgeber](move) und der Ratgeber zum [Wechsel von Gmail](leavingGmail) zeigen, wie."] },
          ] },
        ],
      },
      {
        id: "plan",
        title: "Welcher Plan passt zu deinem Team?",
        blocks: [
          {
            table: {
              head: ["Plan", "Preis pro Konto", "Für"],
              rows: [
                ["Free", "0 €", "Bis zu {freeMailboxes}, {freeDomains}, {freeSize} geteilt. Gut für Familien, Vereine und kleine Teams mit überschaubarem Mailaufkommen."],
                ["Business", "{bizMonth} im Monat oder {bizYear} im Jahr", "{bizMailboxes}, {bizDomains}, {bizSize} geteilt, höhere Versandlimits."],
                ["Business Pro", "{proMonth} im Monat oder {proYear} im Jahr", "{proMailboxes}, {proSize} geteilt."],
              ],
            },
          },
          { p: "Du kannst im kostenlosen Plan anfangen und später wechseln, ohne etwas umzuziehen. Alle Pläne und Limits stehen auf der [Preisseite](pricing); größere Teams können einen individuellen Plan anfragen." },
        ],
      },
    ],
    faq: [
      { q: "Ist es wirklich ein Preis für das ganze Team?", a: "Ja. Der Preis gilt pro Konto, nicht pro Nutzer. Die Team-Postfächer teilen sich den Speicher des Plans, bis zur Zahl der Postfächer, die der Plan erlaubt." },
      { q: "Kosten eigene Domains extra?", a: "Nein. Eigene Domains sind in jedem Plan kostenlos, auch im kostenlosen." },
      { q: "Gibt es ein gemeinsames Postfach, in das sich mehrere Leute einloggen?", a: "Jedes Postfach hat eine eigene Anmeldung und einen eigenen Schlüssel. Für eine gemeinsame Adresse nimm einen Alias, der an mehrere Postfächer weiterleitet: Jeder bekommt eine eigene versiegelte Kopie." },
      { q: "Kann der Kontoinhaber die Mails des Teams lesen?", a: "Nicht die Mails in ihren Postfächern: Jedes Postfach ist mit dem Schlüssel der Person versiegelt, der es gehört. Administratoren verwalten Postfächer, Aliasse und Kontingente, nicht die Inhalte. Ein Zurücksetzen des Passworts startet einen neuen Schlüssel und öffnet keine früheren Mails." },
      { q: "Sind die Preise mit oder ohne Umsatzsteuer?", a: "Unsere Preise sind Endpreise. Nach § 19 UStG (Kleinunternehmerregelung) wird keine Umsatzsteuer berechnet. Die Preise der anderen Anbieter in diesem Ratgeber sind meist ohne Steuern angegeben." },
    ],
  },
};

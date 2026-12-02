import { Link } from "react-router";
import { Icon } from "@/components/ui";
import { useLocale } from "@/i18n";
import { price, size, useFacts, type Facts } from "./facts";
import { Guide, GuideEnd, GuideHead, GuideSection } from "./Guide";
import { useT, type GuideT } from "./i18n";
import { guidePath, PROVIDERS, type ProviderId } from "./paths";

/** A row of a comparison table (its label is row.<id>, the values us.<id> and <provider>.<id>). */
type Row = "free" | "freeDomain" | "domainFrom" | "ownDomain" | "cheapest" | "business" | "encryption" | "subject" | "standard"
  | "apps" | "openSource" | "seat" | "signup" | "ads";

/**
 * What each page compares. Only facts the provider states on its own pages
 * (SOURCES): a row is left out where we could not check it, e.g. Gmail's
 * encryption standard.
 */
const ROWS: Record<ProviderId, Row[]> = {
  proton: ["free", "freeDomain", "domainFrom", "business", "encryption", "subject", "standard", "apps", "openSource", "seat"],
  tuta: ["free", "freeDomain", "domainFrom", "business", "encryption", "subject", "standard", "apps", "openSource", "seat"],
  posteo: ["free", "cheapest", "ownDomain", "encryption", "apps", "openSource", "seat", "signup"],
  gmail: ["free", "freeDomain", "domainFrom", "business", "encryption", "apps", "ads", "seat"],
};

/** The hub's overview: rows every provider has. */
const HUB_ROWS: Row[] = ["free", "freeDomain", "apps", "seat"];

/** How many "fits better if" lines each side has (<provider>.them1.., <provider>.us1..). */
const PICKS: Record<ProviderId, [number, number]> = { proton: [3, 3], tuta: [3, 3], posteo: [3, 3], gmail: [2, 3] };

/** The official pages each provider's facts come from, read in December 2026. */
const SOURCES: Record<ProviderId, string[]> = {
  proton: [
    "https://proton.me/mail/pricing",
    "https://proton.me/business/plans",
    "https://proton.me/support/proton-mail-encryption-explained",
    "https://proton.me/mail/bridge",
    "https://proton.me/community/open-source",
    "https://proton.me/legal/terms",
  ],
  tuta: [
    "https://tuta.com/pricing",
    "https://tuta.com/blog/tuta-vs-startmail",
    "https://tuta.com/business",
    "https://tuta.com/encryption",
    "https://tuta.com/blog/tuta-add-on-in-thunderbird",
    "https://tuta.com/open-source",
    "https://tuta.com/imprint",
  ],
  posteo: [
    "https://posteo.de/en/site/features",
    "https://posteo.de/en/site/faq",
    "https://posteo.de/en/site/encryption",
    "https://posteo.de/en/help/how-do-i-set-up-posteo-in-an-email-client-pop3-imap-and-smtp",
    "https://posteo.de/en/site/legal_notice",
  ],
  gmail: [
    "https://support.google.com/googleone/answer/9312312",
    "https://workspace.google.com/pricing",
    "https://workspace.google.com/intl/en/solutions/business-email/",
    "https://support.google.com/mail/answer/13317990",
    "https://support.google.com/transparencyreport/answer/7381230",
    "https://support.google.com/mail/answer/7126229",
    "https://support.google.com/mail/answer/6603",
    "https://policies.google.com/terms",
  ],
};

/** Posteo's German pages, for the German guides (the English ones are above). */
const POSTEO_DE = [
  "https://posteo.de/site/leistungen",
  "https://posteo.de/site/faq",
  "https://posteo.de/site/verschluesselung",
  "https://posteo.de/hilfe/wie-richte-ich-posteo-in-einem-mailprogramm-ein-pop3-imap-und-smtp",
  "https://posteo.de/site/impressum",
];

/** Uplance Mail's value of a row, with the live numbers (facts.ts). */
function ours(t: GuideT, f: Facts, row: Row): string {
  const sz = (n: number) => size(t, n, t("n.unlimited"));
  const domains = (n: number) => (n < 0 ? t("n.domainsUnlimited") : t("n.domains", { count: n }));
  switch (row) {
    case "free": return t("us.free", { size: sz(f.free.quotaBytes) });
    case "freeDomain": return t("us.freeDomain", { domains: domains(f.free.maxDomains) });
    case "ownDomain": return t("us.ownDomain", { domains: domains(f.free.maxDomains) });
    case "cheapest": return t("us.cheapest", { size: sz(f.free.quotaBytes) });
    case "business": {
      const b = f.business;
      if (!b) return t("us.noBusiness");
      return t("us.business", { month: price(t, b.month, b.currency), year: price(t, b.year, b.currency), size: sz(b.quotaBytes), domains: domains(b.maxDomains),
        mailboxes: b.maxMailboxes < 0 ? t("n.mailboxesUnlimited") : t("n.mailboxes", { count: b.maxMailboxes }) });
    }
    default: return loose(t)(`us.${row}`);
  }
}

/** t for keys built from a row or provider id (each one exists in i18n.ts; the rows that need numbers are handled above). */
function loose(t: GuideT): (key: string, vars?: Record<string, string>) => string {
  return t as unknown as (key: string, vars?: Record<string, string>) => string;
}

function theirs(t: GuideT, p: ProviderId, row: Row): string {
  return loose(t)(`${p}.${row}`);
}

function Table({ providers, rows, facts }: { providers: readonly ProviderId[]; rows: Row[]; facts: Facts }) {
  const t = useT();
  return (
    <div className="gd-table-wrap">
      <table className={providers.length > 1 ? "gd-table gd-table-wide" : "gd-table"}>
        <thead>
          <tr>
            <th scope="col">{t("cmp.feature")}</th>
            <th scope="col" className="gd-us">{t("cmp.us")}</th>
            {providers.map(p => <th key={p} scope="col">{t(`${p}.name`)}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map(r => (
            <tr key={r}>
              <th scope="row">{t(`row.${r}`)}</th>
              <td className="gd-us" data-label={t("cmp.us")}>{ours(t, facts, r)}</td>
              {providers.map(p => <td key={p} data-label={t(`${p}.name`)}>{theirs(t, p, r)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AsOf() {
  const t = useT();
  return <p className="gd-note" role="note"><strong>{t("cmp.asOf")}</strong> {t("cmp.asOfText")}</p>;
}

/** The source links; folded on the hub, where they are many. */
function Sources({ providers, open = true }: { providers: readonly ProviderId[]; open?: boolean }) {
  const t = useT();
  const locale = useLocale();
  const urls = providers.flatMap(p => (p === "posteo" && locale === "de" ? POSTEO_DE : SOURCES[p]));
  return (
    <details className="gd-sources" open={open}>
      <summary>{t("cmp.sources")} ({urls.length})<Icon name="chevron-down" /></summary>
      <ul>
        {urls.map(u => (
          <li key={u}><a href={u} target="_blank" rel="noopener noreferrer">{u.replace(/^https:\/\//, "")}</a></li>
        ))}
      </ul>
    </details>
  );
}

/** /vergleich, /compare: the overview and a card per provider. */
export function CompareHub() {
  return <Guide id="compare"><Hub /></Guide>;
}

function Hub() {
  const t = useT();
  const locale = useLocale();
  const facts = useFacts();
  return (
    <>
      <GuideHead kicker={t("cmp.kicker")} title={t("hub.title")} lead={t("hub.lead")} />
      <AsOf />

      <GuideSection id="gd-pages" title={t("hub.pages")}>
        <div className="home-grid home-grid-2 gd-grid">
          {PROVIDERS.map(p => (
            <Link key={p} className="home-card gd-provider" to={guidePath(p, locale)}>
              <strong>{t(`related.${p}`)}</strong>
              <small>{t(`${p}.hub`)}</small>
              <span className="gd-go">{t("cmp.readMore")}<Icon name="chevron-right" /></span>
            </Link>
          ))}
        </div>
      </GuideSection>

      <GuideSection id="gd-glance" title={t("hub.glance")}>
        <Table providers={PROVIDERS} rows={HUB_ROWS} facts={facts} />
        <Sources providers={PROVIDERS} open={false} />
      </GuideSection>

      <div className="home-card gd-callout">
        <h3>{t("hub.ownDomainTitle")}</h3>
        <p>{t("hub.ownDomainText")}</p>
        <Link to={guidePath("ownDomain", locale)} className="gd-inline-more">{t("related.ownDomain")}</Link>
      </div>

      <GuideEnd />
    </>
  );
}

function Provider({ id }: { id: ProviderId }) {
  const t = useT();
  const locale = useLocale();
  const facts = useFacts();
  const [nThem, nUs] = PICKS[id];
  const name = t(`${id}.name`);
  const line = (k: string) => loose(t)(k, { size: size(t, facts.free.quotaBytes, t("n.unlimited")) });
  return (
    <>
      <GuideHead kicker={t("cmp.kicker")} title={t(`${id}.title`)} lead={t(`${id}.lead`)} />
      <AsOf />

      <GuideSection id="gd-table" title={t("cmp.tableTitle")}>
        <Table providers={[id]} rows={ROWS[id]} facts={facts} />
        <Sources providers={[id]} />
      </GuideSection>

      <GuideSection id="gd-pick" title={t("cmp.pickTitle")}>
        <div className="home-grid home-grid-2 gd-pick">
          <div className="home-card">
            <h3>{t("cmp.pickThem", { name })}</h3>
            <ul>{Array.from({ length: nThem }, (_, i) => <li key={i}><Icon name="check" />{line(`${id}.them${i + 1}`)}</li>)}</ul>
          </div>
          <div className="home-card gd-pick-us">
            <h3>{t("cmp.pickUs")}</h3>
            <ul>{Array.from({ length: nUs }, (_, i) => <li key={i}><Icon name="check" />{line(`${id}.us${i + 1}`)}</li>)}</ul>
          </div>
        </div>
        {id === "gmail" && (
          <p className="gd-note">{t("gmail.keep")} <Link to={guidePath("move", locale)}>{t("gmail.keepLink")}</Link></p>
        )}
      </GuideSection>

      <GuideEnd />
    </>
  );
}

// One export per page (routes.tsx names them; lazyGroup takes components without props).
export const CompareProton = () => <Guide id="proton"><Provider id="proton" /></Guide>;
export const CompareTuta = () => <Guide id="tuta"><Provider id="tuta" /></Guide>;
export const ComparePosteo = () => <Guide id="posteo"><Provider id="posteo" /></Guide>;
export const CompareGmail = () => <Guide id="gmail"><Provider id="gmail" /></Guide>;

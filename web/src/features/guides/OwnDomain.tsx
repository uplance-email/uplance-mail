import type { ReactNode } from "react";
import { Link } from "react-router";
import { Icon, type IconName } from "@/components/ui";
import { CUSTOM_ANCHOR, pricingPath } from "@/features/pricing/paths";
import { useLocale } from "@/i18n";
import { price, size, useFacts, type Facts } from "./facts";
import { Card, Guide, GuideCta, GuideEnd, GuideHead, GuideSection, Steps } from "./Guide";
import { useT as useGuideT } from "./i18n";
import { useT } from "./i18nOwnDomain";
import { guidePath } from "./paths";

/** /eigene-domain, /own-domain: free email on your own domain. */
export function OwnDomainPage() {
  return <Guide id="ownDomain"><OwnDomain /></Guide>;
}

const CARDS: { icon: IconName; title: `own.c${1 | 2 | 3 | 4 | 5 | 6}`; text: `own.c${1 | 2 | 3 | 4 | 5 | 6}t` }[] = [
  { icon: "inbox", title: "own.c1", text: "own.c1t" },
  { icon: "lock", title: "own.c2", text: "own.c2t" },
  { icon: "shield", title: "own.c3", text: "own.c3t" },
  { icon: "monitor", title: "own.c4", text: "own.c4t" },
  { icon: "chart", title: "own.c5", text: "own.c5t" },
  { icon: "users", title: "own.c6", text: "own.c6t" },
];

function OwnDomain() {
  const t = useT();
  const g = useGuideT();
  const locale = useLocale();
  const facts = useFacts();
  const sz = (n: number) => size(t, n, g("n.unlimited"));
  const domains = (n: number) => (n < 0 ? g("n.domainsUnlimited") : g("n.domains", { count: n }));
  const to = (path: string) => (s: ReactNode) => <Link to={path}>{s}</Link>;

  const steps = [
    { title: t("own.s1"), body: <p>{t.rich("own.s1t", { link: to("/signup") })}</p> },
    { title: t("own.s2"), body: <p>{t.rich("own.s2t", { link: to("/domains/new") })}</p> },
    { title: t("own.s3"), body: <p>{t("own.s3t")}</p> },
    { title: t("own.s4"), body: <p>{t("own.s4t")}</p> },
    { title: t("own.s5"), body: <p>{t("own.s5t")}</p> },
  ];

  return (
    <>
      <GuideHead kicker={t("own.kicker")} title={t("own.title")} lead={t("own.lead")}>
        <GuideCta domain />
      </GuideHead>

      <GuideSection id="gd-what" title={t("own.whatTitle")}>
        <p className="gd-sub">{t("own.whatSub", { domains: domains(facts.free.maxDomains), size: sz(facts.free.quotaBytes) })}</p>
        <div className="home-grid home-grid-3 gd-grid gd-cards">
          {CARDS.map(c => <Card key={c.title} icon={c.icon} title={t(c.title)}><p>{t(c.text)}</p></Card>)}
        </div>
      </GuideSection>

      <GuideSection id="gd-how" title={t("own.howTitle")}>
        <Steps items={steps} />
      </GuideSection>

      <GuideSection id="gd-plans" title={t("own.plansTitle")}>
        <p className="gd-sub">{t("own.plansSub")}</p>
        <Plans facts={facts} />
        <p className="gd-more"><Link className="gd-inline-more" to={pricingPath(locale)}>{t("own.plansMore")}</Link></p>
        <p className="gd-more"><Link className="gd-inline-more" to={`${pricingPath(locale)}#${CUSTOM_ANCHOR}`}>{t("own.plansCustom")}</Link></p>
      </GuideSection>

      <GuideSection id="gd-faq" title={t("own.faqTitle")}>
        <div className="gd-faq">
          {([1, 2, 3, 4] as const).map(n => (
            <details key={n} className="home-card">
              <summary>{t(`own.q${n}`)}<Icon name="chevron-down" /></summary>
              <p>
                {t(`own.a${n}`)}
                {n === 2 && <> <Link to={guidePath("move", locale)}>{t("own.moveLink")}</Link></>}
              </p>
            </details>
          ))}
        </div>
      </GuideSection>

      <GuideEnd domain />
    </>
  );
}

/** Free, Business and Business Pro side by side, from the live limits. */
function Plans({ facts }: { facts: Facts }) {
  const t = useT();
  const g = useGuideT();
  const sz = (n: number) => size(t, n, g("n.unlimited"));
  const count = (n: number, key: "n.domains" | "n.aliases" | "n.mailboxes", unlimited: "n.domainsUnlimited" | "n.aliasesUnlimited" | "n.mailboxesUnlimited") =>
    n < 0 ? g(unlimited) : g(key, { count: n });
  const plans = [
    { name: t("own.free"), price: t("own.priceFree"), l: facts.free },
    ...(facts.business ? [{ name: "Business", price: t("own.pricePaid", { month: price(t, facts.business.month, facts.business.currency), year: price(t, facts.business.year, facts.business.currency) }), l: facts.business }] : []),
    ...(facts.businessPro ? [{ name: "Business Pro", price: t("own.pricePaid", { month: price(t, facts.businessPro.month, facts.businessPro.currency), year: price(t, facts.businessPro.year, facts.businessPro.currency) }), l: facts.businessPro }] : []),
  ];
  const rows: { label: string; cell: (p: (typeof plans)[number]) => string }[] = [
    { label: t("own.row.price"), cell: p => p.price },
    { label: t("own.row.domains"), cell: p => count(p.l.maxDomains, "n.domains", "n.domainsUnlimited") },
    { label: t("own.row.storage"), cell: p => sz(p.l.quotaBytes) },
    { label: t("own.row.mailboxes"), cell: p => count(p.l.maxMailboxes, "n.mailboxes", "n.mailboxesUnlimited") },
    { label: t("own.row.aliases"), cell: p => count(p.l.maxAliases, "n.aliases", "n.aliasesUnlimited") },
  ];
  return (
    <div className="gd-table-wrap">
      <table className="gd-table gd-table-wide">
        <thead>
          <tr>
            <th scope="col">{t("own.plan")}</th>
            {plans.map((p, i) => <th key={p.name} scope="col" className={i === 0 ? "gd-us" : undefined}>{p.name}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map(r => (
            <tr key={r.label}>
              <th scope="row">{r.label}</th>
              {plans.map((p, i) => <td key={p.name} className={i === 0 ? "gd-us" : undefined} data-label={p.name}>{r.cell(p)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

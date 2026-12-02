import type { ReactNode } from "react";
import { Link } from "react-router";
import { Icon } from "@/components/ui";
import { useLocale } from "@/i18n";
import { size, useFacts } from "./facts";
import { Guide, GuideEnd, GuideHead, GuideSection, Steps } from "./Guide";
import { useT as useGuideT } from "./i18n";
import { useT } from "./i18nMove";
import { guidePath } from "./paths";

/** /umzug, /move: moving mail, forwarding and a domain to Uplance Mail. */
export function MovePage() {
  return <Guide id="move"><Move /></Guide>;
}

function Move() {
  const t = useT();
  const g = useGuideT();
  const locale = useLocale();
  const facts = useFacts();
  const to = (path: string) => (s: ReactNode) => <Link to={path}>{s}</Link>;
  const p = (k: Parameters<typeof t.rich>[0], vars?: Parameters<typeof t.rich>[1]) => <p>{t.rich(k, vars)}</p>;

  const steps = [
    { title: t("move.s1"), body: p("move.s1p", { link: to("/signup") }) },
    {
      title: t("move.s2"), body: <>
        {p("move.s2p1", { link: to("/settings/security") })}
        {p("move.s2p2")}
        {p("move.s2p3", { link: to("/settings/connect") })}
      </>,
    },
    { title: t("move.s3"), body: <>{p("move.s3p1")}{p("move.s3p2")}</> },
    {
      title: t("move.s4"), body: <>
        {p("move.s4p1")}
        <p>{t("move.s4p2", { size: size(t, facts.free.quotaBytes, g("n.unlimited")) })}</p>
        {p("move.s4p3")}
      </>,
    },
    {
      title: t("move.s5"), body: <>
        {p("move.s5p")}
        <p className="gd-sub-h">{t("move.s5gmail")}</p>
        {p("move.s5gmailText")}
        <p className="gd-sub-h">{t("move.s5outlook")}</p>
        {p("move.s5outlookText")}
        <p className="gd-sub-h">{t("move.s5other")}</p>
        {p("move.s5otherText")}
      </>,
    },
    { title: t("move.s6"), body: p("move.s6p", { contacts: to("/contacts"), calendar: to("/calendar") }) },
    {
      title: t("move.s7"), body: <>
        <ol>
          <li>{t.rich("move.s7a", { link: to("/domains/new") })}</li>
          <li>{t("move.s7b")}</li>
          <li>{t("move.s7c")}</li>
          <li>{t("move.s7d")}</li>
        </ol>
        <p><Link to={guidePath("ownDomain", locale)}>{t("move.s7more")}</Link></p>
      </>,
    },
  ];

  return (
    <>
      <GuideHead kicker={t("move.kicker")} title={t("move.title")} lead={t("move.lead")} />

      <GuideSection id="gd-how" title={t("move.howTitle")}>
        <div className="gd-text">
          <p>{t("move.how1")}</p>
          <p>{t("move.how2")}</p>
        </div>
      </GuideSection>

      <GuideSection id="gd-steps" title={t("move.stepsTitle")}>
        <Steps items={steps} />
      </GuideSection>

      <GuideSection id="gd-notes" title={t("move.noteTitle")}>
        <div className="home-card gd-callout gd-notes">
          <ul>
            {(["move.note1", "move.note2", "move.note3"] as const).map(k => <li key={k}><Icon name="check" />{t(k)}</li>)}
          </ul>
        </div>
      </GuideSection>

      <GuideEnd />
    </>
  );
}

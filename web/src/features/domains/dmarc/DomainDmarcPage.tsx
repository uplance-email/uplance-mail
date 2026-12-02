// DMARC reports for domain owners: the same views as the admin pages
// (features/admin/dmarc/views), limited by the server to the caller's
// verified domains.

import type { ReactNode } from "react";
import { useParams } from "react-router";
import { AppPage } from "@/app/AppPage";
import { ButtonLink, PageTitle, Panels } from "@/components/ui";
import { DmarcBody, ReportDetailBlock, useDmarcScope } from "@/features/admin/dmarc/views";
import "@/features/domains/domains.css";
import { useT } from "../i18n";

function Frame({ title, text, actions, children }: { title: string; text?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <AppPage title={title}>
      <PageTitle title={title} text={text} actions={actions} />
      <Panels className="dm-panels">{children}</Panels>
    </AppPage>
  );
}

/** /domains/dmarc */
export function DomainDmarcPage() {
  const t = useT();
  const scope = useDmarcScope();
  return (
    <Frame title={t("dmarc.title")} text={t("dmarc.text")}
      actions={<ButtonLink to="/domains" icon="arrow-left">{t("nav.domains")}</ButtonLink>}>
      <DmarcBody scope={scope} reportLink={id => `/domains/dmarc/reports/${id}`} reportBase="/domains/dmarc" tls />
    </Frame>
  );
}

/** /domains/dmarc/reports/:id */
export function DomainDmarcReportPage() {
  const t = useT();
  const { id = "" } = useParams();
  return (
    <Frame title={t("dmarc.report")} actions={<ButtonLink to="/domains/dmarc?view=reports" icon="arrow-left">{t("dmarc.allReports")}</ButtonLink>}>
      <ReportDetailBlock id={id} />
    </Frame>
  );
}

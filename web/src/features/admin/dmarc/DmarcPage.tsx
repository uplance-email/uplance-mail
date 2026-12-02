import { useParams } from "react-router";
import { ButtonLink } from "@/components/ui";
import { AdminFrame } from "../AdminFrame";
import { useT } from "./i18n";
import { DmarcBody, ReportDetailBlock, useDmarcScope } from "./views";

/** /admin/dmarc — reports for every domain. */
export function DmarcPage() {
  const t = useT();
  const scope = useDmarcScope();
  return (
    <AdminFrame title={t("page.title")} text={t("page.text")}
      actions={<ButtonLink to="/admin/dmarc/settings" icon="settings">{t("page.mailboxes")}</ButtonLink>}>
      <DmarcBody scope={scope} reportLink={id => `/admin/dmarc/reports/${id}`} reportBase="/admin/dmarc" tls />
    </AdminFrame>
  );
}

/** /admin/dmarc/reports/:id */
export function DmarcReportPage() {
  const t = useT();
  const { id = "" } = useParams();
  return (
    <AdminFrame title={t("page.report")} actions={<ButtonLink to="/admin/dmarc?view=reports" icon="arrow-left">{t("page.allReports")}</ButtonLink>}>
      <ReportDetailBlock id={id} />
    </AdminFrame>
  );
}

import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { api, errorMessage, withAccount } from "@/api";
import { AppPage } from "@/app/AppPage";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, ButtonLink, ButtonRow, CodeBlock, Facts, PageTitle, Panel, PanelHead, Panels, Section, Spinner, Status, Tabs,
} from "@/components/ui";
import { AdminsTab } from "./AdminsTab";
import { AliasesTab } from "./AliasesTab";
import { DkimPanel } from "./DkimPanel";
import { DnsRecordList } from "./DnsRecords";
import { domainState, RoleChip } from "./DomainsPage";
import { MailboxesTab } from "./MailboxesTab";
import type { DnsReport, Domain, Limits } from "./types";
import { useT } from "./i18n";
import { copyText, formatDate, statusTone, useLoad } from "./util";
import "./domains.css";

type Tab = "dns" | "mailboxes" | "aliases" | "admins" | "settings";
const TABS: Tab[] = ["dns", "mailboxes", "aliases", "admins", "settings"];

export function DomainPage() {
  const t = useT();
  const { id } = useParams();
  const [params, setParams] = useSearchParams();
  const tab = (TABS as string[]).includes(params.get("tab") ?? "") ? (params.get("tab") as Tab) : "dns";
  const { data, error, reload, setData } = useLoad(async signal => {
    const [domain, limits] = await Promise.all([
      api.get<Domain>(`/api/domains/${id}`, { signal }),
      api.get<Limits>(`/api/domains/${id}/limits`, { signal }),
    ]);
    return { domain, limits };
  }, [id]);

  const d = data?.domain;
  const st = d && domainState(d);
  return (
    <AppPage title={d?.displayName ?? t("page.domain")}>
      <PageTitle
        title={d?.displayName ?? t("page.domain")}
        crumb={<><Link to="/domains">{t("nav.domains")}</Link><span>/</span><b>{d?.displayName ?? "…"}</b></>}
        text={st && <>
          <Status tone={st.tone}>{st.text}</Status>
          {d.role === "admin" && <> <RoleChip role={d.role} /></>}
        </>}
      />
      {error && <Alert tone="error">{error}</Alert>}
      {!data && !error && <Spinner />}
      {d && data && (
        <Panels className="dm-panels">
          {!d.verified && (
            <Alert tone="warn">{t("page.notVerified")}
              {d.role === "admin" ? ` ${t("page.ownerMustFinish")}` : <> <Link to={`/domains/new?id=${d.id}`}>{t("page.finishSetup")}</Link></>}</Alert>
          )}
          <div className="dm-tabs">
            <Tabs label={t("page.sections")} value={tab} onChange={v => setParams({ tab: v }, { replace: true })} items={[
              { id: "dns", label: "DNS", icon: "network" },
              { id: "mailboxes", label: t("tab.mailboxes"), icon: "inbox" },
              { id: "aliases", label: t("tab.aliases"), icon: "forward" },
              { id: "admins", label: t("tab.admins"), icon: "users" },
              { id: "settings", label: t("nav.settings"), icon: "settings" },
            ]} />
          </div>
          {tab === "dns" && <DnsTab domain={d} onChecked={dnsStatus => setData({ ...data, domain: { ...d, dnsStatus } })} />}
          {tab === "mailboxes" && <MailboxesTab domain={d} limits={data.limits} onChange={() => void reload()} />}
          {tab === "aliases" && <AliasesTab domain={d} limits={data.limits} onChange={() => void reload()} />}
          {tab === "admins" && <AdminsTab domain={d} />}
          {tab === "settings" && <SettingsTab domain={d} limits={data.limits} />}
        </Panels>
      )}
    </AppPage>
  );
}

function DnsTab({ domain, onChecked }: { domain: Domain; onChecked: (s: DnsReport["status"]) => void }) {
  const t = useT();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const { data: report, setData, error, reload } = useLoad(signal => api.get<DnsReport>(`/api/domains/${domain.id}/dns`, { signal }), [domain.id]);
  const check = async () => {
    setBusy(true);
    try {
      const r = await api.post<DnsReport>(`/api/domains/${domain.id}/dns/check`);
      setData(r);
      onChecked(r.status);
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Panel>
        <PanelHead title={t("dns.records")} icon="network"
          aside={<Button size="sm" icon="refresh" loading={busy} onClick={() => void check()}>{t("dns.checkNow")}</Button>} />
        <div className="stack">
          {error && <Alert tone="error">{error}</Alert>}
          {report && (
            <p className="muted">
              <Status tone={statusTone(report.status)}>{report.status === "ok" ? t("dns.allGood") : report.status === "unknown" ? t("dns.notChecked") : t("dns.needAttention")}</Status>
              {report.checkedAt && !report.checkedAt.startsWith("0001") && <> · {t("dns.checked", { date: formatDate(report.checkedAt) })}</>}
            </p>
          )}
          {report ? <DnsRecordList records={report.records} only="required" /> : !error && <Spinner />}
        </div>
      </Panel>
      {domain.verified && <DkimPanel domain={domain} onChanged={() => void reload()} />}
      {report && (
        <Panel>
          <PanelHead title={t("dns.optional")} icon="sparkles" aside={t("dns.niceToHave")} />
          <DnsRecordList records={report.records} only="optional" />
        </Panel>
      )}
      {report && (
        <Panel>
          <PanelHead title={t("dns.zoneFile")} icon="file" aside={<Button size="sm" icon="copy" onClick={async () => toast((await copyText(report.zone)) ? t("toast.copied") : t("dns.copyFailed"))}>{t("action.copy")}</Button>} />
          <p className="muted">{t("dns.zoneText")}</p>
          <div className="dm-zone"><CodeBlock>{report.zone}</CodeBlock></div>
        </Panel>
      )}
    </>
  );
}

function SettingsTab({ domain, limits }: { domain: Domain; limits: Limits }) {
  const t = useT();
  const confirm = useConfirm();
  const toast = useToast();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const remove = async () => {
    if (!(await confirm({ title: t("settings.removeConfirm", { domain: domain.displayName }), body: t("settings.removeBody"), ok: t("action.remove") }))) return;
    setBusy(true);
    try {
      await api.delete(`/api/domains/${domain.id}`);
      toast(t("settings.removed"));
      navigate("/domains");
    } catch (e) {
      toast(errorMessage(e), "error");
      setBusy(false);
    }
  };
  return (
    <Panels className="dm-panels">
      <Section title={t("settings.about")} icon="globe" text={t("settings.aboutText")}>
        <Facts items={[
          { label: t("page.domain"), value: domain.name, mono: true },
          { label: t("settings.added"), value: formatDate(domain.createdAt) },
          { label: t("settings.verified"), value: domain.verified ? formatDate(domain.verifiedAt) : t("word.notYet") },
          { label: t("settings.dkimSelector"), value: domain.dkimSelector || t("settings.afterVerification"), mono: true },
          { label: t("settings.mailServer"), value: limits.mxHost, mono: true },
          { label: "IMAP / SMTP", value: `${limits.clientHost} 993 / 465`, mono: true },
        ]} />
      </Section>
      <Section title={t("apps.title")} icon="phone" text={t("settings.appsText")}>
        <ButtonRow>
          <a className="btn btn-ghost" href={withAccount("/api/domains/mobileconfig")} download>{t("settings.appleProfile")}</a>
        </ButtonRow>
      </Section>
      {domain.role !== "admin" && domain.kind === "user" && (
        <Section title={t("settings.removeTitle")} danger text={t("settings.removeText")}>
          <ButtonRow>
            <Button variant="danger" loading={busy} disabled={domain.mailboxes > 0} onClick={() => void remove()}>{t("settings.removeTitle")}</Button>
            {domain.mailboxes > 0 && <ButtonLink to={`/domains/${domain.id}?tab=mailboxes`} variant="plain">{t("settings.mailboxesLeft", { count: domain.mailboxes })}</ButtonLink>}
          </ButtonRow>
        </Section>
      )}
    </Panels>
  );
}

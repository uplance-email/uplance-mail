import { Link, useNavigate } from "react-router";
import { api, useUser, withAccount, type Page } from "@/api";
import { AppPage } from "@/app/AppPage";
import {
  Alert, ButtonLink, Chip, EmptyState, Facts, PageTitle, Panel, PanelHead, Panels, Row, Rows, Spinner, Status,
} from "@/components/ui";
import { NeedMore } from "@/features/pricing/CustomPlan";
import type { Domain, DomainRole, Limits } from "./types";
import { t, useT } from "./i18n";
import { ofLimit, statusTone, useLoad } from "./util";
import "./domains.css";

/** The domain's state in the current language (callers use useT(), so they re-render on a switch). */
export function domainState(d: Domain): { tone: "ok" | "warn" | "danger" | "neutral"; text: string } {
  if (!d.verified) return { tone: "warn", text: t("state.notVerified") };
  switch (d.dnsStatus) {
    case "ok": return { tone: "ok", text: t("state.active") };
    case "warn": return { tone: "warn", text: t("state.activeCheckDns") };
    case "error": return { tone: "danger", text: t("state.dnsProblems") };
    default: return { tone: statusTone(d.dnsStatus), text: t("state.active") };
  }
}

/** A badge for the caller's role on a domain (owner or administrator). */
export function RoleChip({ role }: { role: DomainRole }) {
  const t = useT();
  return role === "admin" ? <Chip tone="admin" icon="shield">{t("role.admin")}</Chip> : <Chip tone="owner">{t("role.owner")}</Chip>;
}

/** Where a domain row leads: setup for the owner's pending domains, else the domain page. */
function domainHref(d: Domain) {
  return d.verified || d.role === "admin" ? `/domains/${d.id}` : `/domains/new?id=${d.id}`;
}

export function DomainsPage() {
  const t = useT();
  const navigate = useNavigate();
  const me = useUser();
  const { data, error, loading } = useLoad(async signal => {
    const [list, limits] = await Promise.all([
      api.get<Page<Domain>>("/api/domains", { signal }),
      api.get<Limits>("/api/domains/limits", { signal }),
    ]);
    return { domains: list.items, limits };
  }, []);

  const limits = data?.limits;
  const full = limits && limits.maxDomains >= 0 && limits.domains >= limits.maxDomains;
  const administers = data?.domains.some(d => d.role === "admin");

  return (
    <AppPage title={t("nav.domains")}>
      <PageTitle
        title={t("nav.domains")}
        text={limits ? t("list.textLimit", { limit: ofLimit(limits.domains, limits.maxDomains) }) : t("list.text")}
        actions={<>
          {me.isAdmin && <ButtonLink to="/domains/security" icon="shield">{t("list.transportSecurity")}</ButtonLink>}
          <ButtonLink to="/domains/new" variant="primary" icon="plus" aria-disabled={full || undefined}
            onClick={e => { if (full) e.preventDefault(); }}>{t("list.add")}</ButtonLink>
        </>}
      />
      <Panels className="dm-panels">
        {error && <Alert tone="error">{error}</Alert>}
        {full && <Alert tone="info">{t("list.full", { count: limits.maxDomains })}</Alert>}
        {full && <NeedMore />}
        <Panel>
          <PanelHead title={t("list.yours")} icon="globe" aside={administers ? t("list.ownedAndAdministered") : undefined} />
          {loading && !data ? <div className="btn-row"><Spinner /><span className="muted">{t("word.loading")}</span></div>
            : data && data.domains.length === 0 ? (
              <EmptyState icon="globe" title={t("list.empty")}
                actions={<ButtonLink to="/domains/new" variant="primary" size="sm" icon="plus">{t("list.add")}</ButtonLink>}>
                {t("list.emptyText")}
              </EmptyState>
            ) : (
              <Rows>
                {data?.domains.map(d => {
                  const st = domainState(d);
                  return (
                    <Row key={d.id} className="row-stack" icon="globe" style={{ cursor: "pointer" }}
                      onClick={() => navigate(domainHref(d))}
                      title={<Link to={domainHref(d)} title={d.displayName} onClick={e => e.stopPropagation()}>{d.displayName}</Link>}
                      sub={d.verified ? `${t("list.mailboxes", { count: d.mailboxes })} · ${t("list.aliases", { count: d.aliases })}`
                        : d.role === "admin" ? t("list.waitingOwner") : t("list.addTxt")}
                      aside={<span className="btn-row"><RoleChip role={d.role} /><Status tone={st.tone}>{st.text}</Status></span>}
                    />
                  );
                })}
              </Rows>
            )}
        </Panel>
        {limits && (
          <Panel>
            <PanelHead title={t("apps.title")} icon="phone" aside={<a className="label-link" href={withAccount("/api/domains/mobileconfig")} download>{t("apps.appleProfile")}</a>} />
            <p className="muted">{t("apps.text")}</p>
            <Facts items={[
              { label: "IMAP", value: `${limits.clientHost}:993 (SSL)`, mono: true },
              { label: "SMTP", value: t("apps.smtp", { host: limits.clientHost }), mono: true },
            ]} />
          </Panel>
        )}
      </Panels>
    </AppPage>
  );
}

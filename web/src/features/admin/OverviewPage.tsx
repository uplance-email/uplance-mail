import { api } from "@/api";
import { Alert, ButtonLink, Count, Shortcut, Shortcuts, Spinner, Stat, Stats, Status } from "@/components/ui";
import { formatBytes, useLoad } from "@/features/domains/util";
import { AdminFrame } from "./AdminFrame";
import { useT } from "./i18n";
import type { Stats as StatsT } from "./types";
import "./overview.css";

/** /admin: the numbers in one compact strip, then the way to the main pages. */
export function OverviewPage() {
  const t = useT();
  const { data: s, error } = useLoad(signal => api.get<StatsT>("/api/admin/stats", { signal }), []);
  return (
    <AdminFrame title={t("nav.admin")} text={s && t.rich("overview.signupIs", { status: <Status tone={s.signupEnabled ? "ok" : "neutral"}>{s.signupEnabled ? t("overview.open") : t("overview.closed")}</Status> })}>
      {error && <Alert tone="error">{error}</Alert>}
      {!s ? !error && <Spinner /> : (
        <>
          {s.forwardReviews > 0 && (
            <Alert tone="warn">
              <span>{t("overview.forwardReviews", { count: s.forwardReviews })}</span>
              <ButtonLink to="/admin/domains#forward-reviews" icon="forward">{t("overview.forwardReviewsLink")}</ButtonLink>
            </Alert>
          )}
          {/* Sign-in v1 is retired once this reaches 0 (docs/E2EE.md, "Retiring v1"). */}
          {s.signInV1 > 0 ? (
            <Alert tone="info">
              <span>{t("overview.signInV1", { count: s.signInV1 })}</span>
              <ButtonLink to="/admin/users?signin=v1" icon="users">{t("overview.signInV1Link")}</ButtonLink>
            </Alert>
          ) : <p className="muted">{t("overview.signInV1None")}</p>}
          <Stats className="adm-kpis">
            <Stat label={t("nav.admin.users")} icon="users" value={t.number(s.users)} hint={t("overview.usersHint", { admins: t("overview.admins", { count: s.admins }), suspended: t.number(s.suspended) })} />
            <Stat label={t("overview.signups")} icon="user-check" value={t.number(s.signupsToday)} unit={t("overview.today")} hint={t("overview.signupsHint", { count: t.number(s.signups7d) })} />
            <Stat label={t("nav.admin.domains")} icon="globe" value={t.number(s.domains)} hint={t("overview.domainsHint", { platform: t.number(s.platformDomains), verified: t.number(s.verifiedDomains), user: t.number(s.userDomains) })} />
            <Stat label={t("overview.messages")} icon="mail" value={t.number(s.messages)} hint={t("overview.addresses", { count: s.addresses })} />
            <Stat label={t("overview.storage")} icon="drive" value={formatBytes(s.storageBytes)} hint={t("overview.storageHint", { size: formatBytes(s.blobBytes) })} />
          </Stats>
          <Shortcuts className="adm-links">
            <Shortcut href="/admin/users" icon="users" title={t("nav.admin.users")} text={t("overview.usersText")} />
            <Shortcut href={s.forwardReviews > 0 ? "/admin/domains#forward-reviews" : "/admin/domains"} icon="globe"
              title={<>{t("nav.admin.domains")}{s.forwardReviews > 0 && <> <Count>{t.number(s.forwardReviews)}</Count></>}</>} text={t("overview.domainsText")} />
            <Shortcut href="/admin/tiers" icon="package" title={t("nav.admin.tiers")} text={t("overview.tiersText")} />
            <Shortcut href="/admin/signup" icon="user-check" title={t("signup.title")} text={t("overview.signupText")} />
            <Shortcut href="/admin/audit" icon="logs" title={t("nav.admin.audit")} text={t("overview.auditText")} />
          </Shortcuts>
        </>
      )}
    </AdminFrame>
  );
}

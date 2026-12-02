// The team (route /admin/team, "admin"): everyone with a role, their
// two-factor sign-in and last sign-in, and what each role may do. Roles are
// given on the person's user page (RoleSection). Without an owner nobody can
// appoint admins: root names one on the server.

import { Link, useNavigate } from "react-router";
import { api, staffRank, STAFF_ROLES } from "@/api";
import { Alert, Avatar, ButtonLink, Chip, EmptyState, Panel, PanelHead, Row, Rows, Spinner, Status } from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { AdminFrame } from "./AdminFrame";
import { useT } from "./i18n";
import { ROLE_TEXT, RoleChip } from "./roles";
import type { TeamMember } from "./types";
import "./mail.css";

const OWNER_COMMAND = "uplancemail user role <email> owner";

export function TeamPage() {
  const t = useT();
  const navigate = useNavigate();
  const { data, error } = useLoad(signal => api.get<{ members: TeamMember[]; hasOwner: boolean; requiredDocuments?: number }>("/api/admin/team", { signal }), []);
  const members = [...(data?.members ?? [])].sort((a, b) => staffRank(b.role) - staffRank(a.role) || a.email.localeCompare(b.email));

  return (
    <AdminFrame title={t("nav.admin.team")} text={t("team.text")}
      actions={<ButtonLink to="/admin/users" icon="search">{t("team.giveRole")}</ButtonLink>}>
      {error && <Alert tone="error">{error}</Alert>}
      {data && !data.hasOwner && (
        <Alert tone="warn" stack>
          {t("team.noOwner")}
          <code className="tm-command">{OWNER_COMMAND}</code>
        </Alert>
      )}
      <Panel>
        <PanelHead title={t("team.members")} icon="users" aside={data ? String(members.length) : undefined} />
        {!data ? !error && <Spinner /> : members.length === 0 ? <EmptyState icon="users" title={t("team.empty")} /> : (
          <Rows className="users-list">
            {members.map(m => (
              <Row key={m.id} leading={<Avatar name={m.displayName || m.email} />} style={{ cursor: "pointer" }}
                onClick={() => navigate(`/admin/users/${m.id}`)}
                title={<Link to={`/admin/users/${m.id}`} title={m.email} onClick={e => e.stopPropagation()}>{m.email}</Link>}
                sub={`${m.displayName ? m.displayName + " · " : ""}${m.lastLoginAt ? t("team.lastLogin", { date: formatDate(m.lastLoginAt) }) : t("team.never")}`}
                aside={<>
                  <RoleChip role={m.role} />
                  {m.twoFactor
                    ? <Status tone="ok">{t("team.tfaOn")}</Status>
                    : <Chip tone="expiring" icon="shield" title={t("team.tfaOffHint")}>{t("team.tfaOff")}</Chip>}
                  {(data.requiredDocuments ?? 0) > 0 && (m.missingDocuments?.length
                    ? <Chip tone="expiring" icon="text" title={t("team.signMissingHint", { docs: m.missingDocuments.join(", ") })}>{t("team.signMissing")}</Chip>
                    : <Status tone="ok">{t("team.signOk")}</Status>)}
                  {m.status === "suspended" && <Status tone="danger">{t("users.suspended")}</Status>}
                </>}
              />
            ))}
          </Rows>
        )}
      </Panel>
      <Panel>
        <PanelHead title={t("team.roles")} icon="shield" />
        <Rows>
          {[...STAFF_ROLES].reverse().map(r => (
            <Row key={r} className="tm-role" title={<RoleChip role={r} />} sub={t(ROLE_TEXT[r])} />
          ))}
        </Rows>
        <p className="faint mt-sm">{t("team.rolesText")}</p>
      </Panel>
    </AdminFrame>
  );
}

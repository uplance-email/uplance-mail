// The team role on the admin user page (PUT /api/admin/users/{id}/role):
// the roles the viewer may set for this person, and for the owner, handing
// ownership over (they become admin; the new owner needs two-factor
// sign-in). The person's app follows at once (staff.role_changed). A role
// that needs the required documents signed (internal/admin/roles.go) is
// refused here before any dialog when the user page says some are missing.

import { useEffect, useState, type FormEvent } from "react";
import { api, can, staffRank, useSession, useUser } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Button, ButtonRow, InlineForm, Section, Select } from "@/components/ui";
import { useT } from "./i18n";
import { ROLE_LABEL, ROLE_TEXT, roleChoices, roleName, type RoleName } from "./roles";
import type { AdminUser } from "./types";

export function RoleSection({ u, missing = [], onChanged }: { u: AdminUser; missing?: string[]; onChanged: () => void }) {
  const t = useT();
  const me = useUser();
  const toast = useToast();
  const confirm = useConfirm();
  const current = roleName(u.staffRole);
  const [role, setRole] = useState<RoleName>(current);
  const [busy, setBusy] = useState(false);
  useEffect(() => setRole(current), [current]);

  const choices = roleChoices(me, u);
  if (choices.length === 0) return null;

  // The same rule as the server's: a new role, or one of no lower rank,
  // needs the required documents; taking a role and the handover do not.
  const gated = (r: RoleName) => r !== "none" && r !== "owner" && staffRank(r) >= staffRank(u.staffRole);
  const blocked = role !== current && gated(role) && missing.length > 0;
  const missingText = t("role.signMissing", { email: u.email, docs: missing.join("; ") });

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (role === current) return;
    if (blocked) { toast.error(missingText); return; }
    if (role === "admin" && !(await confirm({ title: t("role.adminTitle", { email: u.email }), body: t("role.adminBody"), ok: t("role.change"), danger: false }))) return;
    // Taking rights away is asked for too: the person loses them at once.
    if (role === "none" && !(await confirm({ title: t("role.removeTitle", { email: u.email }), body: t("role.removeBody", { email: u.email }), ok: t("role.change") }))) return;
    if (role !== "none" && staffRank(role) < staffRank(u.staffRole) &&
      !(await confirm({ title: t("role.demoteTitle", { email: u.email, role: t(ROLE_LABEL[role]) }), body: t("role.demoteBody", { email: u.email }), ok: t("role.change") }))) return;
    // Sideways (moderator and support): other rights, some of them lost at once.
    if (role !== "none" && staffRank(u.staffRole) > 0 && staffRank(role) === staffRank(u.staffRole) &&
      !(await confirm({ title: t("role.switchTitle", { email: u.email, role: t(ROLE_LABEL[role]) }), body: t("role.switchBody", { email: u.email }), ok: t("role.change") }))) return;
    setBusy(true);
    try {
      await api.put(`/api/admin/users/${u.id}/role`, { role });
      toast(t("role.changed"));
      onChanged();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title={t("role.label")} icon="user-check" text={t("role.sectionText")}>
      {u.status !== "active" && <p className="faint">{t("role.suspended")}</p>}
      {choices.length > 1 && (
        <>
          <InlineForm onSubmit={save}>
            <Select value={role} onChange={e => setRole(e.target.value as RoleName)} aria-label={t("role.label")}
              options={choices.map(r => ({ value: r, label: t(ROLE_LABEL[r]) }))} />
            <Button type="submit" variant="primary" loading={busy} disabled={role === current}>{t("role.change")}</Button>
          </InlineForm>
          <p className="faint">{t(ROLE_TEXT[role])}</p>
          {blocked && <p className="faint">{missingText}</p>}
        </>
      )}
    </Section>
  );
}

/**
 * Only the owner sees it, on someone else's active account. twoFactor: the
 * target has two-factor sign-in on (null while unknown); the new owner needs
 * it, so the button waits for it.
 */
export function OwnerHandover({ u, twoFactor, onDone }: { u: AdminUser; twoFactor: boolean | null; onDone: () => void }) {
  const t = useT();
  const me = useUser();
  const { refresh } = useSession();
  const toast = useToast();
  const confirm = useConfirm();
  const [busy, setBusy] = useState(false);
  if (!can(me, "owner") || me.id === u.id || u.status !== "active") return null;

  const hand = async () => {
    if (!(await confirm({ title: t("owner.confirmTitle", { email: u.email }), body: t("owner.confirmBody", { email: u.email }), ok: t("owner.title") }))) return;
    setBusy(true);
    try {
      await api.put(`/api/admin/users/${u.id}/role`, { role: "owner" });
      toast(t("owner.done"));
      await refresh().catch(() => undefined);
      onDone();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title={t("owner.title")} danger text={t("owner.text", { email: u.email })}>
      <ButtonRow><Button variant="danger" loading={busy} disabled={twoFactor !== true} onClick={() => void hand()}>{t("owner.title")}</Button></ButtonRow>
      {twoFactor === false && <p className="faint">{t("owner.needs2fa", { email: u.email })}</p>}
    </Section>
  );
}

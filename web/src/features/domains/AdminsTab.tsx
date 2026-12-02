import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { api, errorMessage, isApiError, useUser, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, Divider, EmptyState, Field, Input, Panel, PanelHead, Row, Rows, Spinner,
} from "@/components/ui";
import type { Domain, DomainAdmin, DomainInvite } from "./types";
import { useT } from "./i18n";
import { formatDate, useLoad } from "./util";

/**
 * The "Administrators" tab: people besides the owner who manage this
 * domain's mailboxes and aliases. The owner (and server admins) invite and
 * remove them; nobody becomes an administrator before accepting the
 * invitation in their own account (DomainInvitesBanner). Pending
 * invitations are listed apart and can be revoked. An administrator sees
 * the list of administrators and may step down.
 */
export function AdminsTab({ domain }: { domain: Domain }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const navigate = useNavigate();
  const me = useUser();
  const canGrant = domain.role !== "admin";
  const { data, error, reload } = useLoad(signal => api.get<Page<DomainAdmin>>(`/api/domains/${domain.id}/admins`, { signal }), [domain.id]);
  const invites = useLoad(signal => canGrant
    ? api.get<Page<DomainInvite>>(`/api/domains/${domain.id}/admins/invites`, { signal })
    : Promise.resolve<Page<DomainInvite>>({ items: [], nextCursor: null }), [domain.id, canGrant]);
  const [email, setEmail] = useState("");
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFieldError(null);
    try {
      const inv = await api.post<DomainInvite>(`/api/domains/${domain.id}/admins`, { email: email.trim() });
      toast(t("adm.invited", { email: inv.email, date: formatDate(inv.expiresAt) }));
      setEmail("");
      void invites.reload();
    } catch (err) {
      setFieldError(isApiError(err, "validation_failed") ? err.fields.email ?? err.message : errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (inv: DomainInvite) => {
    const ok = await confirm({ title: t("adm.revokeTitle", { email: inv.email }), body: t("adm.revokeBody"), ok: t("adm.revoke") });
    if (!ok) return;
    try {
      await api.delete(`/api/domains/${domain.id}/admins/invites/${inv.id}`);
      toast(t("adm.revoked"));
    } catch (err) { toast.error(err); }
    void invites.reload();
  };

  const remove = async (a: DomainAdmin) => {
    const self = a.userId === me.id;
    const ok = await confirm(self
      ? { title: t("adm.stepDownTitle", { domain: domain.displayName }), body: t("adm.stepDownBody"), ok: t("adm.stepDown") }
      : { title: t("adm.removeTitle", { email: a.email }), body: t("adm.removeBody"), ok: t("action.remove") });
    if (!ok) return;
    try {
      await api.delete(`/api/domains/${domain.id}/admins/${a.userId}`);
      if (self && !canGrant) {
        toast(t("adm.steppedDown", { domain: domain.displayName }));
        navigate("/domains");
        return;
      }
      toast(t("adm.removed"));
      void reload();
    } catch (err) { toast.error(err); }
  };

  return (
    <Panel>
      <PanelHead title={t("tab.admins")} icon="users" />
      <div className="stack">
        <p className="muted">
          {t("adm.text", { domain: domain.displayName })}
          {domain.kind === "user" && ` ${t("adm.textPlan")}`}
        </p>
        {error && <Alert tone="error">{error}</Alert>}
        {!data ? !error && <Spinner /> : data.items.length === 0 ? (
          <EmptyState icon="users" title={t("adm.empty")}>
            {canGrant ? t("adm.emptyGrant") : t("adm.emptyOwnerOnly")}
          </EmptyState>
        ) : (
          <Rows>
            {data.items.map(a => (
              <Row key={a.userId} icon="user-check" title={a.email}
                sub={<>
                  {a.displayName && <>{a.displayName} · </>}
                  {a.addedBy ? t("adm.addedBy", { date: formatDate(a.createdAt), by: a.addedBy }) : t("adm.added", { date: formatDate(a.createdAt) })}
                </>}
                actions={(canGrant || a.userId === me.id)
                  ? <Button square size="sm" icon="trash" aria-label={t("action.remove")} tooltip={a.userId === me.id ? t("adm.stepDown") : t("action.remove")} onClick={() => void remove(a)} />
                  : undefined}
              />
            ))}
          </Rows>
        )}
        {canGrant && invites.data && invites.data.items.length > 0 && (
          <>
            <Divider>{t("adm.pending")}</Divider>
            <Rows>
              {invites.data.items.map(inv => (
                <Row key={inv.id} icon="clock" title={inv.email}
                  sub={t("adm.pendingSub", { date: formatDate(inv.expiresAt) })}
                  actions={<Button square size="sm" icon="x" aria-label={t("adm.revoke")} tooltip={t("adm.revoke")} onClick={() => void revoke(inv)} />}
                />
              ))}
            </Rows>
          </>
        )}
        {canGrant && invites.error && <Alert tone="error">{invites.error}</Alert>}
        {canGrant && (
          <form className="stack" onSubmit={add}>
            <Field label={t("adm.add")} hint={fieldError ?? t("adm.addHint")}>
              <Input type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder="name@example.com" required />
            </Field>
            <div className="btn-row"><Button type="submit" variant="primary" icon="plus" loading={busy} disabled={!email.trim()}>{t("adm.invite")}</Button></div>
          </form>
        )}
      </div>
    </Panel>
  );
}

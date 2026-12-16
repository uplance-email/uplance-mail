import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { api, errorMessage, isApiError, mayActOn, useCan, useUser, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, ButtonRow, Dialog, EmptyState, Facts, Field, Input, Meter, Panel, PanelHead, Row, Rows,
  Section, Select, Spinner, Status, Switch, Tabs,
} from "@/components/ui";
import { AccountNumberSecret } from "@/features/auth/AccountNumberSecret";
import { t as tAuth } from "@/features/auth/i18n";
import { NewPasswordField } from "@/features/auth/PasswordStrength";
import { SetupLinkShown } from "@/features/auth/SetupLink";
import { formatBytes, formatDate, useLoad } from "@/features/domains/util";
import { checkPassword } from "@/lib/passwordPolicy";
import { AdminFrame } from "./AdminFrame";
import { AuditRow } from "./AuditPage";
import { UserBillingPanel, useUserBilling } from "./billing/UserBilling";
import { useT as useBillingT } from "./billing/i18n";
import { t as liveT, useT } from "./i18n";
import { ActivityLog } from "./logs/ActivityLog";
import { SendingSection } from "./pools/SendingSection";
import { useT as useReferralT } from "./referral/i18n";
import { UserReferralPanel } from "./referral/UserReferral";
import { OwnerHandover, RoleSection } from "./RoleSection";
import { ROLE_LABEL, RoleChip, roleName } from "./roles";
import type { AdminUser, Tier, UserDetail } from "./types";
import { UserTwoFactor, useUserTwoFactor } from "./UserTwoFactor";
import { useT as useNoticeT } from "./i18nNotices";
import { SuspendDialog } from "./SuspendDialog";
import { TakedownDialog } from "./TakedownDialog";

const GB = 1024 ** 3;
const lim = (n: number) => (n < 0 ? liveT("word.unlimited") : liveT.number(n));
const KINDS: Record<string, "user.kind.mailbox" | "user.kind.alias" | "user.kind.catchall"> = { mailbox: "user.kind.mailbox", alias: "user.kind.alias", catchall: "user.kind.catchall" };

export function UserPage() {
  const t = useT();
  const { id } = useParams();
  const me = useUser();
  const toast = useToast();
  const confirm = useConfirm();
  const navigate = useNavigate();
  const { data, error, reload } = useLoad(signal => api.get<UserDetail>(`/api/admin/users/${id}`, { signal }), [id]);
  const tfa = useUserTwoFactor(Number(id));
  const billing = useUserBilling(Number(id));
  const [dialog, setDialog] = useState<"edit" | "password" | "suspend" | "takedown" | null>(null);
  // A new setup link (an account still without a password), shown once.
  const [setupUrl, setSetupUrl] = useState<string | null>(null);
  const tn = useNoticeT();
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "activity" ? "activity" : "overview";
  const u = data?.user;
  const self = u?.id === me.id;
  // What the viewer may do here (the server checks the same): their
  // permission, and on someone else a rank above theirs (support and
  // moderator only on customers, admin below admin, the owner on everyone).
  const can = useCan();
  const above = !!u && mayActOn(me, u);
  const may = {
    edit: can("admin") && (self || above),
    password: can("support") && above,
    resetTwoFactor: can("support") && above,
    suspend: can("moderate") && above,
    remove: can("admin") && above,
    // Sending pool, pool limits and trusted flag: a rank above (the owner
    // also on their own); a team member's only by the owner.
    sending: can("admin") && (above || (self && can("owner"))) && (!u?.staffRole || can("owner")),
    // Taking an address off the account's suppression list.
    suppressions: can("admin") && (above || (self && can("owner"))),
    // A new setup link for an account that has no password yet.
    setupLink: can("admin") && above && !!u?.setupPending,
  };
  const newSetupLink = async () => {
    try {
      const r = await api.post<{ setupUrl: string }>(`/api/admin/users/${id}/setup-link`);
      setSetupUrl(r.setupUrl);
    } catch (e) { toast.error(e); }
  };

  const patch = async (body: object, done: string) => {
    try {
      await api.patch<AdminUser>(`/api/admin/users/${id}`, body);
      toast(done);
      void reload();
    } catch (e) { toast.error(e); }
  };
  const remove = async () => {
    if (!u || !(await confirm({ title: t("user.deleteTitle", { email: u.email }), body: t("user.deleteBody"), ok: t("action.delete") }))) return;
    try {
      await api.delete(`/api/admin/users/${id}`);
      toast(t("user.deleted"));
      navigate("/admin/users");
    } catch (e) { toast.error(e); }
  };

  return (
    <AdminFrame title={u?.email ?? t("user.title")} text={u && <>{u.displayName || t("user.noName")} · <Status tone={u.status === "active" ? "ok" : "danger"}>{u.status === "active" ? t("users.active") : u.status === "suspended" ? t("users.suspended") : u.status}</Status>{u.staffRole && <> · <RoleChip role={u.staffRole} /></>}{u.setupPending && <> · <Status tone="warn">{tAuth("setupLink.pending")}</Status></>}</>}
      actions={u && (may.edit || may.password || may.setupLink) && <>
        {may.edit && <Button icon="edit" onClick={() => setDialog("edit")}>{t("action.edit")}</Button>}
        {may.setupLink && <Button icon="link" onClick={() => void newSetupLink()}>{tAuth("setupLink.newLink")}</Button>}
        {may.password && <Button icon="key" onClick={() => setDialog("password")}>{t("field.password")}</Button>}
      </>}>
      {error && <Alert tone="error">{error}</Alert>}
      {!data || !u ? !error && <Spinner /> : (
        <>
          <Tabs label={t("user.sections")} value={tab} onChange={v => setParams(v === "overview" ? {} : { tab: v }, { replace: true })}
            items={[{ id: "overview", label: t("nav.admin.overview"), icon: "users" }, { id: "activity", label: t("user.activity"), icon: "activity" }]} />
          {tab === "activity" ? (
            <Panel>
              <PanelHead title={t("user.activity")} icon="activity" aside={can("moderate") && <Link to={`/admin/logs/delivery?address=${encodeURIComponent(u.email)}`}>{t("user.deliveryLog")}</Link>} />
              <ActivityLog userId={u.id} />
            </Panel>
          ) : (
            <>
            <Panel>
              <PanelHead title={t("nav.account")} icon="users" aside={<Link to="/admin/users">{t("user.allUsers")}</Link>} />
              <div className="stack">
                <Meter label={t("user.storage")} detail={t("limit.of", { used: formatBytes(u.usedBytes), max: u.quotaBytes > 0 ? formatBytes(u.quotaBytes) : t("word.unlimited") })} value={u.usedBytes} max={u.quotaBytes || 1} />
                {u.accountNumber && <AccountNumberSecret number={u.accountNumber} />}
                <Facts items={[
                  { label: t("role.label"), value: t(ROLE_LABEL[roleName(u.staffRole)]) },
                  { label: t("user.accountNumber"), value: <Status tone={u.accountNumberConfirmed ? "ok" : "warn"}>{u.accountNumberConfirmed ? t("user.numberSaved") : t("user.numberUnconfirmed")}</Status> },
                  { label: t("field.tier"), value: u.tierName },
                  { label: t("user.created"), value: formatDate(u.createdAt) },
                  { label: t("user.lastSignIn"), value: formatDate(u.lastLoginAt) },
                  { label: t("user.encryption"), value: <Status tone={u.encrypted ? "ok" : "neutral"}>{u.encrypted ? t("user.encrypted") : t("user.notEncrypted")}</Status> },
                  { label: tn("terms.label"), value: u.termsVersion && u.termsAcceptedAt ? tn("terms.value", { version: u.termsVersion, date: formatDate(u.termsAcceptedAt) }) : tn("terms.none") },
                  { label: t("overview.messages"), value: t("user.messagesIn", { messages: t.number(data.messages), count: data.mailboxes }) },
                  { label: t("field.sendPerHour"), value: u.sendPerHour !== null ? t("admin.own", { limit: lim(data.limits.sendPerHour) }) : lim(data.limits.sendPerHour) },
                  { label: t("field.sendPerDay"), value: u.sendPerDay !== null ? t("admin.own", { limit: lim(data.limits.sendPerDay) }) : lim(data.limits.sendPerDay) },
                  { label: t("field.maxRcpts"), value: lim(data.limits.maxRcpts) },
                  { label: t("field.ownDomains"), value: t("limit.of", { used: t.number(data.domains.length), max: lim(data.limits.maxDomains) }) },
                  { label: t("field.hideAliases"), value: t("user.hideAliases", { active: t.number(data.hideAliases.active), max: lim(data.hideAliases.limit), total: t.number(data.hideAliases.total) }) },
                ]} />
              </div>
            </Panel>
            <div className="dm-detail-grid">
              <Panel>
                <PanelHead title={t("user.addresses")} icon="at-sign" />
                {data.addresses.length === 0 ? <p className="muted">{t("admin.noneDot")}</p> : (
                  <Rows>{data.addresses.map(a => <Row key={a.id} icon={a.kind === "mailbox" ? "mail" : "forward"} title={a.email}
                    sub={(KINDS[a.kind] ? t(KINDS[a.kind]) : a.kind) + (a.forwards.length ? ` → ${a.forwards.join(", ")}` : "")} aside={!a.enabled ? <Status>{t("word.off")}</Status> : undefined} />)}</Rows>
                )}
              </Panel>
              <Panel>
                <PanelHead title={t("field.ownDomains")} icon="globe" />
                {data.domains.length === 0 ? <p className="muted">{t("admin.noneDot")}</p> : (
                  <Rows>{data.domains.map(d => <Row key={d.id} icon="globe" title={can("admin") ? <Link to={`/domains/${d.id}`} title={d.displayName}>{d.displayName}</Link> : d.displayName}
                    sub={`${t("admin.mailboxes", { count: d.mailboxes })} · ${t("admin.aliases", { count: d.aliases })}`} aside={<Status tone={d.verified ? "ok" : "warn"}>{d.verified ? t("admin.verified") : t("admin.pending")}</Status>} />)}</Rows>
                )}
              </Panel>
            </div>
            <UserBillingPanel state={billing} userId={u.id} onChanged={() => void reload()} />
            <UserReferralPanel userId={u.id} />
            {data.sending && <SendingSection key={`${u.id}:${data.sending.poolLimits.ownSendPerHour}:${data.sending.poolLimits.ownSendPerDay}`} userId={u.id}
              sending={data.sending} limits={data.limits} canEdit={may.sending} canRemove={may.suppressions} onChanged={() => void reload()} />}
            <UserTwoFactor state={tfa} userId={u.id} email={u.email} self={self} encrypted={u.encrypted} canReset={may.resetTwoFactor} />
            <Panel>
              <PanelHead title={t("user.recent")} icon="logs" aside={can("admin") && <Link to={`/admin/audit?user=${u.id}`}>{t("word.all")}</Link>} />
              {data.audit.length === 0 ? <EmptyState icon="logs" title={t("user.nothingLogged")} /> : <Rows>{data.audit.map(e => <AuditRow key={e.id} e={e} />)}</Rows>}
            </Panel>
            {!self && (
              <>
                <RoleSection u={u} missing={data.missingDocuments} onChanged={() => void reload()} />
                {may.suspend && <Section title={u.status === "active" ? t("user.suspend") : t("user.unsuspend")} icon="lock"
                  text={u.status === "active" ? t("user.suspendText") : t("user.unsuspendText")}>
                  <ButtonRow>
                    {u.status === "active"
                      ? <Button variant="danger-ghost" onClick={() => setDialog("suspend")}>{t("user.suspend")}</Button>
                      : <Button onClick={() => void patch({ status: "active" }, t("user.activeToast"))}>{t("user.unsuspend")}</Button>}
                  </ButtonRow>
                </Section>}
                {may.suspend && <Section title={tn("takedown.action")} icon="alert" text={tn("takedown.text")}>
                  <ButtonRow><Button onClick={() => setDialog("takedown")}>{tn("takedown.action")}</Button></ButtonRow>
                </Section>}
                {dialog === "takedown" && <TakedownDialog target={u.email} onClose={() => setDialog(null)} onSent={() => void reload()} />}
                {dialog === "suspend" && <SuspendDialog email={u.email} onClose={() => setDialog(null)}
                  onSuspend={async (statusReason, automatedDetection) => {
                    await patch({ status: "suspended", statusReason, automatedDetection }, t("user.suspendedToast"));
                    setDialog(null);
                  }} />}
                <OwnerHandover u={u} twoFactor={tfa.data && tfa.data !== "hidden" ? tfa.data.enabled : null} onDone={() => void reload()} />
                {may.remove && <Section title={t("user.delete")} danger text={t("user.deleteText")}>
                  <ButtonRow><Button variant="danger" onClick={() => void remove()}>{t("user.delete")}</Button></ButtonRow>
                </Section>}
              </>
            )}
            </>
          )}
          {dialog === "edit" && <EditDialog u={u} managed={!!billing.data?.managed} onClose={() => setDialog(null)}
            onDone={() => { setDialog(null); void reload(); void billing.reload(); }} />}
          {dialog === "password" && <PasswordDialog u={u} onClose={() => setDialog(null)} />}
          {setupUrl && (
            <Dialog open onClose={() => setSetupUrl(null)} title={tAuth("setupLink.newLink")}>
              <SetupLinkShown url={setupUrl} email={u.email} onDone={() => setSetupUrl(null)} />
            </Dialog>
          )}
        </>
      )}
    </AdminFrame>
  );
}

function optNum(s: string): number | null {
  return s.trim() === "" ? null : Number(s);
}

/** managed: the tier follows a Stripe subscription; changing it here ends that (internal/billing). */
function EditDialog({ u, managed, onClose, onDone }: { u: AdminUser; managed: boolean; onClose: () => void; onDone: () => void }) {
  const t = useT();
  const bt = useBillingT();
  const rt = useReferralT();
  const toast = useToast();
  const { data: tiers } = useLoad(signal => api.get<Page<Tier>>("/api/admin/tiers", { signal }).then(p => p.items), []);
  // The typed quota is the base: bonus storage (referral program) comes on top.
  const bonus = u.quotaBonusBytes ?? 0;
  const baseGB = u.quotaBytes > 0 ? String(+((u.quotaBytes - bonus) / GB).toFixed(2)) : "";
  const [f, setF] = useState({
    displayName: u.displayName, tierId: String(u.tierId), applyTierQuota: false,
    quotaGB: baseGB,
    perHour: u.sendPerHour === null ? "" : String(u.sendPerHour), perDay: u.sendPerDay === null ? "" : String(u.sendPerDay),
  });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        displayName: f.displayName, sendLimits: { perHour: optNum(f.perHour), perDay: optNum(f.perDay) },
      };
      if (Number(f.tierId) !== u.tierId) { body.tierId = Number(f.tierId); body.applyTierQuota = f.applyTierQuota; }
      if (!(Number(f.tierId) !== u.tierId && f.applyTierQuota) && f.quotaGB !== baseGB) body.quotaBytes = f.quotaGB ? Math.round(Number(f.quotaGB) * GB) : 0;
      await api.patch(`/api/admin/users/${u.id}`, body);
      toast(t("toast.saved"));
      onDone();
    } catch (err) {
      setError(isApiError(err, "validation_failed") ? Object.values(err.fields).join(" ") : errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("user.editTitle", { email: u.email })}>
      <form className="stack" onSubmit={submit}>
        <Field label={t("field.name")}><Input value={f.displayName} onChange={e => setF({ ...f, displayName: e.target.value })} /></Field>
        <div className="two">
          <Field label={t("field.tier")} hint={managed ? bt("user.managedHint") : undefined}>
            <Select value={f.tierId} onChange={e => setF({ ...f, tierId: e.target.value })}
              options={(tiers ?? [{ id: u.tierId, name: u.tierName } as Tier]).map(x => ({ value: String(x.id), label: x.name }))} />
          </Field>
          <Field label={t("field.quotaGB")} hint={bonus > 0 ? `${t("user.quotaHint")} ${rt("user.quotaBonus", { bonus: formatBytes(bonus) })}` : t("user.quotaHint")}>
            <Input type="number" min="0.1" step="0.1" value={f.quotaGB} disabled={Number(f.tierId) !== u.tierId && f.applyTierQuota}
              onChange={e => setF({ ...f, quotaGB: e.target.value })} />
          </Field>
        </div>
        {managed && Number(f.tierId) !== u.tierId && <Alert tone="warn">{bt("user.manualWarning")}</Alert>}
        {Number(f.tierId) !== u.tierId && <Switch label={t("user.useTierQuota")} checked={f.applyTierQuota} onChange={e => setF({ ...f, applyTierQuota: e.target.checked })} />}
        <div className="two">
          <Field label={t("field.sendPerHour")} hint={t("user.perHourHint")}>
            <Input type="number" min="-1" value={f.perHour} onChange={e => setF({ ...f, perHour: e.target.value })} />
          </Field>
          <Field label={t("field.sendPerDay")} hint={t("user.perDayHint")}>
            <Input type="number" min="-1" value={f.perDay} onChange={e => setF({ ...f, perDay: e.target.value })} />
          </Field>
        </div>
        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row"><Button onClick={onClose}>{t("action.cancel")}</Button><Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button></div>
      </form>
    </Dialog>
  );
}

function PasswordDialog({ u, onClose }: { u: AdminUser; onClose: () => void }) {
  const t = useT();
  const toast = useToast();
  const [pw, setPw] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // The same rule as the server's (internal/auth/passwordpolicy.go), live.
  const problem = checkPassword(pw, [u.email, u.accountNumber, u.displayName]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (problem) return;
    setBusy(true);
    try {
      await api.post(`/api/admin/users/${u.id}/password`, { password: pw });
      toast(t("user.passwordSet"));
      onClose();
    } catch (err) {
      setError(isApiError(err, "validation_failed") ? err.fields.password ?? err.message : errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("user.passwordTitle", { email: u.email })}>
      <form className="stack" onSubmit={submit}>
        {u.encrypted && <Alert>{t("user.passwordKeys")}</Alert>}
        <NewPasswordField label={t("user.newPassword")} autoFocus required other value={pw} problem={problem} error={error}
          onChange={v => { setPw(v); setError(null); }} />
        <div className="btn-row"><Button onClick={onClose}>{t("action.cancel")}</Button><Button type="submit" variant="primary" loading={busy} disabled={!!problem}>{t("user.setPassword")}</Button></div>
      </form>
    </Dialog>
  );
}

import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { api, errorMessage, isApiError, query, useCan, type Page } from "@/api";
import { useToast } from "@/components/providers";
import {
  Alert, Avatar, Button, Checkbox, Chip, Dialog, EmptyState, Field, Input, Panel, Row, Rows, Select, Spinner, Status,
} from "@/components/ui";
import { NewPasswordField } from "@/features/auth/PasswordStrength";
import { SetupLinkShown, SetupModeField, type SetupMode } from "@/features/auth/SetupLink";
import { formatBytes } from "@/features/domains/util";
import { checkPassword } from "@/lib/passwordPolicy";
import { AdminFrame } from "./AdminFrame";
import { t as tAuth } from "@/features/auth/i18n";
import { useT } from "./i18n";
import { ROLE_LABEL, RoleChip } from "./roles";
import type { AdminUser, Tier } from "./types";

const GB = 1024 ** 3;
const ROLE_FILTERS = ["staff", "owner", "admin", "moderator", "support", "none"] as const;

export function UsersPage() {
  const t = useT();
  const navigate = useNavigate();
  const can = useCan();
  const [params] = useSearchParams();
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [role, setRole] = useState(() => {
    const r = params.get("role") ?? "";
    return (ROLE_FILTERS as readonly string[]).includes(r) ? r : "";
  });
  // Administrators only (the overview's count of accounts still on sign-in v1).
  const [signin, setSignin] = useState(() => (can("admin") && params.get("signin") === "v1" ? "v1" : ""));
  const [items, setItems] = useState<AdminUser[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const load = async (more: boolean, signal?: AbortSignal) => {
    setLoading(true);
    try {
      const p = await api.get<Page<AdminUser>>("/api/admin/users" + query({ q, status, role, signin, limit: 50, cursor: more ? cursor : null }), { signal });
      setItems(xs => (more ? [...xs, ...p.items] : p.items));
      setCursor(p.nextCursor);
      setError(null);
    } catch (e) {
      if (!signal?.aborted) setError(errorMessage(e));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  };
  useEffect(() => {
    const c = new AbortController();
    const timer = setTimeout(() => void load(false, c.signal), q ? 250 : 0);
    return () => { clearTimeout(timer); c.abort(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q, status, role, signin]);

  return (
    <AdminFrame title={t("nav.admin.users")} actions={can("admin") && <Button variant="primary" icon="plus" onClick={() => setCreating(true)}>{t("users.new")}</Button>}>
      <Panel>
        <div className="dm-filters">
          <Input type="search" placeholder={t("users.search")} value={q} onChange={e => setQ(e.target.value)} aria-label={t("users.searchLabel")} />
          <Select value={status} onChange={e => setStatus(e.target.value)} aria-label={t("admin.statusLabel")} style={{ width: "auto" }}
            options={[{ value: "", label: t("users.everyone") }, { value: "active", label: t("users.active") }, { value: "suspended", label: t("users.suspended") }]} />
          <Select value={role} onChange={e => setRole(e.target.value)} aria-label={t("role.label")} style={{ width: "auto" }}
            options={[{ value: "", label: t("role.filterAll") }, ...ROLE_FILTERS.map(r => ({
              value: r, label: r === "staff" ? t("role.filterStaff") : r === "none" ? t("role.filterNone") : t(ROLE_LABEL[r]),
            }))]} />
          {can("admin") && (
            <Select value={signin} onChange={e => setSignin(e.target.value)} aria-label={t("users.signInLabel")} style={{ width: "auto" }}
              options={[{ value: "", label: t("users.signInAll") }, { value: "v1", label: t("users.signInV1") }]} />
          )}
        </div>
        {error && <Alert tone="error" className="mt">{error}</Alert>}
        {!loading && items.length === 0 ? <div className="mt"><EmptyState icon="users" title={t("users.nobody")} /></div> : (
          <Rows className="mt-sm users-list">
            {items.map(u => (
              <Row key={u.id} leading={<Avatar name={u.displayName || u.email} />} style={{ cursor: "pointer" }}
                onClick={() => navigate(`/admin/users/${u.id}`)}
                title={<Link to={`/admin/users/${u.id}`} title={u.email} onClick={e => e.stopPropagation()}>{u.email}</Link>}
                sub={`${u.displayName ? u.displayName + " · " : ""}${u.tierName} · ${u.quotaBytes > 0 ? t("limit.of", { used: formatBytes(u.usedBytes), max: formatBytes(u.quotaBytes) }) : formatBytes(u.usedBytes)}`}
                aside={<>
                  {u.encrypted && <Chip>{t("users.encrypted")}</Chip>}
                  {u.setupPending && <Status tone="warn">{tAuth("setupLink.pending")}</Status>}
                  <RoleChip role={u.staffRole} />
                  {u.status === "suspended" && <Status tone="danger">{t("users.suspended")}</Status>}
                </>}
              />
            ))}
          </Rows>
        )}
        {loading && <div className="btn-row mt"><Spinner /><span className="muted">{t("word.loading")}</span></div>}
        {cursor && !loading && <div className="btn-row mt"><Button onClick={() => void load(true)}>{t("action.loadMore")}</Button></div>}
      </Panel>
      {creating && <NewUserDialog owner={can("owner")} onClose={() => setCreating(false)} onCreated={u => navigate(`/admin/users/${u.id}`)} />}
    </AdminFrame>
  );
}

/**
 * owner: the viewer may create an admin right away (only the owner gives the
 * admin role). The account gets no password from here unless "Initial
 * password" is chosen: by default the answer carries a setup link, shown
 * once (docs/E2EE.md, "Account creation").
 */
function NewUserDialog({ owner, onClose, onCreated }: { owner: boolean; onClose: () => void; onCreated: (u: AdminUser) => void }) {
  const t = useT();
  const toast = useToast();
  const [tiers, setTiers] = useState<Tier[]>([]);
  const [form, setForm] = useState({ email: "", displayName: "", password: "", tierId: "", quotaGB: "", isAdmin: false });
  const [mode, setMode] = useState<SetupMode>("link");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tiersError, setTiersError] = useState<string | null>(null);
  const [tiersTry, setTiersTry] = useState(0);
  // While documents are required before a team role, a new account cannot
  // be an administrator: it has signed nothing (internal/admin/users.go).
  const [signGate, setSignGate] = useState(false);
  useEffect(() => {
    if (!owner) return;
    const ctl = new AbortController();
    api.get<{ requiredDocuments?: number }>("/api/admin/team", { signal: ctl.signal })
      .then(r => setSignGate((r.requiredDocuments ?? 0) > 0), () => undefined);
    return () => ctl.abort();
  }, [owner]);
  // The created account and its setup link, shown once.
  const [created, setCreated] = useState<{ user: AdminUser; url: string } | null>(null);
  useEffect(() => {
    const ctl = new AbortController();
    setTiersError(null);
    api.get<Page<Tier>>("/api/admin/tiers", { signal: ctl.signal }).then(p => setTiers(p.items), e => { if (!ctl.signal.aborted) setTiersError(errorMessage(e)); });
    return () => ctl.abort();
  }, [tiersTry]);
  // The same rule as the server's (internal/auth/passwordpolicy.go), live.
  const problem = mode === "password" ? checkPassword(form.password, [form.email, form.displayName]) : null;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (problem) return;
    setBusy(true);
    setFields({});
    setError(null);
    try {
      const u = await api.post<AdminUser & { setupUrl?: string }>("/api/admin/users", {
        email: form.email, displayName: form.displayName, setup: mode, ...(mode === "password" ? { password: form.password } : {}),
        ...(owner && !signGate && form.isAdmin ? { isAdmin: true } : {}),
        tierId: Number(form.tierId) || 0, quotaBytes: form.quotaGB ? Math.round(Number(form.quotaGB) * GB) : 0,
      });
      toast(t("users.created"));
      if (u.setupUrl) setCreated({ user: u, url: u.setupUrl });
      else onCreated(u);
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      else setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  if (created) {
    return (
      <Dialog open onClose={() => onCreated(created.user)} title={tAuth("setupLink.title")}>
        <SetupLinkShown url={created.url} email={created.user.email} onDone={() => onCreated(created.user)} />
      </Dialog>
    );
  }
  return (
    <Dialog open onClose={onClose} title={t("users.new")}>
      <form className="stack" onSubmit={submit}>
        <Field label={t("field.email")} hint={fields.email ?? t("users.emailHint")}>
          <Input type="email" value={form.email} onChange={e => setForm({ ...form, email: e.target.value })} required autoFocus />
        </Field>
        <Field label={t("field.name")}><Input value={form.displayName} onChange={e => setForm({ ...form, displayName: e.target.value })} /></Field>
        <SetupModeField value={mode} onChange={setMode} />
        {mode === "password" && (
          <NewPasswordField label={t("field.password")} required other value={form.password} problem={problem} error={fields.password}
            onChange={v => { setForm({ ...form, password: v }); if (fields.password) setFields(({ password: _, ...rest }) => rest); }} />
        )}
        <div className="two">
          <Field label={t("field.tier")}>
            <Select value={form.tierId} onChange={e => setForm({ ...form, tierId: e.target.value })}
              options={[{ value: "", label: t("word.default") }, ...tiers.map(x => ({ value: String(x.id), label: x.name }))]} />
          </Field>
          <Field label={t("field.quotaGB")} hint={fields.quotaBytes ?? t("users.quotaHint")}>
            <Input type="number" min="0.1" step="0.1" value={form.quotaGB} onChange={e => setForm({ ...form, quotaGB: e.target.value })} />
          </Field>
        </div>
        {owner && (signGate
          ? <p className="faint">{t("users.adminNeedsSign")}</p>
          : <Checkbox label={t("field.administrator")} checked={form.isAdmin} onChange={e => setForm({ ...form, isAdmin: e.target.checked })} />)}
        {tiersError && (
          <Alert tone="error">
            {t("users.tiersFailed")} {tiersError}
            <span className="btn-row mt-sm"><Button size="sm" icon="refresh" onClick={() => setTiersTry(n => n + 1)}>{t("action.retry")}</Button></span>
          </Alert>
        )}
        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row"><Button onClick={onClose}>{t("action.cancel")}</Button><Button type="submit" variant="primary" loading={busy} disabled={!!problem}>{t("action.create")}</Button></div>
      </form>
    </Dialog>
  );
}

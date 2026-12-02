// Discord link (route /admin/discord): configuration status, the number of
// linked accounts (a count, never a list), the role settings (community
// roles and the team roles after the staff role) and "sync roles now".
// Mirrors internal/discord (admin.go).

import { useEffect, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Facts, Field, Input, Panel, PanelHead, Spinner, Status, Switch } from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import { useT } from "./i18n";
import "./discord.css";

type SyncResult = { at: string; members: number; changed: number; skipped: number; failed: number; error?: string; forbidden?: boolean };

/** The last refused role change outside a full sync (a link, a staff role change, a removal). */
type RoleError = { at: string; source: "link" | "staff" | "unlink" | "audit"; error: string; forbidden: boolean };

/** The last role check against the server's member list (every five minutes). */
type CheckResult = { at: string; members: number; fixed: number; failed: number; intent?: boolean };

type DiscordAdmin = {
  configured: boolean;
  env: Array<{ name: string; set: boolean }>;
  problems: string[];
  redirectUri: string;
  enabled: boolean;
  roleVerified: string;
  roleEarlyAdopter: string;
  earlyAdopterCount: number;
  roleTeam: string;
  roleModerator: string;
  roleSupport: string;
  linked: number;
  syncing: boolean;
  lastSync: SyncResult | null;
  roleError: RoleError | null;
  lastCheck: CheckResult | null;
};

type RoleKey = "roleVerified" | "roleEarlyAdopter" | "roleTeam" | "roleModerator" | "roleSupport";

// The role id fields, in the server's order (a clash is reported on the
// later one). name is the role's name on Discord, the same in every language.
const ROLES = [
  { key: "roleVerified", name: "Verified", label: "settings.roleVerified", hint: "settings.roleVerifiedHint" },
  { key: "roleEarlyAdopter", name: "Early Adopter", label: "settings.roleEarly", hint: "settings.roleEarlyHint" },
  { key: "roleTeam", name: "Team", label: "settings.roleTeam", hint: "settings.roleTeamHint" },
  { key: "roleModerator", name: "Moderator", label: "settings.roleModerator", hint: "settings.roleModeratorHint" },
  { key: "roleSupport", name: "Support", label: "settings.roleSupport", hint: "settings.roleSupportHint" },
] as const satisfies ReadonlyArray<{ key: RoleKey; name: string; label: string; hint: string }>;

type Role = (typeof ROLES)[number];
const COMMUNITY_ROLES = ROLES.filter(r => r.key === "roleVerified" || r.key === "roleEarlyAdopter");
const TEAM_ROLES = ROLES.filter(r => r.key === "roleTeam" || r.key === "roleModerator" || r.key === "roleSupport");

const SNOWFLAKE = /^[1-9][0-9]{14,19}$/;

export function DiscordAdminPage() {
  const t = useT();
  const toast = useToast();
  const st = useLoad(signal => api.get<DiscordAdmin>("/api/admin/discord", { signal }), []);
  const [busy, setBusy] = useState(false);
  const d = st.data;

  // While a sync runs, look again every few seconds.
  const syncing = !!d?.syncing;
  const reload = st.reload;
  useEffect(() => {
    if (!syncing) return;
    const id = window.setInterval(() => { void reload(); }, 3000);
    return () => window.clearInterval(id);
  }, [syncing, reload]);

  async function syncNow() {
    setBusy(true);
    try {
      await api.post("/api/admin/discord/sync");
      toast(t("page.syncStarted"));
      window.setTimeout(() => { void st.reload(); }, 800);
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AdminFrame title={t("page.title")} text={t("page.text")}
      actions={d?.configured && (
        <Button variant="primary" icon="refresh" loading={busy} disabled={syncing} onClick={() => void syncNow()}>
          {syncing ? t("status.running") : t("page.sync")}
        </Button>
      )}>
      {st.error && <Alert tone="error">{st.error}</Alert>}
      {!d ? (st.loading && <Panel><div className="btn-row"><Spinner /><span className="muted">{t("word.loading")}</span></div></Panel>) : (
        <div className="dca">
          <StatusPanel d={d} />
          <SettingsPanel d={d} onSaved={() => void st.reload()} />
          <EnvPanel d={d} />
        </div>
      )}
    </AdminFrame>
  );
}

function StatusPanel({ d }: { d: DiscordAdmin }) {
  const t = useT();
  const s = d.lastSync;
  const re = d.roleError;
  // Discord refused for want of a permission: the bot's role must be above
  // every role it gives.
  const c = d.lastCheck;
  // The member list was refused: the bot lacks the Server Members Intent.
  const intent = !!c?.intent;
  const forbidden = !intent && ((!!s && s.failed > 0 && !!s.forbidden) || !!re?.forbidden);
  return (
    <Panel>
      <PanelHead title={t("status.title")} icon="message" />
      {d.problems.length > 0 && <Alert tone="warn">{d.problems.join(" · ")}</Alert>}
      {s && s.failed > 0 && s.error && <Alert tone="error"><span className="dca-wrap">{t("status.syncError", { error: s.error })}</span></Alert>}
      {re && (
        <Alert tone="error">
          <span className="dca-wrap">{t(`status.roleError.${re.source}`, { error: re.error, at: formatDate(re.at) })}</span>
        </Alert>
      )}
      {forbidden && <Alert tone="warn">{t("status.forbiddenHint")}</Alert>}
      {intent && <Alert tone="warn">{t("status.intentHint")}</Alert>}
      <Facts items={[
        { label: t("status.config"), value: d.configured ? <Status tone="ok">{t("status.configured")}</Status> : <Status tone="warn">{t("status.notConfigured")}</Status> },
        { label: t("status.feature"), value: d.enabled ? <Status tone="ok">{t("status.on")}</Status> : <Status tone="neutral">{t("status.off")}</Status> },
        { label: t("status.linked"), value: <b className="dca-count">{t.number(d.linked)}</b> },
        { label: t("status.redirect"), value: <span className="dca-wrap">{d.redirectUri || "—"}</span>, mono: true },
        {
          label: t("status.lastSync"),
          value: d.syncing ? <span className="btn-row"><Spinner /><span className="muted">{t("status.running")}</span></span>
            : s ? <span className="dca-wrap">{formatDate(s.at)} · {t("status.syncSummary", { members: t.number(s.members), changed: t.number(s.changed), skipped: t.number(s.skipped), failed: t.number(s.failed) })}</span>
              : t("status.never"),
        },
        {
          label: t("status.lastCheck"),
          value: c ? <span className="dca-wrap">{formatDate(c.at)} · {t("status.checkSummary", { members: t.number(c.members), fixed: t.number(c.fixed), failed: t.number(c.failed) })}</span>
            : t("status.never"),
        },
      ]} />
    </Panel>
  );
}

function SettingsPanel({ d, onSaved }: { d: DiscordAdmin; onSaved: () => void }) {
  const t = useT();
  const toast = useToast();
  const [enabled, setEnabled] = useState(d.enabled);
  const [ids, setIds] = useState<Record<RoleKey, string>>(() => ({
    roleVerified: d.roleVerified, roleEarlyAdopter: d.roleEarlyAdopter,
    roleTeam: d.roleTeam, roleModerator: d.roleModerator, roleSupport: d.roleSupport,
  }));
  const [count, setCount] = useState(String(d.earlyAdopterCount));
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  // A saved role id that is no longer used for anything is taken back from everyone.
  const kept = ROLES.map(r => ids[r.key].trim());
  const replaced = ROLES.some(r => d[r.key] !== "" && !kept.includes(d[r.key]));

  async function save(e: FormEvent) {
    e.preventDefault();
    const f: Record<string, string> = {};
    ROLES.forEach((r, i) => {
      const v = kept[i];
      if (!v) return;
      if (!SNOWFLAKE.test(v)) { f[r.key] = t("settings.snowflake"); return; }
      // One role id serves one purpose.
      const clash = ROLES.findIndex((_, j) => j < i && kept[j] === v);
      if (clash >= 0) f[r.key] = t("settings.duplicate", { role: ROLES[clash].name });
    });
    setFields(f);
    if (Object.keys(f).length) return;
    setBusy(true);
    try {
      await api.put("/api/admin/discord", {
        enabled, earlyAdopterCount: Number(count) || 0,
        ...Object.fromEntries(ROLES.map((r, i) => [r.key, kept[i]])),
      });
      toast(t("page.saved"));
      onSaved();
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields ?? {});
      else toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  const roleField = (r: Role) => (
    <Field key={r.key} label={t(r.label)} hint={fields[r.key] ?? t(r.hint)}>
      <Input code inputMode="numeric" autoComplete="off" spellCheck={false} maxLength={20} value={ids[r.key]}
        aria-invalid={!!fields[r.key]} placeholder="123456789012345678"
        onChange={e => { const v = e.target.value.replace(/\D/g, ""); setIds(cur => ({ ...cur, [r.key]: v })); }} />
    </Field>
  );

  return (
    <Panel>
      <PanelHead title={t("settings.title")} icon="settings" />
      <form className="stack dca-form" onSubmit={save}>
        <Switch label={t("settings.enabled")} description={t("settings.enabledHint")} checked={enabled} onChange={e => setEnabled(e.target.checked)} />
        {COMMUNITY_ROLES.map(roleField)}
        <Field label={t("settings.count")} hint={fields.earlyAdopterCount ?? t("settings.countHint")}>
          <Input type="number" inputMode="numeric" min={0} max={1000000} value={count}
            aria-invalid={!!fields.earlyAdopterCount} onChange={e => setCount(e.target.value)} />
        </Field>
        <div className="dca-sub">
          <h3>{t("settings.teamTitle")}</h3>
          <p className="muted dca-wrap">{t("settings.teamText")}</p>
        </div>
        {TEAM_ROLES.map(roleField)}
        {replaced && <Alert tone="warn">{t("settings.roleReplaced")}</Alert>}
        <ButtonRow end><Button type="submit" variant="primary" loading={busy}>{t("settings.save")}</Button></ButtonRow>
      </form>
    </Panel>
  );
}

function EnvPanel({ d }: { d: DiscordAdmin }) {
  const t = useT();
  return (
    <Panel>
      <PanelHead title={t("env.title")} icon="server" />
      <p className="muted dca-wrap">{t("env.text")}</p>
      <ul className="dca-env">
        {d.env.map(v => (
          <li key={v.name}>
            <span className="mono dca-wrap">{v.name}</span>
            {v.set ? <Status tone="ok">{t("env.set")}</Status> : <Status tone="warn">{t("env.missing")}</Status>}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

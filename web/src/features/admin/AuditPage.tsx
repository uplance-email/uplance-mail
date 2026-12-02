import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { api, errorMessage, query, type Page } from "@/api";
import { Alert, Button, EmptyState, Input, Panel, Row, Rows, Select, Spinner } from "@/components/ui";
import { formatDate } from "@/features/domains/util";
import { AdminFrame } from "./AdminFrame";
import { useT, type Key } from "./i18n";
import type { AuditEntry } from "./types";
import { useAuditActionLabel } from "./auditActions";
import { ROLE_LABEL, type RoleName } from "./roles";

function detailText(d: Record<string, unknown>): string {
  const parts = Object.entries(d).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`);
  return parts.join(" · ");
}

/** A team role in the audit detail: "" (and "none") is no role. */
function roleWord(t: ReturnType<typeof useT>, v: unknown): string {
  const r = (typeof v === "string" && v) || "none";
  return r in ROLE_LABEL ? t(ROLE_LABEL[r as RoleName]) : r;
}

export function AuditRow({ e }: { e: AuditEntry }) {
  const t = useT();
  const who = e.userEmail || (e.userId ? t("admin.userId", { id: e.userId }) : e.actor || t("admin.system"));
  // A role change reads "Support → Keine Rolle" (internal/admin/roles.go writes {from, to}).
  const detail = e.action === "admin.user.role" && !!e.detail && ("from" in e.detail || "to" in e.detail) ? `${roleWord(t, e.detail.from)} → ${roleWord(t, e.detail.to)}` : detailText(e.detail);
  const label = useAuditActionLabel()(e.action);
  return (
    <Row icon={e.action.startsWith("auth.") ? "key" : e.action.startsWith("admin.") ? "shield" : e.action.startsWith("domain") ? "globe" : e.action.startsWith("billing.") ? "package" : "activity"}
      title={<><span data-action={e.action}>{label}</span>{e.target && <span className="muted" style={{ fontWeight: 400 }}> · {e.target}</span>}</>}
      sub={t("audit.line", { date: formatDate(e.at), who, actor: e.actor || "?" }) + (detail ? " · " + detail : "")}
    />
  );
}

const ACTIONS: Array<{ value: string; label: Key }> = [
  { value: "", label: "audit.allActions" },
  { value: "auth", label: "audit.auth" },
  { value: "admin", label: "audit.admin" },
  { value: "domain", label: "audit.domain" },
  { value: "user", label: "audit.user" },
  { value: "account", label: "audit.account" },
  { value: "billing", label: "audit.billing" },
];
// Channel names stay as they are, except the two words.
const ACTORS: Array<{ value: string; label: string; key?: Key }> = [
  { value: "", label: "", key: "audit.anyChannel" },
  { value: "web", label: "Web" },
  { value: "imap", label: "IMAP" },
  { value: "smtp", label: "SMTP" },
  { value: "cli", label: "CLI" },
  // Stripe's webhooks (internal/billing).
  { value: "stripe", label: "Stripe" },
  { value: "system", label: "", key: "audit.channelSystem" },
];

export function AuditPage() {
  const t = useT();
  const [params] = useSearchParams();
  const [f, setF] = useState({ action: "", actor: "", user: params.get("user") ?? "", q: "" });
  const [items, setItems] = useState<AuditEntry[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async (more: boolean, signal?: AbortSignal) => {
    setLoading(true);
    try {
      const p = await api.get<Page<AuditEntry>>("/api/admin/audit" + query({ ...f, limit: 50, cursor: more ? cursor : null }), { signal });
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
    const timer = setTimeout(() => void load(false, c.signal), 250);
    return () => { clearTimeout(timer); c.abort(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [f.action, f.actor, f.user, f.q]);

  return (
    <AdminFrame title={t("nav.admin.audit")} text={t("audit.text")}>
      <Panel>
        <div className="dm-filters">
          <Select value={f.action} onChange={e => setF({ ...f, action: e.target.value })} options={ACTIONS.map(a => ({ value: a.value, label: t(a.label) }))} aria-label={t("audit.action")} style={{ width: "auto" }} />
          <Select value={f.actor} onChange={e => setF({ ...f, actor: e.target.value })} options={ACTORS.map(a => ({ value: a.value, label: a.key ? t(a.key) : a.label }))} aria-label={t("audit.channel")} style={{ width: "auto" }} />
          <Input placeholder={t("audit.userPlaceholder")} value={f.user} onChange={e => setF({ ...f, user: e.target.value })} aria-label={t("audit.userLabel")} />
          <Input type="search" placeholder={t("audit.searchPlaceholder")} value={f.q} onChange={e => setF({ ...f, q: e.target.value })} aria-label={t("action.search")} />
        </div>
        {error && <Alert tone="error" className="mt">{error}</Alert>}
        {!loading && items.length === 0 ? <div className="mt"><EmptyState icon="logs" title={t("audit.empty")} /></div> : (
          <Rows className="mt-sm">{items.map(e => <AuditRow key={e.id} e={e} />)}</Rows>
        )}
        {loading && <div className="btn-row mt"><Spinner /><span className="muted">{t("word.loading")}</span></div>}
        {cursor && !loading && <div className="btn-row mt"><Button onClick={() => void load(true)}>{t("audit.loadOlder")}</Button></div>}
      </Panel>
    </AdminFrame>
  );
}

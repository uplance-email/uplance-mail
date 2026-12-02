import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError, query, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, Dialog, EmptyState, Field, Input, Panel, Row, Rows, Segmented, Spinner, Status, Switch,
} from "@/components/ui";
import { statusTone } from "@/features/domains/util";
import type { RecordStatus } from "@/features/domains/types";
import { AdminFrame } from "./AdminFrame";
import { ForwardReviewSection } from "./ForwardReviewSection";
import { PairedDomainsSection } from "./PairedDomainsSection";
import { RoleAddressesSection } from "./RoleAddressesSection";
import { useT } from "./i18n";
import type { AdminDomain } from "./types";

type Kind = "" | "platform" | "user";

export function DomainsAdminPage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [kind, setKind] = useState<Kind>("");
  const [q, setQ] = useState("");
  const [items, setItems] = useState<AdminDomain[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);

  const load = async (more: boolean, signal?: AbortSignal) => {
    setLoading(true);
    try {
      const p = await api.get<Page<AdminDomain>>("/api/admin/domains" + query({ kind, q, cursor: more ? cursor : null }), { signal });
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
  }, [kind, q]);

  const setSignup = async (d: AdminDomain, open: boolean) => {
    try {
      const nd = await api.patch<AdminDomain>(`/api/admin/domains/${d.id}`, { signupOpen: open });
      setItems(xs => xs.map(x => (x.id === d.id ? nd : x)));
      toast(open ? t("domains.signupOpened", { name: d.displayName }) : t("domains.signupClosed", { name: d.displayName }));
    } catch (e) { toast.error(e); }
  };
  const remove = async (d: AdminDomain) => {
    if (!(await confirm({ title: t("domains.deleteTitle", { name: d.displayName }), body: t("domains.deleteBody"), ok: t("action.delete") }))) return;
    try {
      await api.delete(`/api/admin/domains/${d.id}`);
      setItems(xs => xs.filter(x => x.id !== d.id));
      toast(t("domains.deleted"));
    } catch (e) { toast.error(e); }
  };

  return (
    <AdminFrame title={t("nav.admin.domains")} actions={<Button variant="primary" icon="plus" onClick={() => setAdding(true)}>{t("domains.platformButton")}</Button>}>
      <ForwardReviewSection />
      <Panel>
        <div className="dm-filters">
          <Segmented name="kind" label={t("domains.kind")} value={kind} onChange={setKind}
            options={[{ value: "", label: t("word.all") }, { value: "platform", label: t("domains.platform") }, { value: "user", label: t("domains.users") }]} />
          <Input type="search" placeholder={t("domains.search")} value={q} onChange={e => setQ(e.target.value)} aria-label={t("domains.searchLabel")} />
        </div>
        {error && <Alert tone="error" className="mt">{error}</Alert>}
        {!loading && items.length === 0 ? <div className="mt"><EmptyState icon="globe" title={t("domains.empty")} /></div> : (
          <Rows className="mt-sm">
            {items.map(d => (
              <Row key={d.id} className="row-stack" icon="globe"
                title={<Link to={`/domains/${d.id}`} title={d.displayName}>{d.displayName}</Link>}
                sub={<>
                  {d.kind === "platform" ? (d.signupOpen ? t("domains.platformOpen") : t("domains.platformClosed")) : t.rich("domains.owner", { owner: d.ownerEmail ? <Link to={`/admin/users/${d.ownerUserId}`}>{d.ownerEmail}</Link> : t("domains.unknownOwner") })}
                  {` · ${t("admin.mailboxes", { count: d.mailboxes })} · ${t("admin.aliases", { count: d.aliases })}`}{!d.dkim && t("domains.noDkim")}
                </>}
                aside={<>
                  {d.kind === "user" && <Status tone={d.verified ? statusTone((d.dnsStatus || "unknown") as RecordStatus) : "warn"}>{d.verified ? (d.dnsStatus === "error" ? t("domains.dnsProblems") : t("admin.verified")) : t("admin.pending")}</Status>}
                </>}
                actions={<>
                  {d.kind === "platform" && <label className="hit" title={t("domains.signupSwitchTip")}><Switch checked={d.signupOpen} onChange={e => void setSignup(d, e.target.checked)} aria-label={t("domains.signupSwitch")} /></label>}
                  <Button square size="sm" icon="trash" aria-label={t("action.delete")} tooltip={t("action.delete")} disabled={d.mailboxes > 0} onClick={() => void remove(d)} />
                </>}
              />
            ))}
          </Rows>
        )}
        {loading && <div className="btn-row mt"><Spinner /><span className="muted">{t("word.loading")}</span></div>}
        {cursor && !loading && <div className="btn-row mt"><Button onClick={() => void load(true)}>{t("action.loadMore")}</Button></div>}
      </Panel>
      <PairedDomainsSection />
      <RoleAddressesSection />
      {adding && <AddPlatformDomain onClose={() => setAdding(false)} onAdded={d => { setItems(xs => [d, ...xs]); setAdding(false); }} />}
    </AdminFrame>
  );
}

function AddPlatformDomain({ onClose, onAdded }: { onClose: () => void; onAdded: (d: AdminDomain) => void }) {
  const t = useT();
  const toast = useToast();
  const [name, setName] = useState("");
  // Closed by default: a paired domain may only open after its backfill
  // (internal/paired, docs/DEPLOY.md section 9).
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const d = await api.post<AdminDomain>("/api/admin/domains", { name, signupOpen: open });
      toast(t("domains.added"));
      onAdded(d);
    } catch (err) {
      setError(isApiError(err, "validation_failed") ? err.fields.name ?? err.message : errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={t("domains.newTitle")}>
      <form className="stack" onSubmit={submit}>
        <p className="muted">{t("domains.newText")}</p>
        <Field label={t("domains.domain")} hint={error ?? undefined}>
          <Input value={name} onChange={e => setName(e.target.value)} placeholder="mail.example.com" autoFocus required spellCheck={false} />
        </Field>
        <Switch label={t("domains.openForSignup")} description={t("domains.openForSignupHint")} checked={open} onChange={e => setOpen(e.target.checked)} />
        <div className="btn-row"><Button onClick={onClose}>{t("action.cancel")}</Button><Button type="submit" variant="primary" loading={busy}>{t("action.add")}</Button></div>
      </form>
    </Dialog>
  );
}

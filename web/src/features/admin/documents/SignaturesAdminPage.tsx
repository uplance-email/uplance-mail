// Admin, Signatures (/admin/signatures, the owner's): ask an account (found
// like on the users page) to sign the current version of a document, withdraw
// an open request, countersign what was signed (typed name and the account
// password, like the signer), and the proof list ("Nachweisliste": name,
// role, signed, countersigned; cards on phones). /admin/signatures/:id is the printable
// proof. Backend: internal/accounts/esign.go.

import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { api, query, useUser, type Page, type StaffRole } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Avatar, Button, Dialog, EmptyState, Field, Input, Panel, PanelHead, PasswordInput, Row, Rows, Select, Spinner,
} from "@/components/ui";
import { credential } from "@/crypto/unlock";
import { useLoad } from "@/features/domains/util";
import { StatusChip } from "@/features/settings/documents/DocumentsPages";
import { ProofFrame } from "@/features/settings/documents/ProofSheet";
import { useT } from "@/features/settings/documents/i18n";
import type { SignDocument, SignProof, SignRequest } from "@/features/settings/documents/types";
import { AdminFrame } from "../AdminFrame";
import { useT as useAdminT } from "../i18n";
import { ROLE_LABEL, roleName } from "../roles";
import type { AdminUser } from "../types";
import "@/features/settings/documents/documents.css";

export function SignaturesAdminPage() {
  const t = useT();
  const docs = useLoad(signal => api.get<SignDocument[]>("/api/admin/documents", { signal }), []);
  const reqs = useLoad(signal => api.get<SignRequest[]>("/api/admin/signatures", { signal }), []);
  const current = (docs.data ?? []).filter(d => d.current);
  const open = (reqs.data ?? []).filter(r => r.status === "pending" || r.status === "signed");
  const done = (reqs.data ?? []).filter(r => r.status === "signed" || r.status === "countersigned");

  return (
    <AdminFrame title={t("nav.admin.signatures")} text={t("asig.text")}>
      {(docs.error || reqs.error) && <Alert tone="error">{docs.error ?? reqs.error}</Alert>}
      <AskPanel docs={current} loading={!docs.data} onAsked={() => void reqs.reload()} />
      <OpenPanel list={reqs.data ? open : null} onChange={() => void reqs.reload()} />
      <ProofList list={reqs.data ? done : null} />
    </AdminFrame>
  );
}

function AskPanel({ docs, loading, onAsked }: { docs: SignDocument[]; loading: boolean; onAsked: () => void }) {
  const t = useT();
  const toast = useToast();
  const [params] = useSearchParams();
  const [docId, setDocId] = useState(params.get("document") ?? "");
  const [q, setQ] = useState("");
  const [found, setFound] = useState<AdminUser[] | null>(null);
  const [busy, setBusy] = useState(0);
  const chosen = docs.find(d => String(d.id) === docId) ?? docs[0];

  // The same lookup as the users page (GET /api/admin/users?q=).
  useEffect(() => {
    if (!q.trim()) { setFound(null); return; }
    const c = new AbortController();
    const timer = setTimeout(() => {
      api.get<Page<AdminUser>>("/api/admin/users" + query({ q: q.trim(), limit: 8 }), { signal: c.signal })
        .then(p => setFound(p.items), e => { if (!c.signal.aborted) toast.error(e); });
    }, 250);
    return () => { clearTimeout(timer); c.abort(); };
  }, [q, toast]);

  async function ask(u: AdminUser) {
    if (!chosen) return;
    setBusy(u.id);
    try {
      await api.post("/api/admin/signatures", { documentId: chosen.id, userId: u.id });
      toast(t("asig.asked", { email: u.email }));
      onAsked();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(0);
    }
  }

  return (
    <Panel>
      <PanelHead title={t("asig.request")} icon="send" />
      {loading ? <Spinner /> : docs.length === 0 ? <p className="muted">{t("asig.noDocuments")} <Link to="/admin/documents">{t("nav.admin.documents")}</Link></p> : (
        <div className="es-search">
          <Field label={t("asig.document")}>
            <Select value={chosen ? String(chosen.id) : ""} onChange={e => setDocId(e.target.value)}
              options={docs.map(d => ({ value: String(d.id), label: `${d.title} · v${d.version}` }))} />
          </Field>
          <Field label={t("asig.search")}>
            <Input type="search" value={q} onChange={e => setQ(e.target.value)} placeholder={t("asig.searchHint")} />
          </Field>
          {found && (found.length === 0 ? <p className="muted">{t("asig.noResults")}</p> : (
            <Rows className="es-list">
              {found.map(u => (
                <Row key={u.id} leading={<Avatar name={u.displayName || u.email} />} title={u.email} sub={u.displayName || undefined}
                  actions={<Button size="sm" icon="send" loading={busy === u.id} disabled={!!busy} onClick={() => void ask(u)}>{t("asig.askButton")}</Button>} />
              ))}
            </Rows>
          ))}
        </div>
      )}
    </Panel>
  );
}

function OpenPanel({ list, onChange }: { list: SignRequest[] | null; onChange: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [signing, setSigning] = useState<SignRequest | null>(null);

  async function withdraw(r: SignRequest) {
    if (!(await confirm({ title: t("asig.withdrawTitle"), body: t("asig.withdrawBody", { email: r.email }), ok: t("asig.withdraw") }))) return;
    try {
      await api.post(`/api/admin/signatures/${r.id}/withdraw`);
      toast(t("asig.withdrawn"));
      onChange();
    } catch (e) { toast.error(e); }
  }

  return (
    <Panel>
      <PanelHead title={t("asig.open")} icon="clock" aside={list ? String(list.length) : undefined} />
      {!list ? <Spinner /> : list.length === 0 ? <EmptyState icon="check" title={t("asig.openEmpty")} /> : (
        <Rows className="es-list">
          {list.map(r => (
            <Row key={r.id} icon="text" title={`${r.document.title} · v${r.document.version}`}
              sub={`${r.signerName ? r.signerName + " · " : ""}${r.email} · ${r.status === "pending" ? t("asig.waiting") : t("asig.toCountersign")}`}
              aside={<StatusChip status={r.status} />}
              actions={r.status === "pending"
                ? <Button size="sm" icon="x" onClick={() => void withdraw(r)}>{t("asig.withdraw")}</Button>
                : <Button size="sm" variant="primary" icon="pen-square" onClick={() => setSigning(r)}>{t("asig.countersign")}</Button>} />
          ))}
        </Rows>
      )}
      {signing && <CountersignDialog req={signing} onClose={() => setSigning(null)} onDone={() => { setSigning(null); onChange(); }} />}
    </Panel>
  );
}

function CountersignDialog({ req, onClose, onDone }: { req: SignRequest; onClose: () => void; onDone: () => void }) {
  const t = useT();
  const toast = useToast();
  const me = useUser();
  const [name, setName] = useState(me.displayName);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<{ fields?: Record<string, string> } | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const proof = await credential(password);
      await api.post(`/api/admin/signatures/${req.id}/countersign`, { name: name.trim(), ...proof });
      toast(t("asig.countersigned"));
      onDone();
    } catch (error) {
      setErr(error as { fields?: Record<string, string> });
      if (!(error as { fields?: unknown }).fields) toast.error(error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onClose={onClose} className="es-dialog" title={t("asig.countersignTitle", { name: req.signerName ?? req.email })}>
      <form className="es-form" onSubmit={submit}>
        <p className="muted">{t("asig.countersignText")}</p>
        <p>{req.document.title} · v{req.document.version}<br /><span className="es-hash">{req.evidenceSha256}</span></p>
        <Field label={t("asig.yourName")} hint={err?.fields?.name}>
          <Input value={name} onChange={e => setName(e.target.value)} maxLength={200} autoComplete="name" required />
        </Field>
        <Field label={t("doc.sign.password")} hint={err?.fields?.password}>
          <PasswordInput autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required />
        </Field>
        <div className="btn-row">
          <Button type="submit" variant="primary" icon="pen-square" loading={busy} disabled={name.trim().length < 2 || !password}>{t("asig.countersign")}</Button>
          <Button onClick={onClose}>{t("action.cancel")}</Button>
        </div>
      </form>
    </Dialog>
  );
}

function ProofList({ list }: { list: SignRequest[] | null }) {
  const t = useT();
  const ta = useAdminT();
  const date = (iso: string | null) => (iso ? t.date(iso, "dateTime") : "–");
  return (
    <Panel>
      <PanelHead title={t("asig.proofList")} icon="logs" aside={list ? String(list.length) : undefined} />
      <p className="muted">{t("asig.proofListText")}</p>
      {!list ? <Spinner /> : list.length === 0 ? <EmptyState icon="text" title={t("asig.proofEmpty")} /> : (
        <div className="es-proof-list">
          <table>
            <thead>
              <tr>
                <th>{t("asig.col.name")}</th><th>{t("asig.col.role")}</th><th>{t("asig.col.document")}</th>
                <th>{t("asig.col.signed")}</th><th>{t("asig.col.countersigned")}</th><th>{t("asig.col.proof")}</th>
              </tr>
            </thead>
            <tbody>
              {list.map(r => (
                <tr key={r.id}>
                  <td data-label={t("asig.col.name")}>{r.signerName}<small>{r.signerEmail}{!r.userId && ` (${t("proof.deleted")})`}</small></td>
                  <td data-label={t("asig.col.role")}>{r.role ? ta(ROLE_LABEL[roleName(r.role as StaffRole)]) : t("asig.noRole")}</td>
                  <td data-label={t("asig.col.document")}>{r.document.title}<small>v{r.document.version}</small></td>
                  <td data-label={t("asig.col.signed")}>{date(r.signedAt)}</td>
                  <td data-label={t("asig.col.countersigned")}>{r.countersignedAt ? <>{date(r.countersignedAt)}<small>{r.countersignerName}</small></> : "–"}</td>
                  <td data-label={t("asig.col.proof")}><Link to={`/admin/signatures/${r.id}`}>{t("asig.col.proof")}</Link></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

/** /admin/signatures/:id: the printable proof, for the owner. */
export function SignatureProofPage() {
  const { id = "" } = useParams();
  const { data, error } = useLoad(signal => api.get<SignProof>(`/api/admin/signatures/${encodeURIComponent(id)}`, { signal }), [id]);
  return <ProofFrame back="/admin/signatures" proof={data} error={error} />;
}

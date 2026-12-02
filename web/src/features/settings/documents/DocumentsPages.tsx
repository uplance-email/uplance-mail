// Settings, Documents (/settings/documents): what the account is asked to
// sign, and what it signed. Opening one (/settings/documents/:id) shows the
// text with its version and SHA-256; signing takes the tick, the typed full
// name and the account password, proved exactly like making an app password
// (crypto/unlock credential: the auth key on sign-in v2). The proof
// (/settings/documents/:id/proof) is a printable page of its own.
// Backend: internal/accounts/esign.go.

import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonLink, ButtonRow, Checkbox, Chip, EmptyState, Facts, Field, Input, Panel, PasswordInput, Row, Rows, Section, Shortcut } from "@/components/ui";
import { credential } from "@/crypto/unlock";
import { useLocale } from "@/i18n";
import { Loading, SettingsPage, fieldError, useLoad } from "../common";
import { Markdown } from "./Markdown";
import { ProofFrame } from "./ProofSheet";
import { useT } from "./i18n";
import { sha256Hex, type SignProof, type SignRequest, type SignStatus } from "./types";
import "./documents.css";

const STATUS_TONE: Record<SignStatus, "pending" | "expiring" | "ok" | "disabled"> = {
  pending: "expiring", signed: "pending", countersigned: "ok", withdrawn: "disabled",
};

export function StatusChip({ status }: { status: SignStatus }) {
  const t = useT();
  return <Chip tone={STATUS_TONE[status]}>{t(`doc.status.${status}`)}</Chip>;
}

export function DocumentsPage() {
  const t = useT();
  const navigate = useNavigate();
  const { data, error } = useLoad<SignRequest[]>("/api/account/documents");
  const pending = data?.filter(r => r.status === "pending") ?? [];
  const done = data?.filter(r => r.status !== "pending") ?? [];
  const row = (r: SignRequest) => (
    <Row key={r.id} icon="text" style={{ cursor: "pointer" }} onClick={() => navigate(`/settings/documents/${r.id}`)}
      title={<Link to={`/settings/documents/${r.id}`} onClick={e => e.stopPropagation()}>{r.document.title}</Link>}
      sub={`${t("doc.version", { version: r.document.version })} · ${r.signedAt
        ? t("doc.signedOn", { date: t.date(r.signedAt, "dateTime") })
        : t("doc.requested", { date: t.date(r.requestedAt, "dateTime") })}`}
      aside={<StatusChip status={r.status} />} />
  );
  return (
    <SettingsPage title={t("doc.title")} text={t("doc.text")}>
      {!data ? <Loading error={error} /> : data.length === 0 ? <EmptyState icon="text" title={t("doc.empty")} /> : (
        <>
          {pending.length > 0 && (
            <Section title={t("doc.pending")} icon="pen-square"><Rows className="es-list">{pending.map(row)}</Rows></Section>
          )}
          {done.length > 0 && (
            <Section title={t("doc.done")} icon="check"><Rows className="es-list">{done.map(row)}</Rows></Section>
          )}
        </>
      )}
    </SettingsPage>
  );
}

export function DocumentPage() {
  const t = useT();
  const toast = useToast();
  const { id = "" } = useParams();
  const { data, error, reload } = useLoad<SignProof>(`/api/account/documents/${encodeURIComponent(id)}`);
  // The fingerprint of the text as received, computed here: it is what the
  // signature is sent with, and it must be the one the server shows.
  const [hash, setHash] = useState<string | null>(null);
  useEffect(() => {
    setHash(null);
    if (data) void sha256Hex(data.body).then(setHash);
  }, [data]);
  const [read, setRead] = useState(false);
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  const r = data?.request;
  // The confirmation is the server's, word for word (it goes into the
  // evidence with its language): in the app's language when there is one.
  const locale = useLocale();
  const statements = data?.statements ?? {};
  const lang = statements[locale] ? locale : Object.keys(statements)[0];
  const statement = lang ? statements[lang] : undefined;
  const mismatch = !!r && hash !== null && hash !== r.document.sha256;
  const canSign = !!r && r.status === "pending" && r.document.current && hash !== null && !mismatch && !!statement;

  async function sign(e: FormEvent) {
    e.preventDefault();
    if (!canSign || !hash || !r) return;
    setBusy(true);
    setErr(null);
    try {
      const proof = await credential(password);
      await api.post(`/api/account/documents/${r.id}/sign`, { sha256: hash, read, lang, name: name.trim(), ...proof });
      setPassword("");
      toast(t("doc.sign.done"));
      await reload();
    } catch (error) {
      setErr(error);
      if (!fieldError(error, "password") && !fieldError(error, "name") && !fieldError(error, "read")) toast.error(error);
      if (isApiError(error, "document_changed") || isApiError(error, "not_pending")) void reload();
    } finally {
      setBusy(false);
    }
  }

  return (
    <SettingsPage title={r?.document.title ?? t("doc.title")}
      text={<Link to="/settings/documents" className="es-back">← {t("doc.back")}</Link>}
      actions={r && (r.status === "signed" || r.status === "countersigned") ? <ButtonLink to={`/settings/documents/${r.id}/proof`} icon="pdf">{t("doc.proofLink")}</ButtonLink> : undefined}>
      {!data || !r ? <Loading error={error} /> : (
        <>
          <div className="es-doc-facts">
            <Facts items={[
              { label: t("doc.facts.version"), value: String(r.document.version) },
              { label: t("doc.facts.status"), value: <StatusChip status={r.status} /> },
              { label: t("doc.facts.hash"), value: r.document.sha256, mono: true },
            ]} />
          </div>
          {mismatch && <Alert tone="error">{t("doc.hashMismatch")}</Alert>}
          {r.status === "pending" && !r.document.current && <Alert tone="warn">{t("doc.outdated")}</Alert>}
          {r.status === "withdrawn" && (
            <Alert tone="warn">{t(r.withdrawnReason === "new_version" ? "doc.withdrawnNewVersion" : "doc.withdrawnByOwner")}</Alert>
          )}
          <Panel className="es-doc-panel">
            <Markdown source={data.body} />
          </Panel>
          {canSign && (
            <Section title={t("doc.sign.title")} icon="pen-square" text={t("doc.sign.text")}>
              <form className="es-form" onSubmit={sign}>
                <Checkbox label={statement} checked={read} onChange={e => setRead(e.target.checked)} />
                {fieldError(err, "read") && <Alert tone="error">{fieldError(err, "read")}</Alert>}
                <Field label={t("doc.sign.name")} hint={fieldError(err, "name")}>
                  <Input value={name} onChange={e => setName(e.target.value)} maxLength={200} autoComplete="name" required />
                </Field>
                <Field label={t("doc.sign.password")} hint={fieldError(err, "password")}>
                  <PasswordInput autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} required />
                </Field>
                {isApiError(err, "rate_limited") && <Alert tone="error">{errorMessage(err)}</Alert>}
                <ButtonRow>
                  <Button type="submit" variant="primary" icon="pen-square" loading={busy}
                    disabled={!read || name.trim().length < 2 || !password}>{t("doc.sign.button")}</Button>
                </ButtonRow>
              </form>
            </Section>
          )}
        </>
      )}
    </SettingsPage>
  );
}

/** /settings/documents/:id/proof: the printable proof of the signer's own signature. */
export function DocumentProofPage() {
  const { id = "" } = useParams();
  const { data, error } = useLoad<SignProof>(`/api/account/documents/${encodeURIComponent(id)}`);
  return <ProofFrame back={`/settings/documents/${id}`} proof={data} error={error} />;
}

/** The tile on the settings home: only for accounts that were asked to sign something. */
export function DocumentsShortcut() {
  const t = useT();
  const { data } = useLoad<SignRequest[]>("/api/account/documents");
  if (!data || data.length === 0) return null;
  const pending = data.filter(r => r.status === "pending").length;
  return <Shortcut href="/settings/documents" icon="text" title={t("doc.title")}
    text={pending > 0 ? t("doc.homePending", { count: pending }) : t("doc.homeText")} />;
}

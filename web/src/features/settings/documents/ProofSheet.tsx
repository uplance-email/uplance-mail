import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { BRAND } from "@/lib/brand";
import { Alert, Button, Chip, Spinner } from "@/components/ui";
import { Markdown } from "./Markdown";
import { checkCountersignature, checkSignature } from "./evidence";
import { useT } from "./i18n";
import { sha256Hex, type SignProof } from "./types";
import "./documents.css";

// The printable proof of a signature (browser print to PDF): document,
// version, full text and its SHA-256, the signer's typed name and address
// at signing, the times in UTC and Europe/Berlin, how it was confirmed, the
// countersignature, and the evidence: the canonical JSON the server hashed,
// checked here once more: its hash, and each of its fields against the
// values shown (evidence.ts). A failed check is marked on its row and
// stated above the facts. A page of its own, without the app's shell, so
// that only the proof is printed. Shown to the signer and the owner.

function useHashOK(text: string, want: string | undefined): boolean | null {
  const [ok, setOk] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    if (!text || !want) { setOk(null); return; }
    void sha256Hex(text).then(h => { if (live) setOk(h === want); }, () => { if (live) setOk(null); });
    return () => { live = false; };
  }, [text, want]);
  return ok;
}

/** The bare page around a proof: loading, error, or the sheet. */
export function ProofFrame({ back, proof, error }: { back: string; proof: SignProof | null; error: string | null }) {
  const t = useT();
  return (
    <main className="es-sheet">
      <title>{`${t("proof.title")} · ${BRAND}`}</title>
      <p className="es-noprint"><Link to={back}>← {t("action.back")}</Link></p>
      {error ? <Alert tone="error">{error}</Alert> : !proof ? <Spinner /> : <ProofSheet proof={proof} />}
    </main>
  );
}

export function ProofSheet({ proof }: { proof: SignProof }) {
  const t = useT();
  const r = proof.request;
  const docOK = useHashOK(proof.body, r.document.sha256);
  const evOK = useHashOK(proof.evidence, r.evidenceSha256);
  const csOK = useHashOK(proof.countersignEvidence, r.countersignSha256);
  const sig = useMemo(() => (r.signedAt ? checkSignature(proof.evidence, r) : null), [proof.evidence, r]);
  const cs = useMemo(() => (r.countersignedAt ? checkCountersignature(proof.countersignEvidence, r) : null), [proof.countersignEvidence, r]);
  // A row's check: its hash (when it has one) and its evidence fields.
  const fieldsOK = (c: { failed: string[] } | null, keys: string[]) =>
    c ? !keys.some(k => c.failed.includes(k) || c.failed.includes("unreadable")) : null;
  const both = (a: boolean | null, b: boolean | null) => (a === false || b === false ? false : a === null && b === null ? null : true);
  const failed = [...(sig?.failed ?? []).map(k => `${t("proof.part.signature")}: ${k}`),
    ...(cs?.failed ?? []).map(k => `${t("proof.part.countersignature")}: ${k}`)];
  if (docOK === false) failed.unshift(t("proof.docHash"));
  if (evOK === false) failed.push(t("proof.evidence"));
  if (csOK === false) failed.push(t("proof.csEvidence"));
  const checked = docOK !== null && (!r.signedAt || evOK !== null) && (!r.countersignedAt || csOK !== null);
  const utc = (iso: string | null) => (iso ? t.date(iso, { dateStyle: "long", timeStyle: "long", timeZone: "UTC" }) : "–");
  const berlin = (iso: string | null) => (iso ? t.date(iso, { dateStyle: "long", timeStyle: "long", timeZone: "Europe/Berlin" }) : "–");
  const check = (ok: boolean | null) => ok === null ? null
    : <Chip tone={ok ? "default" : "expiring"} icon={ok ? "check" : "alert"}>{t(ok ? "proof.verified" : "proof.mismatch")}</Chip>;
  const method = (m: string | undefined) => (m === "key" ? t("proof.method.key") : m === "password" ? t("proof.method.password") : "–");
  const flag = (ok: boolean | null) => (ok === false ? check(false) : null);
  const conf = sig?.extras.confirmation;
  const rows: Array<[string, ReactNode, boolean?]> = [
    [t("proof.document"), <>{r.document.title} {flag(fieldsOK(sig, ["document.title", "document.slug"]))}</>],
    [t("proof.version"), <>{String(r.document.version)} {flag(fieldsOK(sig, ["document.version"]))}</>],
    [t("proof.docHash"), <>{r.document.sha256} {check(both(docOK, fieldsOK(sig, ["document.sha256"])))}</>, true],
  ];
  if (r.signedAt) {
    rows.push(
      [t("proof.signer"), <>{r.signerName ?? ""} {flag(fieldsOK(sig, ["signer.name"]))}</>],
      [t("proof.signerEmail"), <>{r.signerEmail}{!r.userId && <> ({t("proof.deleted")})</>} {flag(fieldsOK(sig, ["signer.email"]))}</>],
      [t("proof.account"), <>{sig?.extras.userId ?? r.userId ?? "–"} {flag(fieldsOK(sig, ["signer.userId"]))}</>],
      [t("proof.signedUtc"), <>{utc(r.signedAt)} {flag(fieldsOK(sig, ["signedAt"]))}</>],
      [t("proof.signedBerlin"), berlin(r.signedAt)],
      [t("proof.method"), <>{method(r.signerMethod)} {flag(fieldsOK(sig, ["signer.method"]))}</>],
      [t("proof.confirmation"), <>{conf ? `„${conf.text}“ (${conf.lang})` : "–"} {flag(fieldsOK(sig, ["confirmation"]))}</>],
      [t("proof.evidence"), <>{r.evidenceSha256} {check(both(evOK, fieldsOK(sig, ["type", "request"])))}</>, true],
    );
  } else {
    rows.push([t("proof.signer"), t("proof.notSigned")]);
  }
  if (r.countersignedAt) {
    rows.push(
      [t("proof.countersigner"), <>{`${r.countersignerName ?? ""} (${r.countersignerEmail ?? ""})`} {flag(fieldsOK(cs, ["countersigner.name", "countersigner.email"]))}</>],
      [t("proof.countersignedUtc"), <>{utc(r.countersignedAt)} {flag(fieldsOK(cs, ["countersignedAt"]))}</>],
      [t("proof.countersignedBerlin"), berlin(r.countersignedAt)],
      [t("proof.method"), <>{method(r.countersignerMethod)} {flag(fieldsOK(cs, ["countersigner.method"]))}</>],
      [t("proof.csSignature"), <>{r.evidenceSha256} {check(fieldsOK(cs, ["signatureSha256"]))}</>, true],
      [t("proof.csEvidence"), <>{r.countersignSha256} {check(both(csOK, fieldsOK(cs, ["type", "request"])))}</>, true],
    );
  } else if (r.signedAt) {
    rows.push([t("proof.countersigner"), t("proof.notCountersigned")]);
  }
  return (
    <article className="es-proof">
      <header>
        <p className="es-brand">{BRAND}</p>
        <h1>{t("proof.title")}</h1>
        <p className="muted">{t("proof.lead")}</p>
      </header>
      {failed.length > 0
        ? <Alert tone="error">{t("proof.checkFailed", { fields: failed.join(", ") })}</Alert>
        : checked && r.signedAt && <p className="es-check-ok"><Chip tone="default" icon="check">{t("proof.verified")}</Chip> {t("proof.checkOk")}</p>}
      <dl className="es-facts">
        {rows.map(([k, v, mono], i) => <div key={i}><dt>{k}</dt><dd className={mono ? "mono" : undefined}>{v}</dd></div>)}
      </dl>
      <div className="es-noprint">
        <Button icon="file" variant="primary" onClick={() => window.print()}>{t("proof.print")}</Button>
      </div>
      <section>
        <h2>{t("proof.text")}</h2>
        <Markdown source={proof.body} className="es-doc" />
      </section>
      {proof.evidence && (
        <section>
          <h2>{t("proof.evidenceJson")}</h2>
          <pre className="es-json">{proof.evidence}</pre>
          {proof.countersignEvidence && <pre className="es-json">{proof.countersignEvidence}</pre>}
        </section>
      )}
    </article>
  );
}

import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { AppPage } from "@/app/AppPage";
import {
  Alert, Button, ButtonLink, ButtonRow, Field, Input, PageTitle, Panel, PanelHead, Panels, Spinner, Status, Steps,
} from "@/components/ui";
import { CopyValue, DnsRecordList } from "./DnsRecords";
import type { DnsReport, Domain, VerifyResult } from "./types";
import { useT } from "./i18n";
import { statusTone } from "./util";
import "./domains.css";

type Step = "name" | "verify" | "dns" | "done";

/** Add a domain: name → TXT proof → DNS records with live status → done. ?id= resumes a pending one. */
export function AddDomainPage() {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>(params.get("id") ? "verify" : "name");
  const [domain, setDomain] = useState<Domain | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const id = params.get("id");
  useEffect(() => {
    if (!id || domain?.id === Number(id)) return;
    const c = new AbortController();
    api.get<Domain>(`/api/domains/${id}`, { signal: c.signal })
      .then(d => { setDomain(d); setStep(d.verified ? "dns" : "verify"); })
      .catch(e => { if (!c.signal.aborted) setLoadError(errorMessage(e)); });
    return () => c.abort();
  }, [id, domain?.id]);

  const order: Step[] = ["name", "verify", "dns", "done"];
  const at = order.indexOf(step);

  return (
    <AppPage title={t("add.title")}>
      <div className="dm-wizard">
        <PageTitle title={t("add.title")} crumb={<><Link to="/domains">{t("nav.domains")}</Link><span>/</span><b>{t("action.add")}</b></>}
          text={domain ? domain.displayName : t("add.text")} />
        <Panels className="dm-panels">
          <Steps items={[
            { title: t("add.stepDomain"), text: domain?.displayName, done: at > 0 },
            { title: t("add.stepProve"), text: t("add.stepProveText"), done: at > 1 },
            { title: t("add.stepPoint"), text: "MX, SPF, DKIM, DMARC", done: at > 2 },
          ]} />
          {loadError && <Alert tone="error">{loadError}</Alert>}
          {step === "name" && (
            <NameStep onAdded={d => { setDomain(d); setParams({ id: String(d.id) }, { replace: true }); setStep("verify"); }} />
          )}
          {step === "verify" && (domain ? <VerifyStep domain={domain} onVerified={d => { setDomain(d); setParams({ id: String(d.id) }, { replace: true }); setStep("dns"); }} /> : !loadError && <Spinner />)}
          {step === "dns" && domain && <DnsStep domain={domain} onDone={() => setStep("done")} />}
          {step === "done" && domain && (
            <Panel>
              <PanelHead title={t("add.readyTitle")} icon="circle-check" />
              <p className="muted">{t("add.readyText", { domain: domain.displayName })}</p>
              <ButtonRow className="mt">
                <Button variant="primary" onClick={() => navigate(`/domains/${domain.id}?tab=mailboxes`)}>{t("add.createMailbox")}</Button>
                <ButtonLink to={`/domains/${domain.id}?tab=aliases`}>{t("add.addAlias")}</ButtonLink>
              </ButtonRow>
            </Panel>
          )}
        </Panels>
      </div>
    </AppPage>
  );
}

function NameStep({ onAdded }: { onAdded: (d: Domain) => void }) {
  const t = useT();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onAdded(await api.post<Domain>("/api/domains", { name }));
    } catch (err) {
      setError((isApiError(err) && err.fields.name) || errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Panel>
      <PanelHead title={t("add.whichDomain")} icon="globe" />
      <form className="stack" onSubmit={submit}>
        <Field label={t("add.nameLabel")} hint={t("add.nameHint")}>
          <Input value={name} onChange={e => setName(e.target.value)} placeholder="example.com" autoFocus autoCapitalize="off"
            autoCorrect="off" spellCheck={false} required />
        </Field>
        {error && <Alert tone="error">{error}</Alert>}
        <ButtonRow end><ButtonLink to="/domains">{t("action.cancel")}</ButtonLink><Button type="submit" variant="primary" loading={busy}>{t("action.continue")}</Button></ButtonRow>
      </form>
    </Panel>
  );
}

function VerifyStep({ domain, onVerified }: { domain: Domain; onVerified: (d: Domain) => void }) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [tries, setTries] = useState(0);

  const verify = async (quiet = false) => {
    if (!quiet) setBusy(true);
    try {
      const r = await api.post<VerifyResult>(`/api/domains/${domain.id}/verify`);
      if (r.verified) onVerified(r.domain);
      else if (!quiet) setProblem(r.problem);
    } catch (e) {
      if (!quiet) setProblem(errorMessage(e));
    } finally {
      if (!quiet) { setBusy(false); setTries(n => n + 1); }
    }
  };

  // Look again by ourselves every 30 seconds while the page is open.
  useEffect(() => {
    const timer = setInterval(() => { if (document.visibilityState === "visible") void verify(true); }, 30000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [domain.id]);

  return (
    <Panel>
      <PanelHead title={t("add.stepProve")} icon="shield" />
      <div className="stack">
        <p className="muted">{t("add.verifyText", { domain: domain.displayName })}</p>
        <div className="dm-record">
          <div className="dm-kv">
            <span>{t("rec.type")}</span><b className="mono">TXT</b>
            <span>{t("rec.name")}</span><CopyValue value={domain.verifyHost} label={t("rec.copyName")} />
            <span>{t("rec.value")}</span><CopyValue value={domain.verifyToken} label={t("rec.copyValue")} />
          </div>
          <p className="dm-record-purpose">{t("add.providerHint")}</p>
        </div>
        {problem && <Alert tone={tries > 0 ? "warn" : "info"}>{problem}</Alert>}
        <ButtonRow end>
          <ButtonLink to="/domains">{t("add.finishLater")}</ButtonLink>
          <Button variant="primary" icon="refresh" loading={busy} onClick={() => void verify()}>{t("add.verifyNow")}</Button>
        </ButtonRow>
        <p className="faint">{t("add.autoCheck")}</p>
      </div>
    </Panel>
  );
}

function DnsStep({ domain, onDone }: { domain: Domain; onDone: () => void }) {
  const t = useT();
  const [report, setReport] = useState<DnsReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const check = async () => {
    setBusy(true);
    try {
      setReport(await api.post<DnsReport>(`/api/domains/${domain.id}/dns/check`));
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { void check(); }, [domain.id]);

  return (
    <Panel>
      <PanelHead title={t("add.stepPoint")} icon="mail" aside={report && <Status tone={statusTone(report.status)}>{report.status === "ok" ? t("add.allSet") : t("add.notComplete")}</Status>} />
      <div className="stack">
        <p className="muted">{t("add.dnsText")}</p>
        {error && <Alert tone="error">{error}</Alert>}
        {report ? <DnsRecordList records={report.records} only="required" /> : <Spinner />}
        <ButtonRow end>
          <Button icon="refresh" loading={busy} onClick={() => void check()}>{t("add.checkAgain")}</Button>
          <Button variant="primary" onClick={onDone}>{report?.status === "ok" ? t("action.done") : t("add.continueAnyway")}</Button>
        </ButtonRow>
        <p className="faint">{t("add.optionalHint")}</p>
      </div>
    </Panel>
  );
}

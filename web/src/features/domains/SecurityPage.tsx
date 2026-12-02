import { useEffect, useState } from "react";
import { Link } from "react-router";
import { api, isApiError } from "@/api";
import { AppPage } from "@/app/AppPage";
import { useToast } from "@/components/providers";
import {
  Alert, Button, ButtonLink, ButtonRow, CodeBlock, Facts, Field, Input, PageTitle, Panel, PanelHead, Panels, Row, Rows, Segmented,
  Spinner, Stat, Stats, Status,
} from "@/components/ui";
import { CopyValue } from "./DnsRecords";
import type { MtaStsMode, OutboundTlsSummary, SecurityInfo, SecuritySettings } from "./types";
import { useT, type Key } from "./i18n";
import { statusTone, statusWord, useLoad } from "./util";
import "./domains.css";

type ModeChoice = MtaStsMode | "";

const RESULT_TEXT: Record<string, Key> = {
  success: "tls.result.success",
  "starttls-not-supported": "tls.result.starttlsNotSupported",
  "certificate-host-mismatch": "tls.result.certificateHostMismatch",
  "certificate-expired": "tls.result.certificateExpired",
  "certificate-not-trusted": "tls.result.certificateNotTrusted",
  "validation-failure": "tls.result.validationFailure",
  "sts-policy-fetch-error": "tls.result.stsPolicyFetchError",
  "sts-policy-invalid": "tls.result.stsPolicyInvalid",
  "sts-webpki-invalid": "tls.result.stsWebpkiInvalid",
};

/**
 * /domains/security (admins): the MTA-STS policy every hosted domain
 * publishes, the mta-sts hosts the proxy must serve, where TLS reports go,
 * what our own deliveries saw, and the DKIM rotation timing.
 */
export function SecurityPage() {
  const t = useT();
  const toast = useToast();
  const { data, setData, error } = useLoad(signal => api.get<SecurityInfo>("/api/domains/security", { signal }), []);
  const [form, setForm] = useState<SecuritySettings | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  useEffect(() => { if (data && !form) setForm(data.settings); }, [data, form]);

  const save = async () => {
    if (!form) return;
    setSaving(true);
    setFields({});
    try {
      const r = await api.put<SecurityInfo>("/api/domains/security", form);
      setData(r);
      setForm(r.settings);
      toast(r.policy.id !== data?.policy.id ? t("sec.savedNewId") : t("toast.saved"), "ok");
    } catch (e) {
      if (isApiError(e) && e.fields) setFields(e.fields);
      toast.error(e);
    } finally {
      setSaving(false);
    }
  };

  const defaultMode = data?.envMode || "testing";
  const modeOptions: { value: ModeChoice; label: string }[] = [
    { value: "", label: t("sec.modeDefault", { mode: defaultMode }) },
    { value: "testing", label: t("sec.modeTesting") },
    { value: "enforce", label: t("sec.modeEnforce") },
    { value: "none", label: t("sec.modeNone") },
  ];
  const enforcing = form?.mtaStsMode === "enforce" || (form?.mtaStsMode === "" && defaultMode === "enforce");

  return (
    <AppPage title={t("list.transportSecurity")}>
      <PageTitle title={t("list.transportSecurity")} crumb={<><Link to="/domains">{t("nav.domains")}</Link><span>/</span><b>{t("list.transportSecurity")}</b></>}
        text={t("sec.text")} />
      <Panels className="dm-panels">
        {error && <Alert tone="error">{error}</Alert>}
        {!data && !error && <Spinner />}
        {data && form && (
          <>
            <Panel>
              <PanelHead title={t("sec.policy")} icon="shield" aside={<Status tone={data.policy.mode === "enforce" ? "ok" : "warn"}>{data.policy.mode}</Status>} />
              <div className="stack">
                <p className="muted">{t.rich("sec.policyText", { b: s => <b>{s}</b> })}</p>
                <Segmented name="mta-sts-mode" label={t("sec.policyMode")} value={form.mtaStsMode} options={modeOptions}
                  onChange={v => setForm({ ...form, mtaStsMode: v })} />
                {fields.mtaStsMode && <p className="dm-problem">{fields.mtaStsMode}</p>}
                {enforcing && data.mxMismatches.length > 0 && (
                  <Alert tone="warn">{t("sec.mxMismatch", {
                    list: data.mxMismatches.map(m => `${m.domain} (${m.mx.join(", ")})`).join("; "), mxHost: data.mxHost,
                  })}</Alert>
                )}
                <div className="dm-zone"><CodeBlock>{data.policy.text}</CodeBlock></div>
                <div className="dm-kv">
                  <span>TXT</span>
                  <CopyValue value={data.policy.id ? `v=STSv1; id=${data.policy.id}` : ""} label={t("sec.copyRecordValue")} />
                </div>
                <p className="muted">{t.rich("sec.sharedText", {
                  record: <span className="mono">_mta-sts.&lt;domain&gt;</span>, shared: <span className="mono">{data.sharedName}</span>,
                })}</p>
                <div className="dm-kv">
                  <span>{t("rec.name")}</span><CopyValue value={data.sharedName} label={t("rec.copyName")} />
                  <span>{t("rec.value")}</span><CopyValue value={data.sharedValue} label={t("rec.copyValue")} />
                </div>
              </div>
            </Panel>

            <Panel>
              <PanelHead title={t("sec.hosts")} icon="globe" aside={data.nativeHttps ? t("sec.nativeHttps") : t("sec.viaProxy")} />
              <div className="stack">
                <Alert tone="info">{data.nativeHttps ? t("sec.proxyNative") : t("sec.proxyExternal")}</Alert>
                <p className="muted">{t.rich("sec.hostsText", { host: <span className="mono">{data.webHost}</span> })}</p>
                {data.hosts.length === 0 ? <p className="muted">{t("sec.noVerified")}</p> : (
                  <Rows>
                    {data.hosts.map(h => (
                      <Row key={h.host} icon="globe" title={<span className="mono">{h.host}</span>} sub={h.kind === "platform" ? t("sec.platformDomain") : t("sec.customerDomain")}
                        aside={<Status tone={statusTone(h.dns)}>{h.dns === "ok" ? t("sec.pointsHere") : statusWord(h.dns)}</Status>} />
                    ))}
                  </Rows>
                )}
              </div>
            </Panel>

            <Panel>
              <PanelHead title={t("rec.label.tlsRpt")} icon="activity" aside={<ButtonLink size="sm" to="/admin/dmarc?view=tls">{t("sec.receivedReports")}</ButtonLink>} />
              <div className="stack">
                <p className="muted">{t.rich("sec.tlsText", { record: <span className="mono">_smtp._tls.&lt;domain&gt;</span> })}</p>
                <div className="dm-kv">
                  <span>{t("rec.value")}</span><CopyValue value={`v=TLSRPTv1; rua=${data.tlsRptRua.join(",")}`} label={t("rec.copyValue")} />
                </div>
                <OutboundTls />
              </div>
            </Panel>

            <Panel>
              <PanelHead title={t("sec.dkimRotation")} icon="key" />
              <div className="stack">
                <p className="muted">{t("sec.dkimText")}</p>
                <div className="dm-num-row">
                  <Field label={t("sec.rotationAge")} hint={t("sec.now", { count: data.dkimMaxAgeDays })}>
                    <Input type="number" min={0} max={3650} value={form.dkimMaxAgeDays}
                      onChange={e => setForm({ ...form, dkimMaxAgeDays: Number(e.target.value) || 0 })} />
                  </Field>
                  <Field label={t("sec.graceDays")} hint={t("sec.now", { count: data.dkimGraceDays })}>
                    <Input type="number" min={0} max={90} value={form.dkimGraceDays}
                      onChange={e => setForm({ ...form, dkimGraceDays: Number(e.target.value) || 0 })} />
                  </Field>
                </div>
                {(fields.dkimMaxAgeDays || fields.dkimGraceDays) && <p className="dm-problem">{fields.dkimMaxAgeDays || fields.dkimGraceDays}</p>}
              </div>
            </Panel>

            <ButtonRow end>
              <Button variant="primary" icon="check" loading={saving} onClick={() => void save()}>{t("action.save")}</Button>
            </ButtonRow>
          </>
        )}
      </Panels>
    </AppPage>
  );
}

/** What our own deliveries saw (internal/outbound/tlsrpt.go). */
function OutboundTls() {
  const t = useT();
  const [days, setDays] = useState<"1" | "7" | "30">("7");
  const { data, error } = useLoad(signal => api.get<OutboundTlsSummary>(`/api/admin/outbound/tls?days=${days}`, { signal }), [days]);
  const total = data ? data.success + data.failure : 0;
  const failures = data?.rows.filter(r => r.resultType !== "success") ?? [];
  return (
    <>
      <div className="dm-record-head">
        <b>{t("tls.outgoing")}</b>
        <Segmented name="tls-days" label={t("tls.period")} value={days} onChange={setDays}
          options={[{ value: "1", label: t("tls.today") }, { value: "7", label: t("tls.days", { count: 7 }) }, { value: "30", label: t("tls.days", { count: 30 }) }]} />
      </div>
      {error && <Alert tone="error">{error}</Alert>}
      {data && (
        <>
          <Stats>
            <Stat label={t("tls.sessions")} value={total} />
            <Stat label={t("tls.valid")} value={total ? t.number(Math.round((data.success / total) * 100) / 100, { style: "percent" }) : "—"} />
            <Stat label={t("tls.failures")} value={data.failure} />
            <Stat label={t("tls.stsDomains")} value={data.stsDomains} />
          </Stats>
          {failures.length === 0 ? <p className="muted">{t("tls.noFailures")}</p> : (
            <Rows>
              {failures.slice(0, 50).map((r, i) => (
                <Row key={i} icon="alert" title={<span className="mono">{r.domain}{r.mxHost ? ` → ${r.mxHost}` : ""}</span>}
                  sub={`${RESULT_TEXT[r.resultType] ? t(RESULT_TEXT[r.resultType]) : r.resultType} · ${r.policyType === "sts" ? `MTA-STS ${r.mode || ""}`.trim() : t("tls.noPolicy")} · ${r.day}`}
                  aside={<Status tone={r.policyType === "sts" && r.mode === "enforce" ? "danger" : "warn"}>{r.sessions}×</Status>} />
              ))}
            </Rows>
          )}
          <Facts items={[{ label: t("tls.kept"), value: t("tls.keptValue") }, { label: t("tls.reportsOut"), value: t("tls.notSent") }]} />
        </>
      )}
    </>
  );
}

import { useEffect, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import {
  Alert, Button, ButtonLink, Facts, Field, Input, Panel, PanelHead, Section, Spinner, Status,
} from "@/components/ui";
import { copyText, formatDate, useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import type { DmarcSettings, DmarcStatus } from "./types";
import "./dmarc.css";
import { useT } from "./i18n";

function Copyable({ text }: { text: string }) {
  const t = useT();
  const toast = useToast();
  return (
    <div className="dmarc-code">
      <code>{text}</code>
      <Button size="sm" square variant="plain" icon="copy" aria-label={t("action.copy")} tooltip={t("action.copy")}
        onClick={() => void copyText(text).then(ok => toast(ok ? t("toast.copied") : t("settings.copyFailed")))} />
    </div>
  );
}

/** /admin/dmarc/settings — the report mailboxes, the rua= hint, ingest status. */
export function DmarcSettingsPage() {
  const t = useT();
  const toast = useToast();
  const s = useLoad(signal => api.get<DmarcSettings>("/api/admin/dmarc/settings", { signal }), []);
  const [boxes, setBoxes] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    if (s.data) setBoxes(s.data.mailboxes.length ? s.data.mailboxes.map(m => m.address) : [""]);
  }, [s.data]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      s.setData(await api.put<DmarcSettings>("/api/admin/dmarc/settings", { mailboxes: boxes.map(b => b.trim()).filter(Boolean) }));
      toast(t("settings.saved"));
    } catch (err) {
      setError(isApiError(err, "validation_failed") ? err.fields.mailboxes ?? err.message : errorMessage(err));
    } finally { setBusy(false); }
  };
  const run = async () => {
    setRunning(true);
    try {
      await api.post<DmarcStatus>("/api/admin/dmarc/run");
      toast(t("settings.scanning"));
      setTimeout(() => void s.reload(), 2500);
    } catch (e) { toast.error(e); } finally { setRunning(false); }
  };

  const d = s.data;
  return (
    <AdminFrame title={t("settings.title")} text={t("settings.text")}
      actions={<ButtonLink to="/admin/dmarc" icon="arrow-left">{t("settings.back")}</ButtonLink>}>
      {s.error && <Alert tone="error">{s.error}</Alert>}
      {!d ? !s.error && <Spinner /> : (
        <>
          <Section title={t("settings.boxes")} icon="inbox"
            text={d.interval
              ? t.rich("settings.boxesTextInterval", { interval: d.interval, keyword: <span className="mono">{d.keyword}</span> })
              : t.rich("settings.boxesTextManual", { keyword: <span className="mono">{d.keyword}</span> })}>
            <form className="stack" onSubmit={save}>
              {boxes.map((b, i) => (
                <div key={i} className="dmarc-mailbox">
                  <Input type="email" value={b} placeholder="dmarc-reports@uplance.cloud" aria-label={t("settings.boxLabel", { n: i + 1 })} spellCheck={false}
                    onChange={e => setBoxes(xs => xs.map((x, j) => (j === i ? e.target.value : x)))} />
                  <Button square icon="trash" aria-label={t("action.remove")} tooltip={t("action.remove")} type="button" onClick={() => setBoxes(xs => xs.filter((_, j) => j !== i))} />
                </div>
              ))}
              {d.mailboxes.filter(m => !m.exists).map(m => <Alert key={m.address} tone="warn">{t("settings.gone", { address: m.address })}</Alert>)}
              {error && <Alert tone="error">{error}</Alert>}
              <div className="btn-row">
                <Button type="button" icon="plus" onClick={() => setBoxes(xs => [...xs, ""])} disabled={boxes.length >= 10}>{t("settings.addBox")}</Button>
                <Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button>
              </div>
            </form>
          </Section>

          <Panel>
            <PanelHead title="DNS" icon="globe" />
            {!d.rua ? <p className="faint">{t("settings.noRua")}</p> : (
              <div className="stack">
                <Field label={t("settings.ruaLabel")}><Copyable text={`rua=${d.rua}`} /></Field>
                <Field label={t("settings.example")}><Copyable text={d.example} /></Field>
                <Field label={t("settings.tlsrpt")}><Copyable text={`v=TLSRPTv1; rua=${d.rua}`} /></Field>
                {d.authorization.length > 0 && (
                  <>
                    <p className="faint">{t("settings.authText")}</p>
                    {d.wildcard.map(w => <Field key={w.name} label={t("settings.wildcard", { name: w.name })}><Copyable text={w.value} /></Field>)}
                    <div className="mq-scroll">
                      <table className="mq-table">
                        <thead><tr><th>{t("settings.forDomain")}</th><th>{t("settings.name")}</th><th>{t("settings.value")}</th></tr></thead>
                        <tbody>{d.authorization.map(a => <tr key={a.name}><td>{a.domain}</td><td className="mono">{a.name}</td><td className="mono">{a.value}</td></tr>)}</tbody>
                      </table>
                    </div>
                  </>
                )}
              </div>
            )}
          </Panel>

          <Panel>
            <PanelHead title={t("settings.ingest")} icon="activity" aside={<Button icon="refresh" size="sm" loading={running} onClick={() => void run()}>{t("settings.scanNow")}</Button>} />
            <Facts items={[
              { label: t("settings.lastScan"), value: d.status.running ? t("settings.running") : d.status.lastRunAt ? formatDate(d.status.lastRunAt) : t("settings.notYet") },
              { label: t("settings.read"), value: t.number(d.status.scanned) },
              { label: t("settings.newDmarc"), value: t.number(d.status.stored) },
              { label: t("settings.duplicates"), value: t.number(d.status.duplicates) },
              { label: t("settings.newTls"), value: t.number(d.status.tlsStored) },
              { label: t("settings.tlsDuplicates"), value: t.number(d.status.tlsDuplicates) },
              { label: t("settings.unusable"), value: t.number(d.status.failed) },
            ]} />
            <p className="faint mt">{t("settings.sinceStart")}</p>
            {d.status.recentErrors.length > 0 && (
              <div className="mq-scroll mt">
                <table className="mq-table">
                  <thead><tr><th>{t("settings.when")}</th><th>{t("settings.mailbox")}</th><th>{t("settings.mail")}</th><th>{t("settings.problem")}</th></tr></thead>
                  <tbody>
                    {d.status.recentErrors.map((e, i) => (
                      <tr key={i}><td>{formatDate(e.at)}</td><td>{e.mailbox}</td><td>{e.subject || <span className="faint">–</span>}</td><td><Status tone="danger">{e.error}</Status></td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      )}
    </AdminFrame>
  );
}

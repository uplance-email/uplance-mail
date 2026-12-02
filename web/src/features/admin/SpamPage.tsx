import { useEffect, useState, type FormEvent } from "react";
import { api, isApiError, useCan } from "@/api";
import { useToast } from "@/components/providers";
import {
  Alert, Button, Checkbox, Field, Input, Panel, PanelHead, Section, Segmented, Select, Spinner, Switch, Textarea,
} from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { AdminFrame } from "./AdminFrame";
import { DayBars } from "./charts";
import { useT } from "./i18n";
import { SpamLearning } from "./spam-learning/SpamLearning";
import type { InboundDay, InboundSettings, InboundSettingsDto } from "./mailTypes";
import "./mail.css";

const num = (v: string) => (v.trim() === "" || Number.isNaN(Number(v)) ? 0 : Number(v));

function Num({ label, hint, value, onChange, step, error }: { label: string; hint?: string; value: number; onChange: (n: number) => void; step?: string; error?: string }) {
  return (
    <Field label={label} hint={error ?? hint}>
      <Input type="number" min={0} step={step} value={value} onChange={e => onChange(num(e.target.value))} aria-invalid={!!error} />
    </Field>
  );
}

export function SpamPage() {
  const t = useT();
  const toast = useToast();
  // Moderators see the stats; the filter settings and the learning filter are the admins'.
  const admin = useCan()("admin");
  const dto = useLoad(signal => (admin ? api.get<InboundSettingsDto>("/api/admin/inbound/settings", { signal }) : Promise.resolve(null)), [admin]);
  const [days, setDays] = useState("14");
  const stats = useLoad(signal => api.get<{ items: InboundDay[] }>(`/api/admin/inbound/stats?days=${days}`, { signal }).then(r => r.items), [days]);
  const [s, setS] = useState<InboundSettings | null>(null);
  const [networks, setNetworks] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (dto.data) { setS(dto.data); setNetworks(dto.data.trustedNetworks.join("\n")); }
  }, [dto.data]);

  const set = (patch: Partial<InboundSettings>) => setS(x => (x ? { ...x, ...patch } : x));
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!s) return;
    setBusy(true);
    setFields({});
    try {
      const body = { ...s, trustedNetworks: networks.split(/[\s,]+/).filter(Boolean) };
      dto.setData(await api.put<InboundSettingsDto>("/api/admin/inbound/settings", body));
      toast(t("spam.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) { setFields(err.fields); toast.error(err); } else toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  const totals = (stats.data ?? []).reduce((n, d) => ({
    accepted: n.accepted + d.accepted, junked: n.junked + d.junked, rejected: n.rejected + d.rejected, deferred: n.deferred + d.deferred, virus: n.virus + d.virus,
  }), { accepted: 0, junked: 0, rejected: 0, deferred: 0, virus: 0 });

  return (
    <AdminFrame title={t("nav.admin.spam")} text={t("spam.text")}>
      <Panel>
        <PanelHead title={t("spam.perDay")} icon="chart"
          aside={<Select value={days} onChange={e => setDays(e.target.value)} aria-label={t("admin.period")} style={{ width: "auto" }}
            options={["7", "14", "30", "90"].map(v => ({ value: v, label: t("admin.lastDays", { days: v }) }))} />} />
        {stats.error && <Alert tone="error">{stats.error}</Alert>}
        {!stats.data ? !stats.error && <Spinner /> : (
          <div className="stack">
            <DayBars rows={stats.data} series={[
              { key: "accepted", label: t("spam.accepted"), color: "var(--success)" },
              { key: "junked", label: t("spam.junked"), color: "var(--warning)" },
              { key: "deferred", label: t("spam.deferredGrey"), color: "var(--muted)" },
              { key: "rejected", label: t("spam.rejected"), color: "var(--danger)" },
              { key: "virus", label: t("spam.virus"), color: "var(--info)" },
            ]} />
            <div className="mq-scroll">
              <table className="mq-table mq-keycol">
                <thead><tr><th>{t("admin.day")}</th><th className="num">{t("spam.accepted")}</th><th className="num">{t("spam.junk")}</th><th className="num">{t("spam.deferred")}</th><th className="num">{t("spam.rejected")}</th><th className="num">{t("spam.virus")}</th></tr></thead>
                <tbody>
                  {stats.data.map(d => (
                    <tr key={d.day}><td>{d.day}</td><td className="num">{d.accepted}</td><td className="num">{d.junked}</td><td className="num">{d.deferred}</td><td className="num">{d.rejected}</td><td className="num">{d.virus}</td></tr>
                  ))}
                  <tr><td><b>{t("admin.total")}</b></td><td className="num"><b>{totals.accepted}</b></td><td className="num"><b>{totals.junked}</b></td><td className="num"><b>{totals.deferred}</b></td><td className="num"><b>{totals.rejected}</b></td><td className="num"><b>{totals.virus}</b></td></tr>
                </tbody>
              </table>
            </div>
          </div>
        )}
      </Panel>

      {admin && dto.error && <Alert tone="error">{dto.error}</Alert>}
      {!admin ? null : !s ? !dto.error && <Spinner /> : (
        <form className="stack" onSubmit={save}>
          <Section title={t("spam.scoring")} icon="shield" text={t("spam.scoringText")}>
            <div className="dm-num-row">
              <Num label={t("spam.junkScore")} value={s.junkScore} step="0.5" onChange={n => set({ junkScore: n })} error={fields.junkScore} />
              <Num label={t("spam.rejectScore")} value={s.rejectScore} step="0.5" onChange={n => set({ rejectScore: n })} error={fields.rejectScore} hint={t("spam.rejectScoreHint")} />
            </div>
            <div className="field">
              <span className="label">{t("spam.dmarcLabel")}</span>
              <Segmented<"reject" | "junk"> name="dmarc" label={t("spam.dmarcGroup")} value={s.dmarcReject} onChange={v => set({ dmarcReject: v })}
                options={[{ value: "reject", label: t("spam.dmarcRefuse") }, { value: "junk", label: t("spam.dmarcJunk") }]} />
            </div>
          </Section>

          <Section title={t("spam.connections")} icon="network" text={t("spam.connectionsText")}>
            <div className="dm-num-row">
              <Num label={t("spam.parallel")} value={s.maxConnectionsPerIp} onChange={n => set({ maxConnectionsPerIp: n })} error={fields.maxConnectionsPerIp} />
              <Num label={t("spam.perMinute")} value={s.connectionsPerMinute} onChange={n => set({ connectionsPerMinute: n })} error={fields.connectionsPerMinute} />
              <Num label={t("spam.largest")} value={s.maxMessageBytes} onChange={n => set({ maxMessageBytes: n })} error={fields.maxMessageBytes} hint={t("spam.largestHint")} />
            </div>
            <Switch label={t("spam.forgedHelo")} description={t("spam.forgedHeloHint")} checked={s.rejectForgedHelo} onChange={e => set({ rejectForgedHelo: e.target.checked })} />
            <Field label={t("spam.trusted")} hint={fields.trustedNetworks ?? t("spam.trustedHint")}>
              <Textarea rows={3} value={networks} onChange={e => setNetworks(e.target.value)} spellCheck={false} className="mono" />
            </Field>
          </Section>

          <Section title={t("spam.blocklists")} icon="list" text={t("spam.blocklistsText", { resolver: dto.data?.resolver ?? "" })}>
            <div className="stack">
              {s.dnsbl.map((b, i) => (
                <div key={i} className="mq-dnsbl">
                  <Input value={b.zone} aria-label={t("spam.zone")} placeholder="zen.spamhaus.org" spellCheck={false} className="mono"
                    onChange={e => set({ dnsbl: s.dnsbl.map((x, j) => (j === i ? { ...x, zone: e.target.value } : x)) })} />
                  <Input type="number" min={0} step="0.5" value={b.weight} aria-label={t("spam.scoreAdded")}
                    onChange={e => set({ dnsbl: s.dnsbl.map((x, j) => (j === i ? { ...x, weight: num(e.target.value) } : x)) })} />
                  <Checkbox label={t("spam.refuse")} checked={b.reject} onChange={e => set({ dnsbl: s.dnsbl.map((x, j) => (j === i ? { ...x, reject: e.target.checked } : x)) })} />
                  <Button square size="sm" icon="trash" aria-label={t("action.remove")} tooltip={t("action.remove")} onClick={() => set({ dnsbl: s.dnsbl.filter((_, j) => j !== i) })} />
                </div>
              ))}
              {fields.dnsbl && <Alert tone="error">{fields.dnsbl}</Alert>}
              <div className="btn-row">
                <Button icon="plus" onClick={() => set({ dnsbl: [...s.dnsbl, { zone: "", weight: 1, reject: false }] })}>{t("spam.addBlocklist")}</Button>
                {dto.data && <Button variant="ghost" onClick={() => set({ dnsbl: dto.data!.defaultDnsbl })}>{t("spam.useDefaults")}</Button>}
              </div>
              <p className="faint">{t("spam.blocklistNote")}</p>
            </div>
          </Section>

          <Section title={t("spam.greylisting")} icon="clock" text={t("spam.greylistingText")}>
            <Switch label={t("spam.greylisting")} checked={s.greylist} onChange={e => set({ greylist: e.target.checked })} />
            {s.greylist && (
              <div className="dm-num-row">
                <Num label={t("spam.greyDelay")} value={s.greylistDelaySeconds} onChange={n => set({ greylistDelaySeconds: n })} error={fields.greylistDelaySeconds} />
                <Num label={t("spam.greyRemember")} value={s.greylistWhitelistDays} onChange={n => set({ greylistWhitelistDays: n })} error={fields.greylistWhitelistDays} />
              </div>
            )}
          </Section>

          <Section title={t("spam.virusScanning")} icon="lock" text={t("spam.virusText")}>
            <Field label={t("spam.clamd")} hint={fields.clamdAddr ?? t("spam.clamdHint")}>
              <Input value={s.clamdAddr} onChange={e => set({ clamdAddr: e.target.value })} spellCheck={false} placeholder="127.0.0.1:3310" className="mono" />
            </Field>
            <Switch label={t("spam.deferOnFail")} description={t("spam.deferOnFailHint")} checked={s.virusTempFailOnError} onChange={e => set({ virusTempFailOnError: e.target.checked })} />
          </Section>

          <div className="btn-row">
            <Button type="submit" variant="primary" loading={busy}>{t("admin.saveSettings")}</Button>
          </div>
        </form>
      )}
      {admin && <SpamLearning />}
    </AdminFrame>
  );
}

import { useEffect, useState, type FormEvent } from "react";
import { api, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, Field, Input, Section, Segmented, Spinner, Switch } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { useT } from "./i18n";
import type { OutboundSpamSettings as Settings } from "./types";

const num = (v: string) => (v.trim() === "" || Number.isNaN(Number(v)) ? 0 : Number(v));

const DEFAULT_LISTS = [
  { zone: "dbl.spamhaus.org", weight: 6 },
  { zone: "multi.surbl.org", weight: 5 },
  { zone: "multi.uribl.com", weight: 4 },
];

function Num({ label, hint, value, onChange, step, error }: { label: string; hint?: string; value: number; onChange: (n: number) => void; step?: string; error?: string }) {
  return (
    <Field label={label} hint={error ?? hint}>
      <Input type="number" min={0} step={step} value={value} onChange={e => onChange(num(e.target.value))} aria-invalid={!!error} />
    </Field>
  );
}

/** Settings of the outbound spam block (GET/PUT /api/admin/outbound/spam/settings). */
export function OutboundSpamSettings() {
  const t = useT();
  const toast = useToast();
  const dto = useLoad(signal => api.get<Settings>("/api/admin/outbound/spam/settings", { signal }), []);
  const [s, setS] = useState<Settings | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (dto.data) setS(dto.data); }, [dto.data]);

  const set = (patch: Partial<Settings>) => setS(x => (x ? { ...x, ...patch } : x));
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!s) return;
    setBusy(true);
    setFields({});
    try {
      dto.setData(await api.put<Settings>("/api/admin/outbound/spam/settings", s));
      toast(t("set.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  if (dto.error) return <Alert tone="error">{dto.error}</Alert>;
  if (!s) return <Spinner />;
  return (
    <form className="stack" onSubmit={save}>
      <Section title={t("set.scanning")} icon="shield" text={t("set.scanningText")}>
        <Switch label={t("set.scanOutgoing")} description={t("set.scanOutgoingText")} checked={s.enabled} onChange={e => set({ enabled: e.target.checked })} />
        <Switch label={t("set.scanForwards")} description={t("set.scanForwardsText")} checked={s.scanForwards} onChange={e => set({ scanForwards: e.target.checked })} />
        <div className="dm-num-row">
          <Num label={t("set.holdScore")} step="0.5" value={s.holdScore} onChange={n => set({ holdScore: n })} error={fields.holdScore} hint={t("set.holdScoreHint")} />
          <Num label={t("set.rejectScore")} step="0.5" value={s.rejectScore} onChange={n => set({ rejectScore: n })} error={fields.rejectScore} hint={t("set.rejectScoreHint")} />
          <Num label={t("set.timeout")} value={s.scanTimeoutMs} onChange={n => set({ scanTimeoutMs: n })} error={fields.scanTimeoutMs} hint={t("set.timeoutHint")} />
        </div>
      </Section>

      <Section title={t("set.repeat")} icon="alert-octagon" text={t("set.repeatText")}>
        <div className="dm-num-row">
          <Num label={t("set.blockLimit")} value={s.blockLimit} onChange={n => set({ blockLimit: n })} error={fields.blockLimit} hint={t("set.blockLimitHint")} />
          <Num label={t("set.window")} value={s.blockWindowHours} onChange={n => set({ blockWindowHours: n })} error={fields.blockWindowHours} />
        </div>
        <Switch label={t("set.rejectDsn")} description={t("set.rejectDsnText")} checked={s.rejectDsn} onChange={e => set({ rejectDsn: e.target.checked })} />
        <div className="dm-num-row">
          <Num label={t("set.consentHours")} value={s.consentHours} onChange={n => set({ consentHours: n })} error={fields.consentHours} hint={t("set.consentHoursHint")} />
          <Num label={t("set.heldMaxDays")} value={s.heldMaxDays} onChange={n => set({ heldMaxDays: n })} error={fields.heldMaxDays} hint={t("set.heldMaxDaysHint")} />
        </div>
      </Section>

      <Section title={t("set.bulk")} icon="users" text={t("set.bulkText")}>
        <div className="dm-num-row">
          <Num label={t("set.bulkRcpts")} value={s.bulkRcpts} onChange={n => set({ bulkRcpts: n })} error={fields.bulkRcpts} />
          <Num label={t("set.campaignRcpts")} value={s.campaignRcpts} onChange={n => set({ campaignRcpts: n })} error={fields.campaignRcpts} />
          <Num label={t("set.campaignUsers")} value={s.campaignUsers} onChange={n => set({ campaignUsers: n })} error={fields.campaignUsers} />
        </div>
        <div className="dm-num-row">
          <Num label={t("set.newAge")} value={s.newAccountHours} onChange={n => set({ newAccountHours: n })} error={fields.newAccountHours} hint={t("set.newAgeHint")} />
          <Num label={t("set.newRcpts")} value={s.newAccountRcpts} onChange={n => set({ newAccountRcpts: n })} error={fields.newAccountRcpts} />
        </div>
      </Section>

      <Section title={t("set.lists")} icon="list" text={t("set.listsText")}>
        <div className="stack">
          {s.domainLists.map((b, i) => (
            <div key={i} className="os-list-row">
              <Input value={b.zone} aria-label={t("set.zone")} placeholder="dbl.spamhaus.org" spellCheck={false} className="mono"
                onChange={e => set({ domainLists: s.domainLists.map((x, j) => (j === i ? { ...x, zone: e.target.value } : x)) })} />
              <Input type="number" min={0} step="0.5" value={b.weight} aria-label={t("set.weight")}
                onChange={e => set({ domainLists: s.domainLists.map((x, j) => (j === i ? { ...x, weight: num(e.target.value) } : x)) })} />
              <Button square size="sm" icon="trash" aria-label={t("action.remove")} tooltip={t("action.remove")} onClick={() => set({ domainLists: s.domainLists.filter((_, j) => j !== i) })} />
            </div>
          ))}
          {fields.domainLists && <Alert tone="error">{fields.domainLists}</Alert>}
          <div className="btn-row">
            <Button icon="plus" onClick={() => set({ domainLists: [...s.domainLists, { zone: "", weight: 5 }] })}>{t("set.addList")}</Button>
            <Button variant="ghost" onClick={() => set({ domainLists: DEFAULT_LISTS })}>{t("set.defaults")}</Button>
          </div>
        </div>
      </Section>

      <Section title={t("set.virus")} icon="lock" text={t("set.virusText")}>
        <Switch label={t("set.virusScan")} checked={s.virusScan} onChange={e => set({ virusScan: e.target.checked })} />
        <Field label={t("set.clamd")} hint={fields.clamdAddr ?? t("set.clamdHint")}>
          <Input value={s.clamdAddr} onChange={e => set({ clamdAddr: e.target.value })} spellCheck={false} placeholder="127.0.0.1:3310" className="mono" />
        </Field>
        <div className="field">
          <span className="label">{t("set.onError")}</span>
          <Segmented<Settings["virusOnError"]> name="os-virus-error" label={t("set.onError")} value={s.virusOnError} onChange={v => set({ virusOnError: v })}
            options={[{ value: "accept", label: t("set.accept") }, { value: "hold", label: t("set.hold") }, { value: "tempfail", label: t("set.tempfail") }]} />
        </div>
      </Section>

      <div className="btn-row">
        <Button type="submit" variant="primary" loading={busy}>{t("set.save")}</Button>
      </div>
    </form>
  );
}

// Learning spam filter (Naive Bayes): model sizes, training counts, recent
// accuracy, settings and resets. Embeddable as a section of the Spam filter
// page: <SpamLearning />.

import { useEffect, useState, type FormEvent } from "react";
import { api, isApiError } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, Facts, Field, Input, Panel, PanelHead, Section, Spinner, Stat, Stats, Status, Switch } from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { t as liveT, useT } from "../i18n";
import type { BayesModel, BayesResetScope, BayesSettings, BayesStatus } from "./types";
import "../mail.css";

const num = (v: string) => (v.trim() === "" || Number.isNaN(Number(v)) ? 0 : Number(v));
const pct = (v: number | null) => (v === null ? "–" : liveT.number(v, { style: "percent", minimumFractionDigits: 1, maximumFractionDigits: 1 }));
const one = (v: number) => liveT.number(v, { minimumFractionDigits: 1, maximumFractionDigits: 1 });

function Num({ label, hint, value, onChange, step, error }: { label: string; hint?: string; value: number; onChange: (n: number) => void; step?: string; error?: string }) {
  return (
    <Field label={label} hint={error ?? hint}>
      <Input type="number" min={0} step={step} value={value} onChange={e => onChange(num(e.target.value))} aria-invalid={!!error} />
    </Field>
  );
}

function ModelState({ m }: { m: BayesModel }) {
  const t = useT();
  return m.ready ? <Status tone="ok">{t("bayes.active")}</Status> : <Status tone="neutral">{t("bayes.learning")}</Status>;
}

export function SpamLearning() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const status = useLoad(signal => api.get<BayesStatus>("/api/admin/inbound/bayes", { signal }), []);
  const [s, setS] = useState<BayesSettings | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (status.data) setS(status.data.settings); }, [status.data]);

  const set = (patch: Partial<BayesSettings>) => setS(x => (x ? { ...x, ...patch } : x));
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!s) return;
    setBusy(true);
    setFields({});
    try {
      const saved = await api.put<BayesSettings>("/api/admin/inbound/bayes/settings", s);
      if (status.data) status.setData({ ...status.data, settings: saved });
      toast(t("bayes.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  const reset = async (scope: BayesResetScope, m?: BayesModel) => {
    const title = scope === "all" ? t("bayes.everyModel") : scope === "global" ? t("bayes.sharedModel")
      : t("bayes.userModel", { who: m?.email || t("admin.userId", { id: m?.userId ?? 0 }) });
    if (!(await confirm({ title, body: t("bayes.resetBody"), ok: t("bayes.reset") }))) return;
    try {
      status.setData(await api.post<BayesStatus>("/api/admin/inbound/bayes/reset", { scope, userId: m?.userId ?? 0 }));
      toast(t("bayes.resetDone"));
    } catch (err) {
      toast.error(err);
    }
  };

  if (status.error) return <Alert tone="error">{status.error}</Alert>;
  const st = status.data;
  if (!st || !s) return <Spinner />;
  const a = st.accuracy;

  return (
    <div className="stack">
      <Panel>
        <PanelHead title={t("bayes.title")} icon="sparkles"
          aside={<Button size="sm" variant="ghost" icon="refresh" onClick={() => status.reload()}>{t("action.refresh")}</Button>} />
        <div className="stack">
          <p className="faint">{t("bayes.intro")}</p>
          <Stats>
            <Stat label={t("bayes.accuracy", { days: a.days })} icon="activity" value={pct(a.accuracy)}
              hint={t("bayes.accuracyHint", { wrong: t.number(a.falsePositives), missed: t.number(a.falseNegatives) })} />
            <Stat label={t("bayes.classified")} icon="chart" value={a.classified} hint={t("bayes.classifiedHint", { spam: t.number(a.spam), ham: t.number(a.ham), unsure: t.number(a.unsure) })} />
            <Stat label={t("bayes.learned")} icon="users" value={a.learnedSpam + a.learnedHam} hint={t("bayes.learnedHint", { spam: t.number(a.learnedSpam), ham: t.number(a.learnedHam) })} />
            <Stat label={t("bayes.waiting")} icon="clock" value={st.queue} />
          </Stats>
          <Facts items={[
            { label: t("bayes.shared"), value: <><ModelState m={st.global} /> {t("bayes.counts", { spam: t.number(st.global.spam), ham: t.number(st.global.ham) })}</> },
            { label: t("bayes.tokens"), value: t.number(st.global.tokens) },
            { label: t("bayes.userModels"), value: st.userModels },
            { label: t("bayes.bootstrapped"), value: st.bootstrapped ? formatDate(st.bootstrapped) : t("bayes.notYet") },
          ]} />
          {st.users.length > 0 && (
            <div className="mq-scroll">
              <table className="mq-table">
                <thead><tr><th>{t("bayes.user")}</th><th>{t("bayes.state")}</th><th className="num">{t("bayes.spam")}</th><th className="num">{t("bayes.ham")}</th><th className="num">{t("bayes.tokens")}</th><th>{t("bayes.updated")}</th><th /></tr></thead>
                <tbody>
                  {st.users.map(m => (
                    <tr key={m.userId}>
                      <td>{m.email || `#${m.userId}`}</td>
                      <td><ModelState m={m} /></td>
                      <td className="num">{m.spam}</td>
                      <td className="num">{m.ham}</td>
                      <td className="num">{t.number(m.tokens)}</td>
                      <td>{m.updatedAt ? formatDate(m.updatedAt) : ""}</td>
                      <td><Button square size="sm" icon="trash" aria-label={t("bayes.reset")} tooltip={t("bayes.resetThis")} onClick={() => reset("user", m)} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="btn-row">
            <Button variant="danger-ghost" onClick={() => reset("global")}>{t("bayes.resetShared")}</Button>
            <Button variant="danger-ghost" onClick={() => reset("all")}>{t("bayes.resetAll")}</Button>
          </div>
        </div>
      </Panel>

      <form className="stack" onSubmit={save}>
        <Section title={t("bayes.settings")} icon="shield"
          text={t("bayes.settingsText", { minSpam: t.number(s.minSpam), minHam: t.number(s.minHam), plus: one(6 * s.weight), minus: one(3 * s.weight) })}>
          <Switch label={t("bayes.use")} description={t("bayes.useHint")} checked={s.enabled} onChange={e => set({ enabled: e.target.checked })} />
          <Switch label={t("bayes.learn")} description={t("bayes.learnHint")} checked={s.learn} onChange={e => set({ learn: e.target.checked })} />
          <div className="dm-num-row">
            <Num label={t("bayes.weight")} step="0.1" value={s.weight} onChange={n => set({ weight: n })} error={fields.weight} hint={t("bayes.weightHint")} />
            <Num label={t("bayes.minSpam")} value={s.minSpam} onChange={n => set({ minSpam: n })} error={fields.minSpam} />
            <Num label={t("bayes.minHam")} value={s.minHam} onChange={n => set({ minHam: n })} error={fields.minHam} />
          </div>
        </Section>
        <div className="btn-row">
          <Button type="submit" variant="primary" loading={busy}>{t("admin.saveSettings")}</Button>
        </div>
      </form>
    </div>
  );
}

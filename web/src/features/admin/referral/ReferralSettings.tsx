// The referral program's settings on the tiers page (GET/PUT
// /api/admin/referral, internal/referral): on/off, the two bonuses, the
// referrer's cap, the qualifying age and the sign-ups per referrer and day.
// Sizes are edited in MiB and stored in bytes.

import { useEffect, useState, type FormEvent } from "react";
import { api } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, Field, Input, Panel, PanelHead, Switch } from "@/components/ui";
import { formatBytes, useLoad } from "@/features/domains/util";
import { useT } from "./i18n";
import type { ReferralSettings as Settings } from "./types";

const MIB = 1 << 20;

type Form = { enabled: boolean; referrerMiB: string; referredMiB: string; capMiB: string; qualifyDays: string; perReferrerDay: string };

const toForm = (s: Settings): Form => ({
  enabled: s.enabled,
  referrerMiB: String(Math.round(s.referrerBytes / MIB)),
  referredMiB: String(Math.round(s.referredBytes / MIB)),
  capMiB: String(Math.round(s.referrerCapBytes / MIB)),
  qualifyDays: String(s.qualifyDays),
  perReferrerDay: String(s.perReferrerDay),
});

export function ReferralSettingsPanel() {
  const t = useT();
  const toast = useToast();
  const { data, error, reload } = useLoad(signal => api.get<Settings>("/api/admin/referral", { signal }), []);
  const [form, setForm] = useState<Form | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (data) setForm(toForm(data)); }, [data]);

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!form) return;
    setBusy(true);
    setFields({});
    try {
      await api.put<Settings>("/api/admin/referral", {
        enabled: form.enabled,
        referrerBytes: Number(form.referrerMiB) * MIB,
        referredBytes: Number(form.referredMiB) * MIB,
        referrerCapBytes: Number(form.capMiB) * MIB,
        qualifyDays: Number(form.qualifyDays),
        perReferrerDay: Number(form.perReferrerDay),
      });
      toast(t("settings.saved"));
      await reload();
    } catch (err) {
      const f = (err as { fields?: Record<string, string> }).fields;
      if (f) setFields(f);
      else toast.error(err);
    } finally {
      setBusy(false);
    }
  }

  const num = (key: Exclude<keyof Form, "enabled">, label: string, field: string, min = 0) => form && (
    <Field label={label} hint={fields[field] && <span style={{ color: "var(--danger-text)" }}>{fields[field]}</span>}>
      <Input type="number" min={min} inputMode="numeric" value={form[key]} onChange={e => setForm({ ...form, [key]: e.target.value })} />
    </Field>
  );

  const c = data?.totals;
  return (
    <Panel>
      <PanelHead title={t("settings.title")} icon="users" />
      <p className="muted">{t("settings.text")}</p>
      {error && <Alert tone="error">{error}</Alert>}
      {c && <p className="hint" style={{ marginBottom: 16 }}>{t("settings.totals", { pending: c.pending, qualified: c.qualified, refused: c.refused, revoked: c.revoked, bytes: formatBytes(c.earnedBytes) })}</p>}
      {form && (
        <form className="stack" onSubmit={save}>
          <label className="btn-row" style={{ alignItems: "center" }}>
            <Switch checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
            <span>{t("settings.enabled")}</span>
          </label>
          {num("referrerMiB", t("settings.referrerBytes"), "referrerBytes")}
          {num("referredMiB", t("settings.referredBytes"), "referredBytes")}
          {num("capMiB", t("settings.capBytes"), "referrerCapBytes")}
          {num("qualifyDays", t("settings.qualifyDays"), "qualifyDays", 1)}
          {num("perReferrerDay", t("settings.perReferrerDay"), "perReferrerDay")}
          <div className="btn-row"><Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button></div>
        </form>
      )}
    </Panel>
  );
}

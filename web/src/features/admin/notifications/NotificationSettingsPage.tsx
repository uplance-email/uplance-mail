import { useEffect, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonLink, Checkbox, Field, Input, Section, Segmented, Spinner, Textarea } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import { kindText, useT } from "./i18n";
import type { AdminSettings, EventPref, SettingsResponse } from "./types";
import "./notifications.css";

const CHANNELS = [
  { key: "inApp", label: "settings.inApp" }, { key: "email", label: "settings.email" }, { key: "push", label: "settings.push" },
] as const satisfies ReadonlyArray<{ key: keyof EventPref; label: string }>;

/** /admin/notifications/settings — which alerts, which channels, mail throttling and digest, thresholds. */
export function NotificationSettingsPage() {
  const t = useT();
  const toast = useToast();
  const r = useLoad(signal => api.get<SettingsResponse>("/api/admin/notifications/settings", { signal }), []);
  const [s, setS] = useState<AdminSettings | null>(null);
  const [emailTo, setEmailTo] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    if (r.data) { setS(r.data.settings); setEmailTo(r.data.settings.emailTo.join("\n")); }
  }, [r.data]);

  const set = <K extends keyof AdminSettings>(k: K, v: AdminSettings[K]) => setS(x => (x ? { ...x, [k]: v } : x));
  const setPref = (kind: string, ch: keyof EventPref, on: boolean) =>
    setS(x => (x ? { ...x, events: { ...x.events, [kind]: { ...x.events[kind], [ch]: on } } } : x));
  const num = (k: keyof AdminSettings) => (e: { target: { value: string } }) => set(k, Number(e.target.value) as never);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!s) return;
    setBusy(true);
    setError(null);
    setFields({});
    try {
      const body = { ...s, emailTo: emailTo.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean) };
      r.setData(await api.put<SettingsResponse>("/api/admin/notifications/settings", body));
      toast(t("settings.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      setError(errorMessage(err));
    } finally { setBusy(false); }
  };
  const test = async () => {
    setTesting(true);
    try { await api.post("/api/admin/notifications/test"); toast(t("settings.testDone")); }
    catch (e) { toast.error(e); } finally { setTesting(false); }
  };
  const runChecks = async () => {
    setChecking(true);
    try { await api.post("/api/admin/notifications/checks/run"); toast(t("settings.checksDone")); }
    catch (e) { toast.error(e); } finally { setChecking(false); }
  };

  const d = r.data;
  return (
    <AdminFrame title={t("settings.title")} text={t("settings.text")}
      actions={<ButtonLink to="/admin/notifications" icon="arrow-left">{t("nav.notifications")}</ButtonLink>}>
      {r.error && <Alert tone="error">{r.error}</Alert>}
      {!d || !s ? !r.error && <Spinner /> : (
        <form className="stack" onSubmit={save}>
          <Section title={t("settings.alerts")} icon="alert"
            text={t("settings.alertsText")}>
            <div className="mq-scroll">
              <table className="nt-matrix">
                <thead><tr><th>{t("settings.alert")}</th>{CHANNELS.map(c => <th key={c.key}>{t(c.label)}</th>)}</tr></thead>
                <tbody>
                  {d.kinds.map(k => {
                    const txt = kindText(t, k);
                    return (
                    <tr key={k.kind}>
                      <td><b>{txt.label}</b><small>{txt.description}</small></td>
                      {CHANNELS.map(c => (
                        <td key={c.key}>
                          <label className="hit">
                            <Checkbox aria-label={`${txt.label}: ${t(c.label)}`} checked={!!s.events[k.kind]?.[c.key]}
                              onChange={e => setPref(k.kind, c.key, e.target.checked)} />
                          </label>
                        </td>
                      ))}
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Section>

          <Section title={t("settings.email")} icon="mail" text={t("settings.emailText")}>
            <div className="stack">
              <Field label={t("settings.sendTo")} hint={t("settings.sendToHint", { admins: d.admins.join(", ") || t("settings.noAdmins") })}>
                <Textarea rows={3} value={emailTo} onChange={e => setEmailTo(e.target.value)} spellCheck={false} placeholder={d.admins.join("\n")} />
              </Field>
              {fields.emailTo && <Alert tone="error">{fields.emailTo}</Alert>}
              <Segmented name="digest" label={t("settings.delivery")} value={s.digest} onChange={v => set("digest", v)}
                options={[{ value: "off", label: t("settings.rightAway") }, { value: "daily", label: t("settings.daily") }]} />
              <div className="nt-grid">
                {s.digest === "off" ? (
                  <Field label={t("settings.perHour")} hint={t("settings.perHourHint")}>
                    <Input type="number" min={1} max={100} value={s.maxEmailsPerHour} onChange={num("maxEmailsPerHour")} />
                  </Field>
                ) : (
                  <Field label={t("settings.digestHour")} hint={t("settings.digestHourHint")}>
                    <Input type="number" min={0} max={23} value={s.digestHour} onChange={num("digestHour")} />
                  </Field>
                )}
                <Field label={t("settings.dedupe")} hint={t("settings.dedupeHint")}>
                  <Input type="number" min={0} max={10080} value={s.dedupeMinutes} onChange={num("dedupeMinutes")} />
                </Field>
              </div>
            </div>
          </Section>

          <Section title={t("settings.thresholds")} icon="activity" text={t("settings.thresholdsText")}>
            <div className="nt-grid">
              <Field label={t("settings.queueMessages")}><Input type="number" min={1} value={s.queueMaxMessages} onChange={num("queueMaxMessages")} /></Field>
              <Field label={t("settings.queueAge")}><Input type="number" min={5} value={s.queueMaxAgeMinutes} onChange={num("queueMaxAgeMinutes")} /></Field>
              <Field label={t("settings.disk")}><Input type="number" min={1} max={90} value={s.diskMinFreePercent} onChange={num("diskMinFreePercent")} /></Field>
              <Field label={t("settings.cert")}><Input type="number" min={1} max={60} value={s.certMinDays} onChange={num("certMinDays")} /></Field>
            </div>
          </Section>

          {error && <Alert tone="error">{Object.values(fields).length ? Object.entries(fields).map(([k, v]) => `${k}: ${v}`).join(" ") : error}</Alert>}
          <div className="btn-row">
            <Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button>
            <Button icon="send" loading={testing} onClick={() => void test()}>{t("settings.test")}</Button>
            <Button icon="refresh" loading={checking} onClick={() => void runChecks()}>{t("settings.runChecks")}</Button>
          </div>
        </form>
      )}
    </AdminFrame>
  );
}

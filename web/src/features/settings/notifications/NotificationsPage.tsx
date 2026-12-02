import { useEffect, useState } from "react";
import { api, isApiError, useUser } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, Row, Rows, Section, Segmented, Switch } from "@/components/ui";
import { describeAgent, formatDate, Loading, SettingsPage, useLoad } from "../common";
import { useT } from "../i18n";
import { currentSubscription, disablePush, enablePush, pushSupported, type Prefs, type PushInfo, type PushResult } from "./push";

/** /settings/notifications — push on this device, privacy, test, devices. */
export function NotificationsPage() {
  const t = useT();
  const user = useUser();
  const toast = useToast();
  const info = useLoad<PushInfo>("/api/notifications/push");
  const [endpoint, setEndpoint] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const supported = pushSupported();
  const permission = supported ? Notification.permission : "denied";

  useEffect(() => { void currentSubscription().then(s => setEndpoint(s?.endpoint ?? null), () => setEndpoint(null)); }, []);

  const d = info.data;
  const here = d && endpoint ? d.devices.find(x => x.endpoint === endpoint) : undefined;

  const toggleHere = async (on: boolean) => {
    if (!d) return;
    setBusy(true);
    try {
      if (on) {
        const dev = await enablePush(d.publicKey, describeAgent(navigator.userAgent));
        setEndpoint(dev.endpoint);
        toast(t("notify.onHere"));
      } else {
        await disablePush();
        setEndpoint(null);
        toast(t("notify.offHere"));
      }
      await info.reload();
    } catch (e) { toast.error(e); } finally { setBusy(false); }
  };

  const savePrefs = async (p: Prefs) => {
    if (!d) return;
    info.setData({ ...d, prefs: p });
    try { await api.put<Prefs>("/api/notifications/prefs", p); } catch (e) { toast.error(e); void info.reload(); }
  };

  const test = async () => {
    setTesting(true);
    try {
      const r = await api.post<PushResult>("/api/notifications/push/test");
      toast(r.sent ? t("notify.sentTo", { count: r.sent }) : t("notify.noneAccepted"));
      if (r.removed) void info.reload();
    } catch (e) {
      toast.error(isApiError(e, "rate_limited") ? t("notify.waitTest") : e);
    } finally { setTesting(false); }
  };

  const remove = async (id: number) => {
    try {
      await api.delete(`/api/notifications/push/subscriptions/${id}`);
      if (d?.devices.find(x => x.id === id)?.endpoint === endpoint) { await disablePush().catch(() => {}); setEndpoint(null); }
      await info.reload();
    } catch (e) { toast.error(e); }
  };

  return (
    <SettingsPage title={t("nav.notifications")} text={t("notify.text")}>
      {!d ? <Loading error={info.error} /> : (
        <>
          <Section title={t("notify.thisDevice")} icon="monitor">
            <div className="stack">
              {!supported && <Alert tone="warn">{t("notify.unsupported")}</Alert>}
              {supported && permission === "denied" && !here && <Alert tone="warn">{t("notify.blocked")}</Alert>}
              {!d.available && <Alert tone="info">{t("notify.unavailable")}</Alert>}
              <Switch label={t("notify.switch")} description={here ? t("notify.registeredAs", { label: here.label || t("notify.thisBrowser") }) : t("notify.asks")}
                checked={!!here} disabled={!supported || busy} onChange={e => void toggleHere(e.target.checked)} />
              <div className="btn-row">
                <Button icon="send" loading={testing} disabled={d.devices.length === 0} onClick={() => void test()}>{t("notify.test")}</Button>
              </div>
            </div>
          </Section>

          <Section title={t("notify.whatToShow")} icon="eye">
            <div className="stack">
              <Segmented name="privacy" label={t("notify.content")} value={d.prefs.privacy}
                options={[{ value: "full", label: t("notify.full") }, { value: "private", label: t("notify.private") }]}
                onChange={v => void savePrefs({ ...d.prefs, privacy: v })} />
              <p className="faint">{t("notify.lockScreen")}</p>
              <Switch label={t("notify.mail")} description={t("notify.mailText")}
                checked={d.prefs.mail} onChange={e => void savePrefs({ ...d.prefs, mail: e.target.checked })} />
              {user.isAdmin && (
                <Switch label={t("notify.alerts")} description={t("notify.alertsText")}
                  checked={d.prefs.alerts} onChange={e => void savePrefs({ ...d.prefs, alerts: e.target.checked })} />
              )}
            </div>
          </Section>

          <Section title={t("notify.devices")} icon="phone" text={t("notify.devicesText")}>
            {d.devices.length === 0 ? <p className="faint">{t("notify.noDevices")}</p> : (
              <Rows>
                {d.devices.map(x => (
                  <Row key={x.id} icon="monitor" title={<>{x.label || t("device.browser")}{x.endpoint === endpoint && <span className="faint">{t("notify.thisDeviceSuffix")}</span>}</>}
                    sub={t("notify.deviceSub", { service: x.service, added: formatDate(x.createdAt), last: formatDate(x.lastUsedAt) })}
                    actions={<Button size="sm" square variant="plain" icon="trash" aria-label={t("notify.removeDevice")} tooltip={t("action.remove")} onClick={() => void remove(x.id)} />} />
                ))}
              </Rows>
            )}
          </Section>
        </>
      )}
    </SettingsPage>
  );
}

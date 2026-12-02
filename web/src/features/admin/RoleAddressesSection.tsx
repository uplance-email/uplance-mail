// Where postmaster@ and abuse@ of the platform domains go
// (delivery.role_addresses, internal/store/roleaddr.go): every active
// administrator (the default), nobody, or a list of addresses. Domains owned
// by a user always go to that user.

import { useEffect, useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Field, Section, Segmented, Spinner, Textarea } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { useT } from "./i18n";
import type { InstanceSettings, RoleAddressMode } from "./types";

export function RoleAddressesSection() {
  const t = useT();
  const toast = useToast();
  const settings = useLoad(signal => api.get<InstanceSettings>("/api/admin/settings", { signal }), []);
  const [mode, setMode] = useState<RoleAddressMode>("admins");
  const [list, setList] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const saved = settings.data?.roleAddresses;
  useEffect(() => {
    if (!saved) return;
    setMode(saved.mode);
    setList(saved.addresses.join("\n"));
  }, [saved]);

  const addresses = list.split(/[\s,;]+/).map(a => a.trim()).filter(Boolean);
  const dirty = !!saved && (mode !== saved.mode || (mode === "list" && addresses.join(",") !== saved.addresses.join(",")));

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      settings.setData(await api.put<InstanceSettings>("/api/admin/settings", { roleAddresses: { mode, addresses: mode === "list" ? addresses : [] } }));
      toast(t("roleAddr.saved"));
    } catch (x) {
      setErr(isApiError(x, "validation_failed") ? x.fields.roleAddresses ?? x.message : errorMessage(x));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title={t("roleAddr.title")} icon="inbox" text={t("roleAddr.text")}>
      {settings.error ? <Alert tone="error">{settings.error}</Alert> : !saved ? <Spinner /> : (
        <form className="stack" onSubmit={e => void save(e)}>
          <Segmented name="roleAddr" label={t("roleAddr.title")} value={mode} onChange={setMode}
            options={[{ value: "admins", label: t("roleAddr.admins") }, { value: "list", label: t("roleAddr.list") }, { value: "off", label: t("roleAddr.off") }]} />
          <p className="muted">{t(mode === "admins" ? "roleAddr.adminsText" : mode === "off" ? "roleAddr.offText" : "roleAddr.listText")}</p>
          {mode === "list" && (
            <Field label={t("roleAddr.addresses")} hint={t("roleAddr.addressesHint")}>
              <Textarea rows={3} spellCheck={false} autoCapitalize="off" inputMode="email" value={list}
                onChange={e => setList(e.target.value)} placeholder="abuse@example.org" />
            </Field>
          )}
          {err && <Alert tone="error">{err}</Alert>}
          <p className="faint">{t("roleAddr.userDomains")}</p>
          <ButtonRow>
            <Button type="submit" variant="primary" loading={busy} disabled={!dirty || (mode === "list" && addresses.length === 0)}>{t("action.save")}</Button>
          </ButtonRow>
        </form>
      )}
    </Section>
  );
}

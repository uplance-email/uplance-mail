// Publishing the account's public key: Web Key Directory and Autocrypt.
// Backend: GET/PUT /api/account/key-publishing.

import { api } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Section, Switch } from "@/components/ui";
import { Loading, useLoad } from "./common";
import { useT } from "./i18nKeyPublishing";

/** GET/PUT /api/account/key-publishing. */
export type KeyPublishing = { wkd: boolean; autocrypt: boolean; hasKey: boolean };
type Toggle = "wkd" | "autocrypt";

export function KeyPublishingSection() {
  const t = useT();
  const toast = useToast();
  const { data, setData, error } = useLoad<KeyPublishing>("/api/account/key-publishing");

  const title = t("keypub.title");
  const intro = t("keypub.intro");
  if (!data) return <Section title={title} icon="globe" text={intro}><Loading error={error} /></Section>;

  /** Optimistic: flips at once, rolls back on error. */
  async function toggle(key: Toggle, on: boolean) {
    const before = data!;
    setData({ ...before, [key]: on });
    try {
      setData(await api.put<KeyPublishing>("/api/account/key-publishing", { [key]: on }));
    } catch (e) {
      setData(cur => (cur ? { ...cur, [key]: before[key] } : cur));
      toast.error(e);
    }
  }

  return (
    <Section title={title} icon="globe" text={intro}>
      {!data.hasKey && <Alert icon="alert">{t("keypub.noKey")}</Alert>}
      <Switch label={t("keypub.wkd")} description={t("keypub.wkdText")}
        checked={data.wkd} onChange={e => void toggle("wkd", e.target.checked)} />
      <Switch label={t("keypub.autocrypt")} description={t("keypub.autocryptText")}
        checked={data.autocrypt} onChange={e => void toggle("autocrypt", e.target.checked)} />
    </Section>
  );
}

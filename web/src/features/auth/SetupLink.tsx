// How an account made by someone else gets its first password (docs/E2EE.md,
// "Account creation"): the admin panel's new-user dialog and the domain
// owner's new-mailbox dialog share these. Words in ./i18n (setupLink.*).

import { useState } from "react";
import { useToast } from "@/components/providers";
import { Alert, Button, Field, Input, Segmented } from "@/components/ui";
import { useT } from "./i18n";

export type SetupMode = "link" | "password";

/** The choice: a setup link (the default) or a first password that must be changed. */
export function SetupModeField({ value, onChange }: { value: SetupMode; onChange: (m: SetupMode) => void }) {
  const t = useT();
  return (
    <Field label={t("setupLink.mode")} hint={value === "link" ? t("setupLink.modeLinkHint") : t("setupLink.modePasswordHint")}>
      <Segmented name="setup-mode" label={t("setupLink.mode")} value={value} onChange={onChange}
        options={[{ value: "link", label: t("setupLink.modeLink"), icon: "link" }, { value: "password", label: t("setupLink.modePassword"), icon: "key" }]} />
    </Field>
  );
}

/**
 * The setup link, shown once (the server keeps only its hash): copy it and
 * hand it over privately. Whoever has it gets the account.
 */
export function SetupLinkShown({ url, email, onDone }: { url: string; email: string; onDone: () => void }) {
  const t = useT();
  const toast = useToast();
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      toast(t("setupLink.copied"));
    } catch {
      toast(t("setupLink.copyFailed"), "error");
    }
  };
  return (
    <div className="stack">
      <p>{t.rich("setupLink.text", { b: s => <b>{s}</b>, email })}</p>
      <Alert tone="warn" icon="lock">{t("setupLink.warning")}</Alert>
      <Field label={t("setupLink.label")}>
        <Input className="mono" value={url} readOnly onFocus={e => e.currentTarget.select()} aria-label={t("setupLink.label")} />
      </Field>
      <div className="btn-row">
        <Button icon={copied ? "check" : "copy"} onClick={() => void copy()}>{copied ? t("setupLink.copiedShort") : t("setupLink.copy")}</Button>
        <Button variant="primary" onClick={onDone}>{t("setupLink.done")}</Button>
      </div>
    </div>
  );
}

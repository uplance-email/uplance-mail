// Suspending an account asks for the facts of the statement of reasons the
// account receives (internal/notices, DSA Art. 17): the reason and whether
// automated checks helped to detect it.

import { useState } from "react";
import { Button, Checkbox, Dialog, Field, Textarea } from "@/components/ui";
import { useT } from "./i18nNotices";
import { useT as useCommonT } from "./i18n";

export function SuspendDialog({ email, onClose, onSuspend }: {
  email: string;
  onClose: () => void;
  onSuspend: (reason: string, automatedDetection: boolean) => Promise<void>;
}) {
  const t = useT();
  const tc = useCommonT();
  const [reason, setReason] = useState("");
  const [automated, setAutomated] = useState(false);
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try { await onSuspend(reason.trim(), automated); } finally { setBusy(false); }
  };
  return (
    <Dialog open onClose={onClose} title={t("suspend.title", { email })}
      actions={<>
        <Button variant="ghost" onClick={onClose}>{tc("action.cancel")}</Button>
        <Button variant="danger" icon="lock" loading={busy} disabled={!reason.trim()} onClick={() => void go()}>{t("suspend.ok")}</Button>
      </>}>
      <div className="stack">
        <p className="muted">{t("suspend.text")}</p>
        <Field label={t("suspend.reason")} hint={t("suspend.reasonHint")}>
          <Textarea value={reason} rows={4} maxLength={1000} autoFocus onChange={e => setReason(e.target.value)} />
        </Field>
        <Checkbox label={t("suspend.automated")} checked={automated} onChange={e => setAutomated(e.target.checked)} />
      </div>
    </Dialog>
  );
}

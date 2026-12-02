import { useEffect, useState, type FormEvent } from "react";
import { errorMessage } from "@/api";
import { Alert, Button, Dialog, Field, Input } from "@/components/ui";
import { mailApi } from "./api";
import { useT } from "./i18n";
import type { Mailbox } from "./types";

/** Create or rename a folder. */
export function FolderDialog({ open, mailbox, onClose, onDone }: {
  open: boolean;
  mailbox?: Mailbox;
  onClose: () => void;
  onDone: (m: Mailbox) => void;
}) {
  const t = useT();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (open) {
      setName(mailbox?.name ?? "");
      setError(null);
    }
  }, [open, mailbox]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return setError(t("folderDialog.nameRequired"));
    setBusy(true);
    try {
      onDone(mailbox ? await mailApi.renameMailbox(mailbox.id, name.trim()) : await mailApi.createMailbox(name.trim()));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={onClose} title={mailbox ? t("folderDialog.rename") : t("folder.new")}>
      <form className="stack" onSubmit={submit}>
        <Field label={t("folderDialog.name")} hint={t("folderDialog.hint")}>
          <Input value={name} onChange={e => setName(e.target.value)} autoFocus maxLength={200} />
        </Field>
        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row">
          <Button onClick={onClose}>{t("action.cancel")}</Button>
          <Button type="submit" variant="primary" loading={busy}>{mailbox ? t("action.rename") : t("action.create")}</Button>
        </div>
      </form>
    </Dialog>
  );
}

// Telling an account about a takedown after a report (internal/notices
// takedown.go, POST /api/admin/notices/takedown): the statement of reasons
// (DSA Art. 17) with what was done, why, for how long and what to fix.

import { useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, Checkbox, Dialog, Field, Input, Select, Textarea } from "@/components/ui";
import { useT } from "./i18nNotices";
import { useT as useCommonT } from "./i18n";

const CATEGORIES = ["", "fraud_phishing", "malware_spam", "abuse", "ip_infringement", "privacy_personal", "hate_violence",
  "terrorism", "csam", "other"] as const;

export type TakedownResult = { id: number; number: string; kind: string };

export function TakedownDialog({ target: initial = "", ticketId, onClose, onSent }: {
  target?: string;
  ticketId?: number;
  onClose: () => void;
  onSent?: (r: TakedownResult, target: string, measure: string) => void;
}) {
  const t = useT();
  const tc = useCommonT();
  const toast = useToast();
  const [target, setTarget] = useState(initial);
  const [measure, setMeasure] = useState("");
  const [note, setNote] = useState("");
  const [category, setCategory] = useState<(typeof CATEGORIES)[number]>("");
  const [duration, setDuration] = useState<"until_lifted" | "permanent">("until_lifted");
  const [automated, setAutomated] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ready = !!target.trim() && !!measure.trim();

  const submit = async (e?: FormEvent) => {
    e?.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<TakedownResult>("/api/admin/notices/takedown",
        { target: target.trim(), measure: measure.trim(), note: note.trim(), category, duration, automated, ticketId });
      toast(t("takedown.sent", { number: r.number }));
      onSent?.(r, target.trim(), measure.trim());
      onClose();
    } catch (err) {
      const f = isApiError(err) ? err.fields.target : undefined;
      setError(f === "not_found" ? t("takedown.notFound") : f === "platform_domain" ? t("takedown.platform") : errorMessage(err));
    } finally { setBusy(false); }
  };

  return (
    <Dialog open onClose={() => { if (!busy) onClose(); }} title={t("takedown.title")}
      actions={<>
        <Button variant="ghost" disabled={busy} onClick={onClose}>{tc("action.cancel")}</Button>
        <Button variant="primary" icon="send" loading={busy} disabled={!ready} onClick={() => void submit()}>{t("takedown.send")}</Button>
      </>}>
      <form className="stack" onSubmit={e => void submit(e)}>
        <p className="muted">{t("takedown.text")}</p>
        <Field label={t("takedown.target")} hint={t("takedown.targetHint")}>
          <Input value={target} maxLength={300} autoFocus={!initial} onChange={e => setTarget(e.target.value)} />
        </Field>
        <Field label={t("takedown.measure")} hint={t("takedown.measureHint")}>
          <Textarea rows={3} maxLength={1000} autoFocus={!!initial} value={measure} onChange={e => setMeasure(e.target.value)} />
        </Field>
        <Field label={t("takedown.note")} hint={t("takedown.noteHint")}>
          <Textarea rows={3} maxLength={1000} value={note} onChange={e => setNote(e.target.value)} />
        </Field>
        <Field label={t("takedown.category")}>
          <Select value={category} onChange={e => setCategory(e.target.value as typeof category)}
            options={CATEGORIES.map(c => ({ value: c, label: t(c ? `takedown.cat.${c}` : "takedown.cat.none") }))} />
        </Field>
        <Field label={t("takedown.duration")}>
          <Select value={duration} onChange={e => setDuration(e.target.value as typeof duration)}
            options={(["until_lifted", "permanent"] as const).map(d => ({ value: d, label: t(`takedown.${d}`) }))} />
        </Field>
        <Checkbox label={t("takedown.automated")} checked={automated} onChange={e => setAutomated(e.target.checked)} />
        {error && <Alert tone="error">{error}</Alert>}
      </form>
    </Dialog>
  );
}

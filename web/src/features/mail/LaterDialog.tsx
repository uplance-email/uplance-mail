// "Später erinnern" and "Später senden": the presets as large buttons and a
// date-and-time field for anything else. The caller does the work in onPick
// (the dialog stays open, busy, until it settles).

import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { errorMessage } from "@/api";
import { Alert, Button, Dialog, Icon } from "@/components/ui";
import { useT } from "./i18n";
import { fromLocalInput, laterPresets, laterProblem, MAX_AHEAD_MS, MIN_AHEAD_MS, toLocalInput, type LaterKind } from "./later";

/** "27. Nov., 08:00" (today: just the time). */
export function useWhen(): (d: Date | string) => string {
  const t = useT();
  return (d: Date | string) => {
    const x = typeof d === "string" ? new Date(d) : d;
    if (x.toDateString() === new Date().toDateString()) return t.date(x, "time");
    return t("later.when", { day: t.date(x, "day"), time: t.date(x, "time") });
  };
}

export function LaterDialog({ open, kind, title, text, note, action, initial, onClose, onPick }: {
  open: boolean;
  kind: LaterKind;
  title: string;
  /** One line under the title. */
  text?: string;
  /** A line above the buttons (the privacy note of a scheduled send). */
  note?: ReactNode;
  /** The custom time's button label. */
  action: string;
  /** Preset the custom field (changing a scheduled time). */
  initial?: Date;
  onClose: () => void;
  onPick: (at: Date) => Promise<void>;
}) {
  const t = useT();
  const when = useWhen();
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Presets and bounds are taken when the dialog opens.
  const [now, setNow] = useState(() => new Date());
  const initialMs = initial?.getTime();
  useEffect(() => {
    if (!open) return;
    const n = new Date();
    setNow(n);
    setValue(toLocalInput(new Date(initialMs ?? n.getTime() + 3600_000)));
    setError(null);
    setBusy(null);
  }, [open, initialMs]);
  const presets = useMemo(() => laterPresets(kind, now), [kind, now]);

  const pick = async (id: string, at: Date) => {
    setError(null);
    setBusy(id);
    try {
      await onPick(at);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const at = fromLocalInput(value);
    const why = laterProblem(at);
    if (why) return setError(t(why === "past" ? "later.past" : why === "tooFar" ? "later.tooFar" : "later.invalid"));
    void pick("custom", at!);
  };

  return (
    <Dialog open={open} onClose={() => { if (!busy) onClose(); }} title={title} className="mc-later">
      {text && <p>{text}</p>}
      <ul className="mc-later-presets" role="list">
        {presets.map(p => (
          <li key={p.id}>
            <button type="button" className="mc-later-preset" disabled={busy !== null} onClick={() => void pick(p.id, p.at)}>
              <span>{t(`later.preset.${p.id}`)}</span>
              <time dateTime={p.at.toISOString()}>{busy === p.id ? "…" : when(p.at)}</time>
            </button>
          </li>
        ))}
      </ul>
      <form className="mc-later-custom" onSubmit={submit}>
        <label htmlFor="mc-later-at">{t("later.custom")}</label>
        <input
          id="mc-later-at"
          className="input"
          type="datetime-local"
          aria-label={t("later.customLabel")}
          value={value}
          min={toLocalInput(new Date(now.getTime() + MIN_AHEAD_MS))}
          max={toLocalInput(new Date(now.getTime() + MAX_AHEAD_MS))}
          onChange={e => setValue(e.target.value)}
        />
        {note && <p className="mc-later-note"><Icon name="alert" /><span>{note}</span></p>}
        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row">
          <Button onClick={onClose} disabled={busy !== null}>{t("action.cancel")}</Button>
          <Button type="submit" variant="primary" icon="clock" loading={busy === "custom"} disabled={busy !== null && busy !== "custom"}>{action}</Button>
        </div>
      </form>
    </Dialog>
  );
}

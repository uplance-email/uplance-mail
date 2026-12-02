import { useEffect, useRef, useState } from "react";
import { Button, Icon } from "@/components/ui";
import { useT } from "./i18n";

/** A message waiting out the undo-send window (POST /api/send answered 202). */
export type PendingSend = { outboxId: number; until: number; seconds: number };

/**
 * "Sending… Undo" with the seconds left, bottom centre. Ctrl+Z (Cmd+Z)
 * undoes too while it shows, unless the focus is in a text field (where
 * Ctrl+Z undoes typing). onDone: the window is over.
 */
export function UndoSendToast({ pending, onUndo, onDone }: { pending: PendingSend; onUndo: () => void; onDone: () => void }) {
  const t = useT();
  const [now, setNow] = useState(() => Date.now());
  const undoRef = useRef(onUndo);
  undoRef.current = onUndo;
  const doneRef = useRef(onDone);
  doneRef.current = onDone;

  useEffect(() => {
    const tick = setInterval(() => setNow(Date.now()), 200);
    const end = setTimeout(() => doneRef.current(), Math.max(0, pending.until - Date.now()));
    return () => { clearInterval(tick); clearTimeout(end); };
  }, [pending.until]);

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== "z") return;
      const el = e.target as HTMLElement | null;
      if (el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))) return;
      e.preventDefault();
      undoRef.current();
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  const left = Math.max(0, pending.until - now);
  const secs = Math.ceil(left / 1000);
  return (
    <div className="mc-undo" role="status" aria-live="polite">
      <Icon name="send" />
      <span>{t("undo.sending")}</span>
      <span className="mc-undo-time" aria-label={t("undo.left", { count: secs })}>{t("undo.seconds", { count: secs })}</span>
      <Button size="sm" variant="primary" onClick={onUndo} tooltip={t("undo.tip")}>{t("undo.undo")}</Button>
      <span className="mc-undo-bar" aria-hidden="true"><i style={{ transform: `scaleX(${left / (pending.seconds * 1000)})` }} /></span>
    </div>
  );
}

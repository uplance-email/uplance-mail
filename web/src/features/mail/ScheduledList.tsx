// /mail/scheduled: messages waiting for the time the user chose (POST
// /api/send with sendAt, or an encrypted one). Each can be moved to another
// time or taken back into Drafts to edit.

import { useState, type ReactNode } from "react";
import { errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, EmptyState, Icon, Spinner } from "@/components/ui";
import { mailApi } from "./api";
import { scheduledChanged, useScheduled } from "./hooks";
import { useT } from "./i18n";
import { LaterDialog, useWhen } from "./LaterDialog";
import type { Message, ScheduledItem } from "./types";

export function ScheduledList({ toolbar, onEdit }: {
  toolbar: ReactNode;
  /** A cancelled message, back in Drafts: open it in compose. */
  onEdit: (draft: Message) => void;
}) {
  const t = useT();
  const when = useWhen();
  const toast = useToast();
  const { items, error, reload } = useScheduled();
  const [moving, setMoving] = useState<ScheduledItem | null>(null);
  const [busy, setBusy] = useState<number | null>(null);

  const cancel = async (it: ScheduledItem) => {
    setBusy(it.id);
    try {
      const draft = await mailApi.cancelSend(it.id);
      scheduledChanged();
      if (draft) {
        toast(t("schedule.cancelled"));
        onEdit(draft);
      } else {
        toast(t("schedule.cancelledCopy"));
      }
    } catch (e) {
      toast.error(isApiError(e, "already_sent") ? t("error.already_sent") : errorMessage(e));
      void reload();
    } finally {
      setBusy(null);
    }
  };

  const move = async (at: Date) => {
    if (!moving) return;
    try {
      const it = await mailApi.reschedule(moving.id, at);
      setMoving(null);
      toast(t("schedule.changed", { when: when(it.sendAt) }));
      scheduledChanged();
    } catch (e) {
      throw new Error(isApiError(e, "already_sent") ? t("error.already_sent") : errorMessage(e), { cause: e });
    }
  };

  return (
    <>
      <div className="mc-bar">{toolbar}</div>
      <div className="mc-scroll">
        {error && <div className="mc-pad"><Alert tone="error">{error}</Alert></div>}
        {items === null && !error && <div className="mc-loading"><Spinner large /></div>}
        {items?.length === 0 && (
          <div className="mc-pad"><EmptyState icon="clock" title={t("schedule.folder")}>{t("schedule.empty")}</EmptyState></div>
        )}
        {items && items.length > 0 && (
          <ul className="mc-list" aria-label={t("schedule.folder")}>
            {items.map(it => (
              <li key={it.id} className="mc-item mc-sched">
                <span className="mc-item-main">
                  <span className="mc-item-top">
                    <span className="mc-from" title={it.to.join(", ")}>{t("schedule.toList", { names: it.to.join(", ") })}</span>
                  </span>
                  <span className="mc-subject" style={{ display: "block" }}>
                    {it.encrypted ? <span className="mc-sealed"><Icon name="lock" />{t("schedule.encrypted")}</span> : it.subject || t("msg.noSubject")}
                    {it.copyOnly && <> · {t("schedule.copy")}</>}
                  </span>
                  <span className="mc-snooze-chip" title={it.sending ? undefined : t("schedule.at", { when: when(it.sendAt) })}>
                    <Icon name="clock" />
                    <span>{it.sending ? t("schedule.sending") : t("schedule.at", { when: when(it.sendAt) })}</span>
                  </span>
                  {!it.sending && (
                    <span className="mc-sched-actions">
                      <Button size="sm" icon="clock" disabled={busy === it.id} onClick={() => setMoving(it)}>{t("schedule.change")}</Button>
                      <Button size="sm" variant="plain" icon={it.copyOnly ? "x" : "edit"} loading={busy === it.id} onClick={() => void cancel(it)}>
                        {it.copyOnly ? t("schedule.cancelCopy") : t("schedule.cancel")}
                      </Button>
                    </span>
                  )}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
      <LaterDialog
        open={moving !== null}
        kind="send"
        title={t("schedule.change")}
        action={t("schedule.action")}
        initial={moving ? new Date(moving.sendAt) : undefined}
        note={moving && !moving.encrypted ? t("schedule.plainNote") : undefined}
        onClose={() => setMoving(null)}
        onPick={move}
      />
    </>
  );
}

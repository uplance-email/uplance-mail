// Quiet prompts on the Calendar page and on /settings/booking: "N new
// bookings - add to calendar" (GET /api/booking/bookings?pending=1) and "N
// cancelled bookings are still in your calendar - remove" (?removable=1).
// "Not now" hides both for this tab's session.

import { useCallback, useEffect, useState } from "react";
import { api, isApiError, useUser } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button } from "@/components/ui";
import { addPendingToCalendar, dismissPending, pendingDismissed, removeCancelledFromCalendar } from "./bookings";
import { useT } from "./i18n";
import type { BookingDTO } from "./types";
import "./booking.css";

const list = (path: string) =>
  api.get<{ items: BookingDTO[] }>(path).then(r => (Array.isArray(r?.items) ? r.items.length : 0), () => 0);

/** refreshKey: bump to read the lists again; onChanged: after the calendar was changed. */
export function PendingBookings({ refreshKey = 0, onChanged }: { refreshKey?: number; onChanged?: () => void }) {
  const t = useT();
  const toast = useToast();
  const [adds, setAdds] = useState(0);
  const [removes, setRemoves] = useState(0);
  const { id: userId } = useUser();
  const [hidden, setHidden] = useState(() => pendingDismissed(userId));
  const [busy, setBusy] = useState<"add" | "remove" | null>(null);

  const load = useCallback(() => {
    if (pendingDismissed(userId)) return;
    void list("/api/booking/bookings?pending=1").then(setAdds);
    void list("/api/booking/bookings?removable=1").then(setRemoves);
  }, [userId]);
  useEffect(() => { load(); }, [load, refreshKey]);

  if (hidden || (adds === 0 && removes === 0)) return null;

  async function run(kind: "add" | "remove") {
    setBusy(kind);
    try {
      if (kind === "add") toast(t("b.addedToast", { count: await addPendingToCalendar() }));
      else toast(t("b.removedToast", { count: await removeCancelledFromCalendar() }));
      onChanged?.();
    } catch (e) {
      toast.error(isApiError(e, "no_calendar") ? t("b.noCalendar") : e);
    } finally {
      setBusy(null);
      load();
    }
  }

  const dismiss = <Button size="sm" variant="plain" onClick={() => { dismissPending(userId); setHidden(true); }}>{t("pending.dismiss")}</Button>;
  return (
    <>
      {adds > 0 && (
        <Alert tone="info" icon="calendar" className="bk-pending">
          <span className="bk-pending-in">
            <span>{t("pending.text", { count: adds })}</span>
            <span className="btn-row">
              <Button size="sm" variant="primary" icon="plus" loading={busy === "add"} disabled={!!busy} onClick={() => void run("add")}>{t("pending.add")}</Button>
              {dismiss}
            </span>
          </span>
        </Alert>
      )}
      {removes > 0 && (
        <Alert tone="info" icon="calendar" className="bk-pending">
          <span className="bk-pending-in">
            <span>{t("pending.removeText", { count: removes })}</span>
            <span className="btn-row">
              <Button size="sm" variant="primary" icon="trash" loading={busy === "remove"} disabled={!!busy} onClick={() => void run("remove")}>{t("pending.remove")}</Button>
              {adds === 0 && dismiss}
            </span>
          </span>
        </Alert>
      )}
    </>
  );
}

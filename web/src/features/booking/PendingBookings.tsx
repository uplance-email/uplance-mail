// "N new bookings - add to calendar": a quiet prompt on the Calendar page and
// on /settings/booking while bookings are not yet in the owner's calendar
// (GET /api/booking/bookings?pending=1). "Not now" hides it for this tab's
// session.

import { useCallback, useEffect, useState } from "react";
import { api, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button } from "@/components/ui";
import { addPendingToCalendar, dismissPending, pendingDismissed } from "./bookings";
import { useT } from "./i18n";
import type { BookingDTO } from "./types";
import "./booking.css";

/** refreshKey: bump to read the list again; onAdded: after bookings went into the calendar. */
export function PendingBookings({ refreshKey = 0, onAdded }: { refreshKey?: number; onAdded?: () => void }) {
  const t = useT();
  const toast = useToast();
  const [items, setItems] = useState<BookingDTO[]>([]);
  const [hidden, setHidden] = useState(pendingDismissed);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    if (pendingDismissed()) return;
    api.get<{ items: BookingDTO[] }>("/api/booking/bookings?pending=1")
      .then(r => setItems(Array.isArray(r?.items) ? r.items : []), () => setItems([]));
  }, []);
  useEffect(() => { load(); }, [load, refreshKey]);

  if (hidden || items.length === 0) return null;

  async function addAll() {
    setBusy(true);
    try {
      const n = await addPendingToCalendar();
      toast(t("b.addedToast", { count: n }));
      setItems([]);
      onAdded?.();
    } catch (e) {
      toast.error(isApiError(e, "no_calendar") ? t("b.noCalendar") : e);
      load();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Alert tone="info" icon="calendar" className="bk-pending">
      <span className="bk-pending-in">
        <span>{t("pending.text", { count: items.length })}</span>
        <span className="btn-row">
          <Button size="sm" variant="primary" icon="plus" loading={busy} onClick={() => void addAll()}>{t("pending.add")}</Button>
          <Button size="sm" variant="plain" onClick={() => { dismissPending(); setHidden(true); }}>{t("pending.dismiss")}</Button>
        </span>
      </span>
    </Alert>
  );
}

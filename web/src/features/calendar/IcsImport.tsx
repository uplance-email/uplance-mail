// Import an .ics file into one of the user's calendars (POST
// /api/calendar/import, or split, sealed and stored in the browser for a
// sealed calendar: backend.ts). Events whose UID is already in that
// calendar are updated; what could not be imported is listed with the reason.

import { useRef, useState, type ChangeEvent } from "react";
import { errorMessage } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, Dialog, Field, Select } from "@/components/ui";
import { useCalendarBackend } from "./backend";
import { calendarName, useT, type Key } from "./i18n";
import type { CalendarInfo, ImportResult } from "./types";

/** The server's limit (internal/dav/cal_io.go maxCalImportBytes). */
export const MAX_ICS_BYTES = 10 << 20;

const CODES = ["unreadable", "no_uid", "too_long_title", "too_long_location", "too_long_notes", "invalid_rrule", "invalid_time", "too_large",
  "unsupported_component", "invalid", "limit", "uid_conflict"];

export function ImportDialog({ calendars, calendarId, onClose, onDone }: {
  calendars: CalendarInfo[]; calendarId?: number; onClose: () => void; onDone: () => void;
}) {
  const t = useT();
  const toast = useToast();
  const backend = useCalendarBackend();
  const [target, setTarget] = useState(calendarId ?? calendars[0]?.id ?? 0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [res, setRes] = useState<{ file: string; r: ImportResult } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  async function onFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setErr(null);
    setRes(null);
    if (file.size > MAX_ICS_BYTES) { setErr(t("imp.tooBig")); return; }
    setBusy(true);
    try {
      const data = await file.text();
      const r = await backend.importIcs(target, data);
      setRes({ file: file.name, r });
      if (r.imported + r.updated > 0) { toast(t("imp.done")); onDone(); }
    } catch (e2) {
      setErr(errorMessage(e2));
    } finally {
      setBusy(false);
    }
  }

  const reason = (code: string, fallback: string) => (CODES.includes(code) ? t(`imp.err.${code}` as Key) : fallback);
  return (
    <Dialog open onClose={onClose} title={t("imp.title")} className="cal-dialog"
      actions={<>
        <Button onClick={onClose}>{res ? t("action.close") : t("action.cancel")}</Button>
        <Button variant="primary" icon="upload" loading={busy} onClick={() => fileRef.current?.click()} data-autofocus>
          {res ? t("imp.another") : t("imp.choose")}
        </Button>
      </>}>
      <form className="stack" tabIndex={-1} onSubmit={e => e.preventDefault()}>
        <p className="muted cal-hint">{t("imp.text")}</p>
        {calendars.length > 1 && (
          <Field label={t("imp.into")}>
            <Select value={String(target)} onChange={e => { setTarget(Number(e.target.value)); setRes(null); }} disabled={busy}
              options={calendars.map(c => ({ value: String(c.id), label: calendarName(c, t) }))} />
          </Field>
        )}
        <input ref={fileRef} type="file" accept=".ics,.ical,.ifb,.icalendar,text/calendar" hidden onChange={e => void onFile(e)} />
        {err && <Alert tone="error">{err}</Alert>}
        {res && (
          <div className="stack cal-imp" role="status">
            <Alert tone={res.r.skipped ? "warn" : "info"} icon={res.r.skipped ? "alert" : "circle-check"}>
              <b className="cal-imp-file">{res.file}</b>{" "}
              {t("imp.result", { imported: res.r.imported, updated: res.r.updated, skipped: res.r.skipped })}
            </Alert>
            {res.r.errors.length > 0 && (
              <div>
                <p className="muted cal-hint">{t("imp.errors")}</p>
                <ul className="cal-imp-errors">
                  {res.r.errors.map((x, i) => (
                    <li key={i}>
                      <b title={x.title || x.uid || undefined}>{x.title || x.uid || t("imp.wholeFile")}</b>
                      <span>{reason(x.code, x.reason)}</span>
                    </li>
                  ))}
                </ul>
                {res.r.moreErrors > 0 && <p className="muted cal-hint">{t("imp.moreErrors", { count: res.r.moreErrors })}</p>}
              </div>
            )}
          </div>
        )}
      </form>
    </Dialog>
  );
}

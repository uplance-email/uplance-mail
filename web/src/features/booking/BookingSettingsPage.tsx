// /settings/booking: the user's booking pages (create, edit, pause, delete,
// copy the link), the plan's page count, and the bookings made on them.
// Backend: internal/booking (/api/booking/*). What visitors typed is sealed
// to the user's key and opened here in the browser (bookings.ts).

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { api } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, EmptyState, Icon, Meter, Row, Rows, Section, Status } from "@/components/ui";
import { NeedMore } from "@/features/pricing/CustomPlan";
import { Loading, SettingsPage, copyText, useLoad } from "@/features/settings/common";
import { BookingsSection } from "./BookingsSection";
import { PageEditor } from "./PageEditor";
import { PendingBookings } from "./PendingBookings";
import { syncFreeBusy } from "./freebusy";
import { useT } from "./i18n";
import type { PageDTO, PageList } from "./types";
import "./booking.css";

export function BookingSettingsPage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, error, reload } = useLoad<PageList>("/api/booking/pages");
  const [editing, setEditing] = useState<PageDTO | "new" | null>(null);
  const [limitHit, setLimitHit] = useState(false);
  const [bookingsKey, setBookingsKey] = useState(0);
  const synced = useRef(false);
  const editorRef = useRef<HTMLDivElement>(null);

  // Opening this page sends the busy times of pages that use them.
  useEffect(() => {
    if (!data || synced.current) return;
    synced.current = true;
    // Then read the list again, so "not sent yet" turns into the time of this upload.
    if (data.items.some(p => p.freeBusy)) void syncFreeBusy(false, data.items).then(() => reload());
  }, [data, reload]);

  useEffect(() => {
    if (editing) editorRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [editing]);

  const atLimit = !!data && data.limit.max >= 0 && data.limit.used >= data.limit.max;
  const anyOver = !!data && data.items.some(p => p.overLimit);
  const origin = useMemo(() => {
    try { return data?.items[0] ? new URL(data.items[0].url).origin : window.location.origin; } catch { return window.location.origin; }
  }, [data]);

  const refreshAll = useCallback(() => { void reload(); setBookingsKey(k => k + 1); }, [reload]);

  function startNew() {
    if (atLimit) { setLimitHit(true); return; }
    setLimitHit(false);
    setEditing("new");
  }

  async function remove(p: PageDTO) {
    const body = p.upcoming > 0 ? `${t("pages.deleteBody")} ${t("pages.deleteUpcoming", { count: p.upcoming })}` : t("pages.deleteBody");
    if (!(await confirm({ title: t("pages.deleteTitle", { title: p.title }), body, ok: t("pages.delete"), danger: true }))) return;
    try {
      await api.delete(`/api/booking/pages/${p.id}`);
      if (editing !== "new" && editing?.id === p.id) setEditing(null);
      toast(t("pages.deleted"));
      setLimitHit(false);
      refreshAll();
    } catch (e) {
      toast.error(e);
    }
  }

  const limitLine = data && (
    <Alert tone="warn" icon="star">
      {t.rich("pages.limit", { count: data.limit.max, a: s => <Link to="/preise">{s}</Link> })}
    </Alert>
  );

  return (
    <SettingsPage title={t("title")} text={t("text")}
      actions={<Button variant="primary" icon="plus" onClick={startNew} disabled={!data}>{t("pages.new")}</Button>}>
      <PendingBookings refreshKey={bookingsKey} onChanged={() => setBookingsKey(k => k + 1)} />
      {data?.bouncePaused && <Alert tone="warn" icon="alert">{t("pages.bouncePaused")}</Alert>}

      {editing && (
        <div ref={editorRef} className="bk-editor-anchor">
          <PageEditor key={editing === "new" ? "new" : editing.id} page={editing === "new" ? null : editing} origin={origin}
            onClose={() => setEditing(null)}
            onLimit={() => { setEditing(null); setLimitHit(true); }}
            onSaved={(p, created) => {
              toast(created ? t("pages.created") : t("pages.saved"));
              setEditing(null);
              refreshAll();
              if (p.freeBusy) void syncFreeBusy(true).then(() => reload());
            }} />
        </div>
      )}

      <Section title={t("pages.title")} icon="calendar">
        {!data ? <Loading error={error} /> : (
          <div className="stack">
            <Meter label={t("pages.usage")} value={data.limit.used}
              max={data.limit.max > 0 ? data.limit.max : Math.max(data.limit.used, 1)}
              warnAt={data.limit.max > 0 ? 100 : 101} fullAt={data.limit.max > 0 ? 101 : 102}
              detail={data.limit.max < 0
                ? t("pages.usageUnlimited", { used: t.number(data.limit.used) })
                : t("pages.usageOf", { used: t.number(data.limit.used), max: t.number(data.limit.max) })} />
            {limitHit && limitLine}
            {limitHit && <NeedMore />}
            {anyOver && <Alert tone="warn">{t.rich("pages.overLimitText", { a: s => <Link to="/preise">{s}</Link> })}</Alert>}
            {data.items.length === 0 ? (
              <EmptyState icon="calendar" title={t("pages.empty")}
                actions={!editing ? <Button variant="primary" icon="plus" onClick={startNew}>{t("pages.new")}</Button> : undefined}>
                {t("pages.emptyText")}
              </EmptyState>
            ) : (
              <Rows className="bk-pages">
                {data.items.map(p => (
                  <Row key={p.id} icon="calendar" className={p.paused || p.overLimit ? "is-off" : undefined}
                    title={<span className="bk-page-title">{p.title}</span>}
                    sub={<>
                      <span className="bk-url">{p.url}</span>
                      <span className="bk-meta">
                        <span>{t("pages.minutes", { count: p.durationMin })}</span>
                        <span>{t("pages.upcoming", { count: p.upcoming })}</span>
                        {p.freeBusy && <span>{p.busyUpdatedAt ? t("pages.busySent", { date: t.date(p.busyUpdatedAt, "dateTime") }) : t("pages.busyNever")}</span>}
                      </span>
                    </>}
                    actions={<>
                      <span className="bk-badges">
                        {p.overLimit && <Status tone="danger">{t("pages.overLimit")}</Status>}
                        {p.paused && <Status tone="warn">{t("pages.paused")}</Status>}
                        {p.freeBusy && <Status tone="ok">{t("pages.freeBusy")}</Status>}
                      </span>
                      <Button square size="sm" icon="copy" aria-label={t("pages.copy")} tooltip={t("pages.copy")} onClick={() => void copyText(p.url, toast)} />
                      <a className="btn btn-ghost btn-sm btn-square" href={p.url} target="_blank" rel="noreferrer"
                        aria-label={t("pages.open")} data-tooltip={t("pages.open")}><Icon name="external" /></a>
                      <Button square size="sm" icon="edit" aria-label={t("pages.edit")} tooltip={t("pages.edit")}
                        onClick={() => { setLimitHit(false); setEditing(p); }} />
                      <Button square size="sm" icon="trash" aria-label={t("pages.delete")} tooltip={t("pages.delete")} onClick={() => void remove(p)} />
                    </>} />
                ))}
              </Rows>
            )}
          </div>
        )}
      </Section>

      {data && data.items.length > 0 && (
        <BookingsSection pages={data.items} refreshKey={bookingsKey} onChanged={refreshAll} />
      )}
    </SettingsPage>
  );
}

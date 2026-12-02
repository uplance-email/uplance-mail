// The bookings on /settings/booking: upcoming and past, cancelled ones
// marked; the visitors' details are opened here with the tab's keys.

import { useCallback, useEffect, useState } from "react";
import { api, isApiError } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, EmptyState, Row, Rows, Section, Segmented, Select, Status } from "@/components/ui";
import { getKeyring, onKeyringChange, requestUnlock } from "@/crypto/keys";
import { Loading } from "@/features/settings/common";
import { addToCalendar, openDetails, removeFromCalendar } from "./bookings";
import { useT } from "./i18n";
import { localZone } from "./time";
import type { BookingDTO, Details, PageDTO } from "./types";

type Opened = Details | "error";

export function BookingsSection({ pages, refreshKey, onChanged }: { pages: PageDTO[]; refreshKey: number; onChanged: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [items, setItems] = useState<BookingDTO[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<"upcoming" | "past">("upcoming");
  const [pageId, setPageId] = useState("");
  const [opened, setOpened] = useState<Map<number, Opened>>(new Map());
  const [keys, setKeys] = useState(() => !!getKeyring()?.keys.length);
  const [busyId, setBusyId] = useState<number | null>(null);

  const load = useCallback(() => {
    api.get<{ items: BookingDTO[] }>("/api/booking/bookings")
      .then(r => { setItems(Array.isArray(r?.items) ? r.items : []); setError(null); }, e => setError(t.error(e)));
  }, [t]);
  useEffect(() => { load(); }, [load, refreshKey]);
  useEffect(() => onKeyringChange(() => { setKeys(!!getKeyring()?.keys.length); setOpened(new Map()); }), []);

  // Opens the details one after another (never asks to unlock from here).
  useEffect(() => {
    if (!items || !keys) return;
    let gone = false;
    void (async () => {
      for (const b of items) {
        if (gone) return;
        if (opened.has(b.id)) continue;
        let d: Opened;
        try { d = await openDetails(b, false); } catch { d = "error"; }
        if (gone) return;
        setOpened(m => new Map(m).set(b.id, d));
      }
    })();
    return () => { gone = true; };
    // opened is read as a cache only; listing it would restart the loop on every result.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items, keys]);

  const now = Date.now();
  const shown = (items ?? [])
    .filter(b => !pageId || String(b.pageId) === pageId)
    .filter(b => (tab === "upcoming" ? Date.parse(b.end) > now : Date.parse(b.end) <= now));
  if (tab === "past") shown.reverse();
  const here = localZone();

  async function add(b: BookingDTO) {
    setBusyId(b.id);
    try {
      const n = await addToCalendar([b]);
      toast(t("b.addedToast", { count: n }));
      onChanged(); // also refreshes the pending prompt, which would add it again
    } catch (e) {
      toast.error(isApiError(e, "no_calendar") ? t("b.noCalendar") : e);
    } finally {
      setBusyId(null);
    }
  }

  async function cancel(b: BookingDTO) {
    const d = opened.get(b.id);
    const date = t.date(b.start, "long");
    const body = d && d !== "error" && d.name ? t("b.cancelBody", { name: d.name, date }) : t("b.cancelBodyNoName", { date });
    if (!(await confirm({ title: t("b.cancelTitle"), body, ok: t("b.cancel"), cancel: t("b.cancelKeep"), danger: true }))) return;
    setBusyId(b.id);
    try {
      await api.post(`/api/booking/bookings/${b.id}/cancel`);
      toast(t("b.cancelledToast"));
      // It was in the calendar: take it out again right away (else the prompt offers it).
      if (b.addedAt) await removeFromCalendar([{ ...b, status: "cancelled" }]).catch(e => console.debug("booking: removal from the calendar failed", e));
      onChanged();
    } catch (e) {
      toast.error(isApiError(e, "too_late") ? t("b.tooLate") : isApiError(e, "already_cancelled") ? t("b.alreadyCancelled") : e);
      load();
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Section title={t("b.title")} icon="users" text={t("b.text")}>
      <div className="stack">
        <div className="bk-filter">
          <Segmented name="bk-tab" value={tab} onChange={setTab} label={t("b.title")}
            options={[{ value: "upcoming", label: t("b.upcoming") }, { value: "past", label: t("b.past") }]} />
          {pages.length > 1 && (
            <Select value={pageId} aria-label={t("b.page")} onChange={e => setPageId(e.target.value)}
              options={[{ value: "", label: t("b.allPages") }, ...pages.map(p => ({ value: String(p.id), label: p.title }))]} />
          )}
        </div>
        {items && shown.length > 0 && tab === "upcoming" && <small className="hint">{t("b.confirmHint", { minutes: 30 })}</small>}
        {!keys && items && items.length > 0 && (
          <Alert icon="lock">
            <span className="bk-inline">
              <span>{t("b.locked")}</span>
              <Button size="sm" variant="primary" icon="key" onClick={() => void requestUnlock()}>{t("b.unlock")}</Button>
            </span>
          </Alert>
        )}
        {!items ? <Loading error={error} /> : shown.length === 0 ? (
          <EmptyState icon="calendar" title={tab === "upcoming" ? t("b.empty") : t("b.emptyPast")}>
            {tab === "upcoming" ? t("b.confirmHint", { minutes: 30 }) : undefined}
          </EmptyState>
        ) : (
          <Rows className="bk-bookings">
            {shown.map(b => {
              const d = opened.get(b.id);
              const name = d && d !== "error" ? d.name : "";
              const off = b.status === "cancelled";
              const future = Date.parse(b.end) > now;
              const zoneNote = b.timeZone && b.timeZone !== here
                ? ` · ${t.date(b.start, { hour: "2-digit", minute: "2-digit", timeZone: b.timeZone })} ${t("b.zone", { zone: b.timeZone.replace(/_/g, " ") })}` : "";
              return (
                <Row key={b.id} icon={off ? "x" : "calendar"} className={off ? "is-off" : undefined}
                  title={<span className="bk-when">{`${t.date(b.start, "long")} – ${t.date(b.end, "time")}`}</span>}
                  sub={<>
                    <span className="bk-who">
                      {d === "error" ? <span className="muted">{t("b.unreadable")}</span>
                        : d ? <><b>{name || "—"}</b>{d.email && <span className="bk-mail">{d.email}</span>}</>
                          : keys ? <span className="muted">…</span> : null}
                    </span>
                    {d && d !== "error" && d.note && <span className="bk-note">{d.note}</span>}
                    <span className="bk-meta"><span>{b.pageTitle}{zoneNote}</span></span>
                  </>}
                  actions={<>
                    <span className="bk-badges">
                      {off && <Status tone="danger">{b.cancelledBy === "visitor" ? t("b.cancelledVisitor") : b.cancelledBy === "owner" ? t("b.cancelledOwner") : t("b.cancelled")}</Status>}
                      {!off && b.addedAt && <Status tone="ok">{t("b.added")}</Status>}
                    </span>
                    {!off && future && !b.addedAt && (
                      <Button size="sm" icon="plus" loading={busyId === b.id} onClick={() => void add(b)}>{t("b.add")}</Button>
                    )}
                    {!off && future && (
                      <Button square size="sm" icon="x" aria-label={t("b.cancel")} tooltip={t("b.cancel")} disabled={busyId === b.id}
                        onClick={() => void cancel(b)} />
                    )}
                  </>} />
              );
            })}
          </Rows>
        )}
      </div>
    </Section>
  );
}

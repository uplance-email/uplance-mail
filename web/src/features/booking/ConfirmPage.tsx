// /book/confirm#<token>: the double opt-in. The visitor opens the link from
// the mail sent after booking; only the click on "Confirm appointment"
// books the held time (never on load: mail scanners open links). After
// that the link is used up (404). The token: hashToken.ts.

import { useEffect, useState } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { Alert, Button, EmptyState, Spinner } from "@/components/ui";
import { BookLayout } from "./BookPage";
import { useHashToken } from "./hashToken";
import { useT } from "./i18n";
import { localZone } from "./time";
import type { ConfirmInfo } from "./types";
import "./booking.css";

type State = "loading" | "ready" | "missing" | "notFound";

export function ConfirmPage() {
  const t = useT();
  const token = useHashToken();
  const [info, setInfo] = useState<ConfirmInfo | null>(null);
  const [state, setState] = useState<State>(token ? "loading" : "missing");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) return;
    let gone = false;
    api.post<ConfirmInfo>("/api/public/booking/confirm/info", { token })
      .then(r => { if (!gone) { setInfo(r); setState("ready"); } }, e => {
        if (gone) return;
        if (isApiError(e) && (e.status === 404 || e.status === 410)) setState("notFound");
        else { setError(errorMessage(e)); setState("ready"); }
      });
    return () => { gone = true; };
  }, [token]);

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      setInfo(await api.post<ConfirmInfo>("/api/public/booking/confirm", { token }));
    } catch (e) {
      if (isApiError(e, "expired") || (isApiError(e) && e.status === 410)) setInfo(i => (i ? { ...i, status: "expired" } : i));
      else if (isApiError(e, "slot_taken")) setError(t("confirm.slotTaken"));
      else if (isApiError(e, "closed")) setError(t("confirm.closed"));
      else if (isApiError(e, "page_busy")) setError(t("pub.err.pageBusy"));
      else if (isApiError(e) && e.status === 429) setError(t("pub.err.rateLimited"));
      else if (isApiError(e) && e.status === 404) setState("notFound");
      else setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  const zone = localZone();
  const when = info && (
    <dl className="bk-facts">
      <div>
        <dt>{info.title}</dt>
        <dd>
          {t.date(info.start, { weekday: "long", day: "numeric", month: "long", year: "numeric" })}
          <br />
          {`${t.date(info.start, "time")} – ${t.date(info.end, "time")} (${zone.replace(/_/g, " ")})`}
        </dd>
      </div>
      {info.status === "confirmed" && info.location && (
        <div>
          <dt>{t("pub.done.location")}</dt>
          <dd className="bk-loc">{info.location}</dd>
        </div>
      )}
    </dl>
  );

  return (
    <BookLayout title={t("confirm.title")}>
      <header className="bk-head"><h1>{info?.status === "confirmed" ? t("confirm.done") : t("confirm.title")}</h1></header>
      {state === "missing" ? <EmptyState icon="link" title={t("confirm.missing")} />
        : state === "notFound" ? <EmptyState icon="link" title={t("confirm.notFound")} />
          : state === "loading" ? <div className="bk-loading" role="status"><Spinner /><span className="sr-only">{t("confirm.loading")}</span></div>
            : (
              <div className="stack">
                {when}
                {info?.status === "confirmed" ? <Alert tone="info" icon="circle-check">{info.mailed ? t("confirm.mailed") : t("confirm.notMailed")}</Alert>
                  : info?.status === "expired" ? <Alert tone="warn">{t("confirm.expired")}</Alert>
                    : info?.status === "cancelled" ? <Alert>{t("confirm.cancelled")}</Alert>
                      : info?.status === "held" && (
                        <>
                          <p className="bk-desc">{t("confirm.text")}</p>
                          <div className="btn-row">
                            <Button variant="primary" icon="check" loading={busy} onClick={() => void confirm()}>{t("confirm.button")}</Button>
                          </div>
                        </>
                      )}
                {error && <Alert tone="error">{error}</Alert>}
              </div>
            )}
    </BookLayout>
  );
}

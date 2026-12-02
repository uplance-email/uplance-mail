// /book/cancel#<token>: a visitor cancels their appointment with the link
// from the confirmation mail (the token: hashToken.ts).

import { useEffect, useState } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { Alert, Button, EmptyState, Spinner } from "@/components/ui";
import { BookLayout } from "./BookPage";
import { useHashToken } from "./hashToken";
import { useT } from "./i18n";
import { localZone } from "./time";
import type { ConfirmInfo } from "./types";
import "./booking.css";

export function CancelPage() {
  const t = useT();
  const token = useHashToken();
  const [info, setInfo] = useState<ConfirmInfo | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "missing" | "notFound" | "done" | "tooLate">(token ? "loading" : "missing");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) return;
    let gone = false;
    api.post<ConfirmInfo>("/api/public/booking/cancel/info", { token })
      .then(r => { if (!gone) { setInfo(r); setState("ready"); } }, e => {
        if (gone) return;
        if (isApiError(e) && e.status === 404) setState("notFound");
        else { setError(errorMessage(e)); setState("ready"); }
      });
    return () => { gone = true; };
  }, [token]);

  async function cancel() {
    setBusy(true);
    setError(null);
    try {
      setInfo(await api.post<ConfirmInfo>("/api/public/booking/cancel", { token }));
      setState("done");
    } catch (e) {
      if (isApiError(e, "too_late")) setState("tooLate");
      else if (isApiError(e) && e.status === 404) setState("notFound");
      else setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  const zone = localZone();
  return (
    <BookLayout title={t("cancel.title")}>
      <header className="bk-head"><h1>{t("cancel.title")}</h1></header>
      {state === "missing" ? <EmptyState icon="link" title={t("cancel.missing")} />
        : state === "notFound" ? <EmptyState icon="link" title={t("cancel.notFound")} />
          : state === "loading" ? <div className="bk-loading" role="status"><Spinner /><span className="sr-only">{t("cancel.loading")}</span></div>
            : (
              <div className="stack">
                {info && (
                  <dl className="bk-facts">
                    <div>
                      <dt>{info.title}</dt>
                      <dd>
                        {t.date(info.start, { weekday: "long", day: "numeric", month: "long", year: "numeric" })}
                        <br />
                        {`${t.date(info.start, "time")} – ${t.date(info.end, "time")} (${zone.replace(/_/g, " ")})`}
                      </dd>
                    </div>
                  </dl>
                )}
                {state === "done" ? <Alert tone="info" icon="circle-check">{t("cancel.done")}</Alert>
                  : state === "tooLate" ? <Alert tone="warn">{t("cancel.tooLate")}</Alert>
                    : info?.status === "cancelled" ? <Alert>{t("cancel.already")}</Alert>
                      : info && !info.cancellable ? <Alert tone="warn">{t("cancel.tooLate")}</Alert>
                        : info && (
                          <>
                            <p className="bk-desc">{t("cancel.text")}</p>
                            <div className="btn-row">
                              <Button variant="danger" icon="x" loading={busy} onClick={() => void cancel()}>{t("cancel.button")}</Button>
                            </div>
                          </>
                        )}
                {error && <Alert tone="error">{error}</Alert>}
              </div>
            )}
    </BookLayout>
  );
}

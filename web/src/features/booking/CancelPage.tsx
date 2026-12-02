// /book/cancel#<token>: a visitor cancels their appointment with the link
// from the confirmation mail. The token sits in the URL fragment, so it is
// never sent to the server as part of a URL (logs, referrers); it is read
// once and removed from the address bar, then sent in the request body.

import { useEffect, useState } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { Alert, Button, EmptyState, Spinner } from "@/components/ui";
import { BookLayout } from "./BookPage";
import { useT } from "./i18n";
import { localZone } from "./time";
import type { CancelInfo } from "./types";
import "./booking.css";

function readToken(): string {
  try { return decodeURIComponent(window.location.hash.replace(/^#/, "")).trim(); } catch { return ""; }
}

export function CancelPage() {
  const t = useT();
  const [token] = useState(readToken);
  const [info, setInfo] = useState<CancelInfo | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "missing" | "notFound" | "done" | "tooLate">(token ? "loading" : "missing");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // The token leaves the address bar (history, bookmarks, screen sharing).
  useEffect(() => {
    if (window.location.hash) window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
  }, []);

  useEffect(() => {
    if (!token) return;
    let gone = false;
    api.post<CancelInfo>("/api/public/booking/cancel/info", { token })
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
      setInfo(await api.post<CancelInfo>("/api/public/booking/cancel", { token }));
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

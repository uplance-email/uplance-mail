// /book/optout#<token>: the link in every booking mail to stop booking mail
// to that address (POST /api/public/booking/optout). Only on the click;
// mail scanners open links. The token: hashToken.ts.

import { useState } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { Alert, Button, EmptyState } from "@/components/ui";
import { BookLayout } from "./BookPage";
import { useHashToken } from "./hashToken";
import { useT } from "./i18n";
import "./booking.css";

export function OptoutPage() {
  const t = useT();
  const token = useHashToken();
  const [state, setState] = useState<"ready" | "done" | "notFound">("ready");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function optout() {
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/public/booking/optout", { token });
      setState("done");
    } catch (e) {
      if (isApiError(e) && e.status === 404) setState("notFound");
      else if (isApiError(e) && e.status === 429) setError(t("pub.err.rateLimited"));
      else setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <BookLayout title={t("optout.title")}>
      <header className="bk-head"><h1>{t("optout.title")}</h1></header>
      {!token ? <EmptyState icon="link" title={t("optout.missing")} />
        : state === "notFound" ? <EmptyState icon="link" title={t("optout.notFound")} />
          : state === "done" ? <Alert tone="info" icon="circle-check">{t("optout.done")}</Alert>
            : (
              <div className="stack">
                <p className="bk-desc">{t("optout.text")}</p>
                <div className="btn-row">
                  <Button variant="primary" icon="mail" loading={busy} onClick={() => void optout()}>{t("optout.button")}</Button>
                </div>
                {error && <Alert tone="error">{error}</Alert>}
              </div>
            )}
    </BookLayout>
  );
}

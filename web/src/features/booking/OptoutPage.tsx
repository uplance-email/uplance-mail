// /book/optout#<token>: the link in every booking mail to stop booking mail
// to that address (POST /api/public/booking/optout), and to allow it again
// with the same link (POST /api/public/booking/optin). Only on a click; mail
// scanners open links. The token: hashToken.ts.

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
  const [state, setState] = useState<"ready" | "out" | "in" | "notFound">("ready");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"out" | "in" | null>(null);

  async function send(kind: "out" | "in") {
    setBusy(kind);
    setError(null);
    try {
      await api.post(kind === "out" ? "/api/public/booking/optout" : "/api/public/booking/optin", { token });
      setState(kind);
    } catch (e) {
      if (isApiError(e) && e.status === 404) setState("notFound");
      else if (isApiError(e) && e.status === 429) setError(t("pub.err.rateLimited"));
      else setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  }

  const outButton = (primary: boolean) => (
    <Button variant={primary ? "primary" : undefined} icon="mail" loading={busy === "out"} disabled={!!busy} onClick={() => void send("out")}>
      {t("optout.button")}
    </Button>
  );
  const inButton = (primary: boolean) => (
    <Button variant={primary ? "primary" : undefined} icon="refresh" loading={busy === "in"} disabled={!!busy} onClick={() => void send("in")}>
      {t("optout.optin")}
    </Button>
  );

  return (
    <BookLayout title={t("optout.title")}>
      <header className="bk-head"><h1>{t("optout.title")}</h1></header>
      {!token ? <EmptyState icon="link" title={t("optout.missing")} />
        : state === "notFound" ? <EmptyState icon="link" title={t("optout.notFound")} />
          : (
            <div className="stack">
              {state === "out" ? <Alert tone="info" icon="circle-check">{t("optout.done")}</Alert>
                : state === "in" ? <Alert tone="info" icon="circle-check">{t("optout.optedIn")}</Alert>
                  : <p className="bk-desc">{t("optout.text")}</p>}
              <div className="btn-row">
                {state === "out" ? inButton(false) : state === "in" ? outButton(false) : <>{outButton(true)}{inButton(false)}</>}
              </div>
              {error && <Alert tone="error">{error}</Alert>}
            </div>
          )}
    </BookLayout>
  );
}

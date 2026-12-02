import { useState } from "react";
import { useSearchParams } from "react-router";
import { api, errorMessage } from "@/api";
import { AuthCard, AuthLayout } from "@/components/shell";
import { Alert, Button, ButtonLink } from "@/components/ui";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { BRAND } from "@/lib/brand";
import { t as tLive, useT } from "./i18n";

/**
 * The page behind confirmation links (recovery address, forwarding target).
 * It asks for a click instead of confirming on load, so link scanners in
 * mail clients cannot use the token up.
 */
export function VerifyPage() {
  const [params] = useSearchParams();
  const type = params.get("type") === "forward" ? "forward" : "recovery";
  const token = params.get("token") ?? "";
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<{ address: string; from?: string } | null>(null);
  const [error, setError] = useState<string | null>(() => (token ? null : tLive("verify.incomplete")));
  const t = useT();

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      const path = type === "forward" ? "/api/settings/forwarding/confirm" : "/api/auth/recover/confirm";
      setDone(await api.post<{ address: string; from?: string }>(path, { token }));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  const title = type === "forward" ? t("verify.forwardTitle") : t("verify.recoveryTitle");
  let card;
  if (done) {
    card = (
      <AuthCard title={t("verify.confirmed")} text={type === "forward"
        ? t.rich("verify.forwardDone", { from: <b>{done.from}</b>, address: <b>{done.address}</b> })
        : t.rich("verify.recoveryDone", { address: <b>{done.address}</b> })}>
        <ButtonLink to="/" variant="primary" block>{t("action.done")}</ButtonLink>
      </AuthCard>
    );
  } else {
    card = (
      <AuthCard title={title} text={type === "forward"
        ? t("verify.forwardText")
        : t("verify.recoveryText")}>
        <div className="stack">
          {error && <Alert tone="error">{error}</Alert>}
          <Button variant="primary" block loading={busy} disabled={!token} onClick={confirm}>
            {type === "forward" ? t("verify.acceptForward") : t("verify.confirmAddress")}
          </Button>
          {type === "forward" && <p className="muted">{t("verify.notExpecting")}</p>}
        </div>
      </AuthCard>
    );
  }

  return (
    <AuthLayout>
      <title>{`${title} · ${BRAND}`}</title>
      {card}
      <LegalLinks />
    </AuthLayout>
  );
}

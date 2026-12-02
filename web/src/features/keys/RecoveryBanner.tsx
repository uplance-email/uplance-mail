import { useState } from "react";
import { useLocation } from "react-router";
import { useSession } from "@/api";
import { Button, ButtonLink, ButtonRow } from "@/components/ui";
import { useT } from "./i18n";
import { useKeyStatus } from "./status";
import "./keys.css";

const LATER_KEY = "uplance.recoveryKeyLater";

function laterChosen(userId: number): boolean {
  try { return sessionStorage.getItem(LATER_KEY) === String(userId); } catch { return false; }
}

/**
 * A calm reminder at the bottom of every signed-in page while the account's
 * recovery key is not confirmed as saved, with the way to Settings,
 * Encryption. "Later" hides it for this browser session. It waits while the
 * account number reminder (the same place) is still showing. Rendered once
 * by AppPage.
 */
export function RecoveryBanner() {
  const s = useSession();
  const { status } = useKeyStatus();
  const { pathname } = useLocation();
  const userId = s.status === "authenticated" ? s.user.id : 0;
  const [hiddenFor, setHiddenFor] = useState(() => (laterChosen(userId) ? userId : 0));
  const hidden = userId !== 0 && hiddenFor === userId;
  const t = useT();

  if (s.status !== "authenticated" || !status || !status.enabled || status.recoveryConfirmed || hidden) return null;
  if (s.user.accountNumberConfirmed === false || pathname.startsWith("/settings/encryption")) return null;

  function later() {
    try { sessionStorage.setItem(LATER_KEY, String(userId)); } catch { /* private mode: hide just for now */ }
    setHiddenFor(userId);
  }

  return (
    <section className="acct-notice keys-notice" role="region" aria-label={t("banner.title")}>
      <h2>{t("banner.title")}</h2>
      <p>{t("banner.text")}</p>
      <ButtonRow>
        <Button onClick={later}>{t("banner.later")}</Button>
        <ButtonLink to="/settings/encryption" variant="primary" icon="lock">{t("banner.open")}</ButtonLink>
      </ButtonRow>
    </section>
  );
}

import { useEffect, useRef, useState } from "react";
import { api, useSession } from "@/api";
import { useToast } from "@/components/providers";
import { Button, ButtonRow } from "@/components/ui";
import { useT } from "@/i18n";
import { AccountNumberSecret } from "./AccountNumberSecret";

const LATER_KEY = "uplance.accountNumberLater";

/** A phone-width screen: the card starts collapsed there. */
function phone(): boolean {
  try { return window.matchMedia("(max-width: 600px)").matches; } catch { return false; }
}

// The value is the user id: a tab that shows several accounts in turn
// (api/account.ts) hides the reminder only for the account that said Later.
function laterChosen(userId: number | undefined): boolean {
  try { return userId !== undefined && sessionStorage.getItem(LATER_KEY) === String(userId); } catch { return false; }
}

/**
 * A calm reminder at the bottom of every signed-in page until the user says
 * they saved their account number. "Later" hides it for this browser session.
 * Rendered once by AppPage. It never covers the page: while it shows, its
 * height (--acct-notice-h on the root) becomes room at the bottom of the
 * frame (account-number.css), so the last rows and buttons stay reachable.
 * On a phone it starts as one slim row (title, Show, Later) so it does not
 * take a quarter of the screen; Show opens the full card.
 */
export function AccountNumberNotice() {
  const s = useSession();
  const toast = useToast();
  const [hidden, setHidden] = useState(() => laterChosen(s.user?.id));
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(() => !phone());
  const t = useT();
  const ref = useRef<HTMLElement>(null);
  const shown = s.status === "authenticated" && s.user.accountNumberConfirmed === false && !!s.user.accountNumber && !hidden;

  useEffect(() => {
    const el = ref.current;
    const root = document.documentElement;
    if (!shown || !el) return;
    const set = () => {
      // Hidden (display: none, e.g. behind a domain invitation): leave the room to the visible card.
      const h = Math.ceil(el.getBoundingClientRect().height);
      if (h > 0) root.style.setProperty("--acct-notice-h", `${h}px`);
    };
    set();
    const ro = typeof ResizeObserver === "function" ? new ResizeObserver(set) : null;
    ro?.observe(el);
    window.addEventListener("resize", set);
    return () => {
      ro?.disconnect();
      window.removeEventListener("resize", set);
      root.style.removeProperty("--acct-notice-h");
    };
  }, [shown]);

  if (s.status !== "authenticated" || s.user.accountNumberConfirmed !== false || !s.user.accountNumber || hidden) return null;

  async function confirm() {
    setBusy(true);
    try {
      await api.post("/api/account/account-number/confirm");
      await s.refresh();
    } catch (e) {
      toast.error(e);
      setBusy(false);
    }
  }

  function later() {
    try { if (s.user) sessionStorage.setItem(LATER_KEY, String(s.user.id)); } catch { /* private mode: hide just for now */ }
    setHidden(true);
  }

  return (
    <section ref={ref} className={open ? "acct-notice" : "acct-notice is-compact"} role="region" aria-label={t("acctNo.title")}>
      <h2>{t("acctNo.title")}</h2>
      {open ? (
        <>
          <AccountNumberSecret number={s.user.accountNumber} />
          <p>{t("acctNo.text")}</p>
          <ButtonRow>
            <Button onClick={later} disabled={busy}>{t("acctNo.later")}</Button>
            <Button variant="primary" loading={busy} onClick={() => void confirm()}>{t("acctNo.saved")}</Button>
          </ButtonRow>
        </>
      ) : (
        <ButtonRow>
          <Button variant="primary" size="sm" onClick={() => setOpen(true)}>{t("acctNo.show")}</Button>
          <Button size="sm" square icon="x" aria-label={t("acctNo.later")} tooltip={t("acctNo.later")} onClick={later} />
        </ButtonRow>
      )}
    </section>
  );
}

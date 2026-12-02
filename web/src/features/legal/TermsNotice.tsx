// The one-time notice that the terms of use and the privacy policy changed
// (internal/accounts/termsnotice.go). Informational, not a consent: the
// changes are not material. "Verstanden" records that the account saw the
// current version; if that fails it stays hidden for this browser session
// and comes back next time. Rendered once by AppPage, so only on signed-in
// pages (never on the public pages or a sign-in screen). It waits while
// another reminder card (account number, recovery key) is showing.

import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { api, useSession } from "@/api";
import { Button, ButtonRow } from "@/components/ui";
import { useLocale, useT } from "@/i18n";
import "@/features/auth/account-number.css";
import "./terms-notice.css";

type Notice = { current: string; show: boolean };

const HIDE_KEY = "uplance.termsNoticeHidden";

function hiddenFor(): string {
  try { return sessionStorage.getItem(HIDE_KEY) ?? ""; } catch { return ""; }
}

export function TermsNotice() {
  const s = useSession();
  const t = useT();
  const locale = useLocale();
  const userId = s.status === "authenticated" ? s.user.id : 0;
  const [notice, setNotice] = useState<Notice | null>(null);
  const [hidden, setHidden] = useState(hiddenFor);
  const [busy, setBusy] = useState(false);
  const ref = useRef<HTMLElement>(null);

  useEffect(() => {
    setNotice(null);
    if (!userId) return;
    let live = true;
    api.get<Notice>("/api/account/terms-notice").then(n => { if (live) setNotice(n); }, () => undefined);
    return () => { live = false; };
  }, [userId]);

  // Another reminder card in the same place (account number, recovery key):
  // this one waits until it is gone.
  const [otherReminder, setOtherReminder] = useState(false);
  useEffect(() => {
    const app = document.querySelector(".app");
    if (!app) return;
    const check = () => setOtherReminder(!!app.querySelector(":scope > .acct-notice:not(.terms-notice)"));
    check();
    const mo = new MutationObserver(check);
    mo.observe(app, { childList: true });
    return () => mo.disconnect();
  }, []);
  const shown = !!notice && notice.show && hidden !== `${userId}:${notice.current}` && !otherReminder;

  // Keep room at the bottom of the frame while it shows (account-number.css).
  useEffect(() => {
    const el = ref.current;
    const root = document.documentElement;
    if (!shown || !el) return;
    const set = () => root.style.setProperty("--acct-notice-h", `${Math.ceil(el.getBoundingClientRect().height)}px`);
    set();
    const ro = typeof ResizeObserver === "function" ? new ResizeObserver(set) : null;
    ro?.observe(el);
    return () => { ro?.disconnect(); root.style.removeProperty("--acct-notice-h"); };
  }, [shown]);

  if (!shown || !notice) return null;

  async function dismiss() {
    setBusy(true);
    try {
      setNotice(await api.post<Notice>("/api/account/terms-notice", { version: notice!.current }));
    } catch {
      // Not recorded: hide it for this session, ask again next time.
      const key = `${userId}:${notice!.current}`;
      try { sessionStorage.setItem(HIDE_KEY, key); } catch { /* private mode: hide just for now */ }
      setHidden(key);
    } finally {
      setBusy(false);
    }
  }

  const en = locale === "en";
  return (
    <section ref={ref} className="acct-notice terms-notice" role="region" aria-label={t("termsNotice.title")}>
      <h2>{t("termsNotice.title")}</h2>
      <p>{t("termsNotice.text")}</p>
      <p className="terms-notice-links">
        <Link to={en ? "/terms" : "/nutzungsbedingungen"}>{t("termsNotice.terms")}</Link>
        <Link to={en ? "/privacy" : "/datenschutz"}>{t("termsNotice.privacy")}</Link>
      </p>
      <ButtonRow>
        <Button variant="primary" loading={busy} onClick={() => void dismiss()}>{t("termsNotice.ok")}</Button>
      </ButtonRow>
    </section>
  );
}

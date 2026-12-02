import { useEffect, useState } from "react";
import { useLocation } from "react-router";
import { api, useServerEvents, useSession } from "@/api";
import { Button, ButtonLink, ButtonRow } from "@/components/ui";
import { useT } from "./i18n";
import type { NoticeList } from "./types";
import "./notices.css";

/**
 * A card at the bottom of every signed-in page while there are unread
 * notices (statements of reasons, held mail), with the way to /notices.
 * It steps aside while another reminder card shows (notices.css). "Later"
 * hides it until the next new notice. Rendered once by AppPage.
 */
export function NoticesBanner() {
  const s = useSession();
  const { pathname } = useLocation();
  const t = useT();
  const signedIn = s.status === "authenticated" && !s.user.passwordChangeRequired;
  const [unread, setUnread] = useState(0);
  const [later, setLater] = useState(false);

  const load = () => {
    if (!signedIn) return;
    void api.get<NoticeList>("/api/notices").then(l => setUnread(l.unread), () => undefined);
  };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(load, [signedIn, pathname === "/notices"]);
  useServerEvents(() => { setLater(false); load(); }, ["notices.added"]);

  if (!signedIn || unread === 0 || later || pathname === "/notices") return null;
  return (
    <section className="acct-notice notices-banner" role="region" aria-label={t("banner.title")}>
      <h2>{t("banner.title")}</h2>
      <p>{t("banner.text", { count: unread })}</p>
      <ButtonRow>
        <Button onClick={() => setLater(true)}>{t("banner.later")}</Button>
        <ButtonLink to="/notices" variant="primary" icon="alert-octagon">{t("banner.open")}</ButtonLink>
      </ButtonRow>
    </section>
  );
}

// A slim, dismissible card above the inbox that points to /settings/invite.
// Shown only while the referral program is available for the account (GET
// /api/referral) and not yet dismissed on this device (per account id).

import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { api, useUser } from "@/api";
import { Button } from "@/components/ui";
import type { Referral } from "@/features/settings/types";
import { useT } from "./i18nInvite";

const GIB = 1024 ** 3;
const key = (userId: number) => `uplance.inviteBanner.dismissed.${userId}`;

function wasDismissed(userId: number): boolean {
  try { return localStorage.getItem(key(userId)) === "1"; } catch { return false; }
}

export function InviteBanner() {
  const t = useT();
  const user = useUser();
  const navigate = useNavigate();
  const userId = user?.id;
  const [info, setInfo] = useState<Referral | null>(null);
  const [hidden, setHidden] = useState(() => (userId == null ? true : wasDismissed(userId)));

  useEffect(() => {
    if (userId == null) return;
    setHidden(wasDismissed(userId));
    setInfo(null);
    const ctl = new AbortController();
    api.get<Referral>("/api/referral", { signal: ctl.signal }).then(setInfo, () => undefined);
    return () => ctl.abort();
  }, [userId]);

  if (hidden || userId == null || !info?.available) return null;

  function dismiss() {
    try { localStorage.setItem(key(userId!), "1"); } catch { /* the card then returns next time */ }
    setHidden(true);
  }

  const days = info.qualifyDays > 0 ? info.qualifyDays : 14;
  return (
    <aside className="mc-invite" aria-label={t("banner.cta")}>
      <p>
        {t("banner.text", {
          host: info.publicHost || window.location.hostname,
          referrer: t.bytes(info.referrerBytes > 0 ? info.referrerBytes : GIB),
          referred: t.bytes(info.referredBytes > 0 ? info.referredBytes : GIB),
          cap: t.bytes(info.capBytes > 0 ? info.capBytes : 10 * GIB),
        })}
      </p>
      <div className="mc-invite-act">
        <Button size="sm" variant="primary" onClick={() => { dismiss(); navigate("/settings/invite"); }}>{t("banner.cta")}</Button>
        <small>{t("banner.small", { count: days })}</small>
      </div>
      <Button size="sm" square variant="plain" icon="x" className="mc-invite-x" aria-label={t("banner.dismiss")} onClick={dismiss} />
    </aside>
  );
}

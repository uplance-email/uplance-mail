import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { api, useServerEvents, useSession, type Page } from "@/api";
import { useToast } from "@/components/providers";
import { Button, ButtonRow } from "@/components/ui";
import { useT } from "./inviteI18n";
import type { MyDomainInvite } from "./types";
import "./invites.css";

/**
 * A card at the bottom of every signed-in page while someone invited this
 * account to administer a domain (internal/domains/invites.go): accept or
 * decline, one invitation at a time. "Later" hides it until the next
 * invitation or reload. It steps aside while another reminder card shows
 * (invites.css). Rendered once by AppPage.
 */
export function DomainInvitesBanner() {
  const s = useSession();
  const t = useT();
  const toast = useToast();
  const navigate = useNavigate();
  const signedIn = s.status === "authenticated" && !s.user.passwordChangeRequired;
  const [items, setItems] = useState<MyDomainInvite[]>([]);
  const [later, setLater] = useState(false);
  const [busy, setBusy] = useState<"accept" | "decline" | null>(null);

  const load = () => {
    if (!signedIn) return;
    void api.get<Page<MyDomainInvite>>("/api/domains/invites").then(p => setItems(p.items), () => undefined);
  };
  useEffect(load, [signedIn]);
  useServerEvents(() => { setLater(false); load(); }, ["domains.invite"]);

  const inv = items[0];
  const shown = signedIn && !!inv && !later;
  const ref = useRef<HTMLElement>(null);

  // Like AccountNumberNotice: the app keeps room for the card at the bottom
  // (--acct-notice-h). While another card has the place this one is hidden
  // (height 0) and leaves the variable to that card.
  useEffect(() => {
    const el = ref.current;
    const root = document.documentElement;
    if (!shown || !el) return;
    let mine = "";
    const set = () => {
      const h = Math.ceil(el.getBoundingClientRect().height);
      if (h <= 0) return;
      mine = `${h}px`;
      root.style.setProperty("--acct-notice-h", mine);
    };
    set();
    const ro = typeof ResizeObserver === "function" ? new ResizeObserver(set) : null;
    ro?.observe(el);
    window.addEventListener("resize", set);
    return () => {
      ro?.disconnect();
      window.removeEventListener("resize", set);
      if (mine && root.style.getPropertyValue("--acct-notice-h") === mine) root.style.removeProperty("--acct-notice-h");
    };
  }, [shown, inv?.id]);

  if (!shown) return null;

  const answer = async (action: "accept" | "decline") => {
    if (busy) return;
    setBusy(action);
    try {
      await api.post(`/api/domains/invites/${inv.id}/${action}`);
      setItems(list => list.filter(x => x.id !== inv.id));
      if (action === "accept") {
        toast(t("banner.accepted", { domain: inv.domainDisplayName }));
        navigate(`/domains/${inv.domainId}`);
      } else {
        toast(t("banner.declined"));
      }
    } catch (err) {
      toast.error(err);
      load();
    } finally {
      setBusy(null);
    }
  };

  const date = t.date(inv.expiresAt, "dateTime");
  return (
    <section ref={ref} className="acct-notice domain-invite-banner" role="region" aria-label={t("banner.title", { domain: inv.domainDisplayName })}>
      <h2>{t("banner.title", { domain: inv.domainDisplayName })}</h2>
      <p>
        {inv.invitedBy
          ? t("banner.text", { by: inv.invitedBy, domain: inv.domainDisplayName, date })
          : t("banner.textNoBy", { domain: inv.domainDisplayName, date })}
        {items.length > 1 && <> {t("banner.more", { count: items.length - 1 })}</>}
      </p>
      <ButtonRow>
        <Button onClick={() => setLater(true)}>{t("banner.later")}</Button>
        <Button onClick={() => void answer("decline")} loading={busy === "decline"} disabled={busy !== null}>{t("banner.decline")}</Button>
        <Button variant="primary" icon="user-check" onClick={() => void answer("accept")} loading={busy === "accept"} disabled={busy !== null}>{t("banner.accept")}</Button>
      </ButtonRow>
    </section>
  );
}

// Outside forwards kept at the upgrade without a confirmation (the Poste.io
// import, operators, possibly an attacker's leftover; internal/domains,
// forwardreview.go). Mail keeps flowing to them until someone with the
// "moderate" permission approves or removes each one (on the platform domains
// page for admins, on the outgoing spam page for moderators). Every decision
// is in the audit log; the dashboard counts what is left. Hidden once the
// list is empty.

import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router";
import { api, useCan } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, Row, Rows, Section } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { useT } from "./i18n";
import type { ForwardReview } from "./types";

export function ForwardReviewSection() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  // The domain pages are the admins' (a moderator sees the address only).
  const admin = useCan()("admin");
  const list = useLoad(signal => api.get<{ items: ForwardReview[]; total: number }>("/api/admin/forward-reviews", { signal }), []);
  const [busy, setBusy] = useState<string | null>(null);
  const { hash } = useLocation();
  const shown = !!list.data && list.data.total > 0;
  // Linked from the dashboard (#forward-reviews): the list loads after the page.
  useEffect(() => {
    if (shown && hash === "#forward-reviews") document.getElementById("forward-reviews")?.scrollIntoView({ block: "start" });
  }, [shown, hash]);

  const data = list.data;
  if (list.error) return <Alert tone="error">{list.error}</Alert>;
  if (!data || data.total === 0) return null;

  const key = (x: ForwardReview) => `${x.addressId} ${x.target}`;
  const decide = async (x: ForwardReview, action: "approve" | "remove") => {
    if (action === "remove" && !(await confirm({
      title: t("fwdReview.removeTitle", { target: x.target }),
      body: x.lastDestination ? t("fwdReview.removeLastBody", { address: x.address }) : t("fwdReview.removeBody", { address: x.address }),
      ok: t("fwdReview.remove"),
      danger: true,
    }))) return;
    setBusy(key(x) + action);
    try {
      await api.post(`/api/admin/forward-reviews/${action}`, { addressId: x.addressId, target: x.target });
      list.setData({ items: data.items.filter(y => key(y) !== key(x)), total: data.total - 1 });
      toast(action === "approve" ? t("fwdReview.approved") : t("fwdReview.removed"));
      if (data.items.length === 1 && data.total > 1) void list.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div id="forward-reviews">
      <Section title={t("fwdReview.title")} icon="forward" text={t("fwdReview.text", { count: data.total })}>
        <Rows className="fr-rows">
          {data.items.map(x => (
            <Row key={key(x)} className="row-stack row-wrap fr-row" icon="forward"
              title={x.target}
              sub={<>{t.rich("fwdReview.from", { address: admin ? <Link to={`/domains/${x.domainId}`}>{x.address}</Link> : x.address })}{x.lastDestination && ` · ${t("fwdReview.only")}`}</>}
              actions={<>
                <Button icon="check" loading={busy === key(x) + "approve"} disabled={busy !== null} onClick={() => void decide(x, "approve")}>{t("fwdReview.approve")}</Button>
                <Button icon="trash" variant="danger" loading={busy === key(x) + "remove"} disabled={busy !== null} onClick={() => void decide(x, "remove")}>{t("fwdReview.remove")}</Button>
              </>}
            />
          ))}
        </Rows>
      </Section>
    </div>
  );
}

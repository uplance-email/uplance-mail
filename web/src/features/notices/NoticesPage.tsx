// /notices: decisions about the account with their statements of reasons
// (internal/notices), the user's held messages with the choice to allow a
// review or withdraw them (internal/outbound/heldconsent.go), and an appeal
// as a support request.

import { useEffect, useState } from "react";
import { api, useServerEvents } from "@/api";
import { AppPage } from "@/app/AppPage";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Chip, Dialog, EmptyState, Field, Panel, PanelHead, Spinner, Textarea, type IconAlias, type IconName } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { useT } from "./i18n";
import type { MyHeld, Notice, NoticeList } from "./types";
import "./notices.css";

const LIVE = ["notices.added"];

export function NoticesPage() {
  const t = useT();
  const list = useLoad(signal => api.get<NoticeList>("/api/notices", { signal }), []);
  const held = useLoad(signal => api.get<{ items: MyHeld[] }>("/api/outbound/held", { signal }), []);
  const [appeal, setAppeal] = useState<Notice | null>(null);
  useServerEvents(() => { void list.reload(); void held.reload(); }, LIVE);

  // Seen here: the banner goes.
  const unread = list.data?.unread ?? 0;
  useEffect(() => {
    if (unread > 0) void api.post("/api/notices/read-all").catch(() => undefined);
  }, [unread]);

  return (
    <AppPage title={t("title")}>
      <div className="stack notices">
        <p className="muted">{t("text")}</p>
        {held.data && held.data.items.length > 0 && <HeldSection items={held.data.items} onChanged={() => { void held.reload(); }} />}
        {list.error && <Alert tone="error">{list.error}</Alert>}
        {!list.data ? !list.error && <Spinner /> : list.data.items.length === 0 ? (
          <EmptyState icon="circle-check" title={t("empty")}>{t("emptyText")}</EmptyState>
        ) : list.data.items.map(n => (
          <Panel key={n.id}>
            <PanelHead title={n.title} icon={noticeIcon(n.kind)}
              aside={<span className="faint">{t.date(n.createdAt, { dateStyle: "medium", timeStyle: "short" })}</span>} />
            {!n.read && <Chip tone="pending">{t("unread")}</Chip>}
            <div className="notice-body">{n.body}</div>
            {/* Information (a plan running out, a domain on a blocklist, bounces ...) has nothing to appeal. */}
            {(n.appealable ?? !INFO_KINDS.has(n.kind)) && (
              <ButtonRow>
                <Button icon="message" onClick={() => setAppeal(n)}>{t("appeal")}</Button>
              </ButtonRow>
            )}
          </Panel>
        ))}
        {appeal && <AppealDialog notice={appeal} onClose={() => setAppeal(null)} />}
      </div>
    </AppPage>
  );
}

function HeldSection({ items, onChanged }: { items: MyHeld[]; onChanged: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [busy, setBusy] = useState(0);
  const words: Record<string, string> = {
    blocklist: t("reason.blocklist"), phishing: t("reason.phishing"), impersonation: t("reason.impersonation"), bulk: t("reason.bulk"),
    attachment: t("reason.attachment"), malware: t("reason.malware"), scan_error: t("reason.scan_error"),
  };
  const reasons = (rs: string[]) => rs.map(r => words[r] ?? r).join(", ");

  const allow = async (h: MyHeld) => {
    if (!(await confirm({ title: t("held.allowTitle"), body: t("held.allowBody"), ok: t("held.allow"), danger: false }))) return;
    setBusy(h.queueId);
    try {
      await api.post(`/api/outbound/held/${h.queueId}/consent`);
      toast(t("held.allowed"));
      onChanged();
    } catch (e) { toast.error(e); } finally { setBusy(0); }
  };
  const withdraw = async (h: MyHeld) => {
    if (!(await confirm({ title: t("held.withdrawTitle"), body: t("held.withdrawBody"), ok: t("held.withdraw") }))) return;
    setBusy(h.queueId);
    try {
      const r = await api.post<{ draftSaved: boolean }>(`/api/outbound/held/${h.queueId}/withdraw`);
      toast(r.draftSaved ? t("held.withdrawn") : t("held.withdrawnNoDraft"));
      onChanged();
    } catch (e) { toast.error(e); } finally { setBusy(0); }
  };

  return (
    <Panel>
      <PanelHead title={t("held.title")} icon="clock" />
      <p className="faint">{t("held.text")}</p>
      <ul className="notices-held">
        {items.map(h => (
          <li key={h.queueId}>
            <b>{h.subject || t("held.noSubject")}</b>
            <span className="faint">{t.date(h.createdAt, { dateStyle: "medium", timeStyle: "short" })} · {t("held.to", { list: h.rcpts.join(", ") })}</span>
            {h.reasons.length > 0 && <span className="faint">{t("held.reasons", { list: reasons(h.reasons) })}</span>}
            {h.consent === "granted" ? <span>{t("held.granted")}</span> : (
              <>
                {h.consentUntil && <span>{t("held.until", { date: t.date(h.consentUntil, { dateStyle: "medium", timeStyle: "short" }) })}</span>}
                <ButtonRow>
                  <Button variant="primary" icon="eye" loading={busy === h.queueId} onClick={() => void allow(h)}>{t("held.allow")}</Button>
                  <Button icon="x" disabled={busy === h.queueId} onClick={() => void withdraw(h)}>{t("held.withdraw")}</Button>
                </ButtonRow>
              </>
            )}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

/** An appeal is a support request that names the notice (support desk, category account). */
function AppealDialog({ notice, onClose }: { notice: Notice; onClose: () => void }) {
  const t = useT();
  const toast = useToast();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const send = async () => {
    setBusy(true);
    try {
      await api.post("/api/support/tickets", {
        subject: t("appeal.subject", { number: notice.number, title: notice.title }).slice(0, 200),
        message: text.trim(),
        category: "account",
      });
      toast(t("appeal.sent"));
      onClose();
    } catch (e) { toast.error(e); setBusy(false); }
  };
  return (
    <Dialog open onClose={onClose} title={t("appeal.title", { number: notice.number })}
      actions={<>
        <Button variant="ghost" onClick={onClose}>{t("banner.later")}</Button>
        <Button variant="primary" icon="send" loading={busy} disabled={!text.trim()} onClick={() => void send()}>{t("appeal.send")}</Button>
      </>}>
      <div className="stack">
        <p className="muted">{t("appeal.text")}</p>
        <Field label={t("appeal.message")}>
          <Textarea value={text} rows={6} maxLength={5000} autoFocus onChange={e => setText(e.target.value)} />
        </Field>
      </div>
    </Dialog>
  );
}

/** Kinds that state no decision of ours (internal/notices Informational), for servers that do not send appealable yet. */
const INFO_KINDS = new Set<string>(["held", "plan_ending", "domain_blocklisted", "bounce_flagged", "restored", "dkim_rotation_due",
  "domain_released", "contacts_over_limit"]);

function noticeIcon(kind: string): IconName | IconAlias {
  switch (kind) {
    case "held": case "plan_ending": return "clock";
    case "restored": return "circle-check";
    case "dkim_rotation_due": return "key";
    case "domain_released": return "globe";
    case "contacts_over_limit": return "users";
    case "forward_removed": return "forward";
    case "domain_blocklisted": case "bounce_flagged": return "alert-triangle";
  }
  return "alert-octagon";
}

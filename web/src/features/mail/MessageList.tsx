import { useEffect, useRef, type KeyboardEvent, type MouseEvent, type ReactNode } from "react";
import { Alert, Button, Checkbox, EmptyState, Icon, Spinner } from "@/components/ui";
import { LockedSubject } from "@/features/keys/Locked";
import type { MessageList as ListState } from "./hooks";
import { useT, type Key } from "./i18n";
import { failReason, sealedState, useSealed } from "./sealed";
import type { ListItem, Mailbox, Message } from "./types";
import { useWhen } from "./LaterDialog";
import { stripBidiOverrides } from "./linklabel";
import { listParty, mailboxLabel, mailboxKey, shortDate, threadParty } from "./util";

export type BulkAction = "archive" | "delete" | "spam" | "notspam" | "read" | "unread" | "star" | "unstar" | "snooze" | "unsnooze";

/** Where messages can be snoozed from: not Drafts, Sent, Junk or Trash. */
export const canSnooze = (role: string) => !["drafts", "sent", "junk", "trash", "search"].includes(role);

/** The middle pane: a toolbar (or the bulk bar while messages are selected) and the rows. */
export function MessageList({
  list, title, role, openId, selected, onSelect, onOpen, onStar, onBulk, onMove, mailboxes, toolbar, empty, banner,
}: {
  list: ListState;
  title: ReactNode;
  /** Special use of the mailbox shown, "" for a folder, "search" for results. */
  role: string;
  openId: number | null;
  selected: Set<number>;
  onSelect: (ids: Set<number>) => void;
  onOpen: (m: ListItem) => void;
  onStar: (m: ListItem) => void;
  onBulk: (action: BulkAction, ids: number[]) => void;
  onMove: (ids: number[], mailbox: string) => void;
  mailboxes: Mailbox[];
  /** Search field and mailbox buttons in the toolbar. */
  toolbar: ReactNode;
  empty: ReactNode;
  /** A line above the rows (search: the local and body search of sealed mail). */
  banner?: ReactNode;
}) {
  const t = useT();
  const sentinel = useRef<HTMLDivElement>(null);
  const { loading, error, hasMore, loadMore } = list;
  // Sealed rows get their subject and preview decrypted here, progressively.
  const items = useSealed(list.items);

  useEffect(() => {
    const el = sentinel.current;
    if (!el || !hasMore) return;
    const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) void loadMore(); }, { rootMargin: "300px" });
    io.observe(el);
    return () => io.disconnect();
  }, [hasMore, loadMore, items]);

  // Keep the open message in view (j/k).
  useEffect(() => {
    if (openId === null) return;
    document.getElementById(`mc-msg-${openId}`)?.scrollIntoView({ block: "nearest" });
  }, [openId]);

  const ids = items?.map(m => m.id) ?? [];
  const sel = ids.filter(id => selected.has(id));
  const all = sel.length > 0 && sel.length === ids.length;

  const toggle = (id: number) => {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    onSelect(next);
  };

  const click = (e: MouseEvent, m: ListItem) => {
    if (e.ctrlKey || e.metaKey) {
      e.preventDefault();
      toggle(m.id);
      return;
    }
    onOpen(m);
  };
  const key = (e: KeyboardEvent, m: ListItem) => {
    if (e.key === "Enter") onOpen(m);
    else if (e.key === " ") { e.preventDefault(); toggle(m.id); }
  };

  const selMsgs = items?.filter(m => selected.has(m.id)) ?? [];
  const anyUnread = selMsgs.some(m => !m.seen);
  const anyUnstarred = selMsgs.some(m => !m.flagged);
  const inJunk = role === "junk";

  return (
    <>
      <div className="mc-bar">
        {sel.length > 0 ? (
          <>
            <label className="mc-check"><Checkbox aria-label={all ? t("list.selectNone") : t("list.selectAll")} checked={all} onChange={() => onSelect(all ? new Set() : new Set(ids))} /></label>
            <span className="mc-grow" style={{ fontSize: 13 }}>{t("list.selected", { count: sel.length })}</span>
            {role !== "archive" && <Button size="sm" square variant="plain" icon="archive" aria-label={t("msg.archive")} tooltip={t("msg.archive")} tooltipSide="bottom" onClick={() => onBulk("archive", sel)} />}
            <Button size="sm" square variant="plain" icon="trash" aria-label={t("action.delete")} tooltip={t("action.delete")} tooltipSide="bottom" onClick={() => onBulk("delete", sel)} />
            <Button size="sm" square variant="plain" icon={inJunk ? "inbox" : "spam"} aria-label={inJunk ? t("msg.notSpam") : t("msg.spam")} tooltip={inJunk ? t("msg.notSpam") : t("msg.spam")} tooltipSide="bottom"
              onClick={() => onBulk(inJunk ? "notspam" : "spam", sel)} />
            <Button size="sm" square variant="plain" icon={anyUnread ? "mail-open" : "mail"} aria-label={anyUnread ? t("msg.markRead") : t("msg.markUnread")} tooltip={anyUnread ? t("msg.markRead") : t("msg.markUnread")} tooltipSide="bottom"
              onClick={() => onBulk(anyUnread ? "read" : "unread", sel)} />
            <Button size="sm" square variant="plain" icon="star" aria-label={anyUnstarred ? t("msg.star") : t("msg.unstar")} tooltip={anyUnstarred ? t("msg.star") : t("msg.unstar")} tooltipSide="bottom"
              onClick={() => onBulk(anyUnstarred ? "star" : "unstar", sel)} />
            {canSnooze(role) && <Button size="sm" square variant="plain" icon="clock" aria-label={t("snooze.button")} tooltip={t("snooze.button")} tooltipSide="bottom" onClick={() => onBulk("snooze", sel)} />}
            {role === "snoozed" && <Button size="sm" square variant="plain" icon="inbox" aria-label={t("snooze.cancel")} tooltip={t("snooze.cancel")} tooltipSide="bottom" onClick={() => onBulk("unsnooze", sel)} />}
            <MoveSelect mailboxes={mailboxes} onMove={mb => onMove(sel, mb)} />
          </>
        ) : (
          toolbar
        )}
      </div>
      <div className="mc-scroll" aria-busy={loading || undefined}>
        {banner}
        {error && <div className="mc-pad"><Alert tone="error">{error}</Alert></div>}
        {items === null && !error && <div className="mc-loading"><Spinner large /></div>}
        {items?.length === 0 && <div className="mc-pad">{empty}</div>}
        {items && items.length > 0 && (
          <ul className="mc-list" aria-label={typeof title === "string" ? title : t("list.messages")}>
            {items.map(m => {
              const party = m.count !== undefined ? threadParty(m, role) : listParty(m, role === "search" ? "" : role);
              const draft = m.draft && role !== "drafts";
              return (
              <li
                key={m.id}
                id={`mc-msg-${m.id}`}
                className={"mc-item" + (m.seen ? "" : " is-unread") + (m.id === openId ? " is-open" : "") + (selected.has(m.id) ? " is-selected" : "")}
                tabIndex={0}
                aria-current={m.id === openId ? "true" : undefined}
                onClick={e => click(e, m)}
                onKeyDown={e => key(e, m)}
              >
                <span className="mc-item-lead" onClick={e => e.stopPropagation()}>
                  <label className="mc-check"><Checkbox aria-label={t("list.select")} checked={selected.has(m.id)} onChange={() => toggle(m.id)} /></label>
                  <button type="button" className={"mc-star" + (m.flagged ? " is-on" : "")} aria-label={m.flagged ? t("msg.unstar") : t("msg.star")} aria-pressed={m.flagged} onClick={() => onStar(m)}>
                    <Icon name="star" />
                  </button>
                </span>
                <span className="mc-item-main">
                  <span className="mc-item-top">
                    <span className="mc-from" title={draft ? `${t("list.draft")} · ${party}` : party}>
                      {draft ? <><span style={{ color: "var(--danger-text)" }}>{t("list.draft")}</span> · </> : null}
                      {party}
                    </span>
                    {(m.count ?? 0) > 1 && <span className="mc-count" aria-label={t("list.messageCount", { count: m.count ?? 0 })}>{m.count}</span>}
                  </span>
                  <span className="mc-subject" dir="auto" style={{ display: "block" }}><Subject m={m} /></span>
                  <span className="mc-preview" dir="auto" style={{ display: "block" }}>{sealedState(m) === "plain" ? stripBidiOverrides(m.preview) || " " : " "}</span>
                  {m.snoozedUntil && <SnoozeChip at={m.snoozedUntil} />}
                </span>
                <span className="mc-item-side">
                  <time className="mc-time" dateTime={m.date}>{shortDate(m.date)}</time>
                  <span className="mc-icons">
                    {m.answered && <span title={t("list.answered")}><Icon name="reply" /></span>}
                    {m.hasAttachments && <span title={t("list.hasAttachments")}><Icon name="paperclip" /></span>}
                  </span>
                  <span className="mc-sr">{m.seen ? "" : (m.unread ?? 0) > 1 ? t("list.unreadCount", { count: m.unread ?? 0 }) : t("list.unread")}{m.flagged ? t("list.starred") : ""}</span>
                </span>
              </li>
              );
            })}
          </ul>
        )}
        {hasMore && <div ref={sentinel} className="mc-more">{loading ? <Spinner /> : <Button size="sm" onClick={() => void loadMore()}>{t("action.loadMore")}</Button>}</div>}
      </div>
    </>
  );
}

/** A row's subject: decrypted, decrypting, locked ("Encrypted – unlock") or unreadable. */
export function Subject({ m }: { m: Message }) {
  const t = useT();
  switch (sealedState(m)) {
    case "locked": return <LockedSubject />;
    case "pending": return <span className="mc-sealed"><Icon name="lock" /><span>{t("sealed.decrypting")}</span></span>;
    case "failed": {
      const why = failReason(m);
      return <span className="mc-sealed"><Icon name="lock" /><span>{t(why === "insecure" ? "sealed.insecure" : why === "tooLarge" ? "sealed.tooLarge" : "sealed.failed")}</span></span>;
    }
    default: return <>{stripBidiOverrides(m.subject) || t("msg.noSubject")}</>;
  }
}

/** "Snoozed until …" in a row; on a phone a shorter date ("29.11., 09:00"),
    the whole time in the tooltip. */
function SnoozeChip({ at }: { at: string }) {
  const t = useT();
  const when = useWhen();
  const full = t("snooze.until", { when: when(at) });
  const d = new Date(at);
  const short = d.toDateString() === new Date().toDateString() ? t.date(d, "time")
    : t("later.when", { day: t.date(d, { day: "numeric", month: "numeric" }), time: t.date(d, "time") });
  return (
    <span className="mc-snooze-chip" title={full}>
      <Icon name="clock" />
      <span className="mc-when-long">{full}</span>
      <span className="mc-when-short" aria-hidden="true">{t("snooze.untilShort", { when: short })}</span>
    </span>
  );
}

/** "Move to…" as a native select: works with the keyboard and on phones.
    Where the bar is narrow it shows as a folder icon (mail-client.css). */
export function MoveSelect({ mailboxes, onMove, exclude }: { mailboxes: Mailbox[]; onMove: (mailbox: string) => void; exclude?: number }) {
  const t = useT();
  return (
    <span className="mc-move" title={t("list.moveLabel")}>
      <Icon name="folder" />
      <select
        className="input"
        aria-label={t("list.moveLabel")}
        value=""
        onChange={e => { if (e.target.value) onMove(e.target.value); }}
      >
        <option value="">{t("list.moveTo")}</option>
        {mailboxes.filter(m => m.id !== exclude && m.specialUse !== "drafts").map(m => (
          <option key={m.id} value={mailboxKey(m)}>{mailboxLabel(m)}</option>
        ))}
      </select>
    </span>
  );
}

export function NoMail({ role, search }: { role: string; search: boolean }) {
  const t = useT();
  if (search) return <EmptyState icon="search" title={t("list.nothingFound")}>{t("list.nothingFoundText")}</EmptyState>;
  const text: Record<string, Key> = {
    inbox: "list.empty.inbox",
    drafts: "list.empty.drafts",
    sent: "list.empty.sent",
    archive: "list.empty.archive",
    junk: "list.empty.junk",
    trash: "list.empty.trash",
  };
  if (role === "snoozed") return <EmptyState icon="moon" title={t("list.noMessages")}>{t("snooze.empty")}</EmptyState>;
  return <EmptyState icon={role === "inbox" ? "inbox" : "mail"} title={t("list.noMessages")}>{t(text[role] ?? "list.empty.folder")}</EmptyState>;
}

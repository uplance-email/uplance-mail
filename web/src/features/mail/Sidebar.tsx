import { Link } from "react-router";
import { Icon, Spinner } from "@/components/ui";
import { useT } from "@/i18n";
import { useScheduled } from "./hooks";
import { useT as useMailT } from "./i18n";
import type { Mailbox } from "./types";
import { mailboxIcon, mailboxKey, mailboxLabel } from "./util";

/**
 * The mail group of the app sidebar (app/AppSidebar): the special folders,
 * then the user's own with a button for a new one. currentKey marks the open
 * folder ("" on pages outside the mail).
 */
export function MailFolders({ mailboxes, currentKey, onNewFolder }: {
  mailboxes: Mailbox[] | null;
  currentKey: string;
  onNewFolder: () => void;
}) {
  // The snooze folder sits with the special ones, after the inbox; the
  // scheduled messages (not a mailbox) after Drafts while there are any.
  const special = mailboxes?.filter(m => m.specialUse) ?? [];
  const snoozed = mailboxes?.find(m => m.role === "snoozed");
  if (snoozed) special.splice(Math.min(1, special.length), 0, snoozed);
  const own = mailboxes?.filter(m => !m.specialUse && !m.role) ?? [];
  const scheduled = useScheduled().items?.length ?? 0;
  const t = useT();
  const tm = useMailT();
  const scheduledAt = Math.max(0, special.findIndex(m => m.specialUse === "drafts")) + 1;
  return (
    <>
      {!mailboxes && <div className="sb-loading"><Spinner /></div>}
      <ul className="sb-list">
        {special.slice(0, scheduledAt).map(m => <FolderLink key={m.id} m={m} current={currentKey === mailboxKey(m)} />)}
        {mailboxes && scheduled > 0 && (
          <li>
            <Link className="sb-item" to="/mail/scheduled" aria-current={currentKey === "scheduled" ? "page" : undefined}>
              <Icon name="clock" />
              <span>{tm("schedule.folder")}</span>
              <small className="sb-count">{scheduled}</small>
            </Link>
          </li>
        )}
        {special.slice(scheduledAt).map(m => <FolderLink key={m.id} m={m} current={currentKey === mailboxKey(m)} />)}
      </ul>
      {mailboxes && (
        <>
          <div className="sb-label sb-label-row">
            <span>{t("folder.folders")}</span>
            <button type="button" className="sb-add" aria-label={t("folder.new")} data-tooltip={t("folder.new")} onClick={onNewFolder}><Icon name="plus" /></button>
          </div>
          <ul className="sb-list">
            {own.map(m => <FolderLink key={m.id} m={m} current={currentKey === mailboxKey(m)} />)}
          </ul>
        </>
      )}
    </>
  );
}

function FolderLink({ m, current }: { m: Mailbox; current: boolean }) {
  const depth = m.specialUse || m.role ? 0 : m.name.split("/").length - 1;
  const label = m.specialUse || m.role ? mailboxLabel(m) : m.name.split("/").pop();
  const count = m.specialUse === "drafts" ? m.total : m.unseen;
  const badge = m.specialUse === "inbox" && count > 0;
  const t = useT();
  return (
    <li>
      <Link
        className={"sb-item" + (m.unseen > 0 && m.specialUse !== "drafts" ? " is-unread" : "")}
        to={`/mail/${mailboxKey(m)}`}
        aria-current={current ? "page" : undefined}
        style={depth ? { paddingLeft: `${0.5 + depth * 0.85}rem` } : undefined}
        title={m.specialUse || m.role ? label : m.name}
      >
        <Icon name={mailboxIcon(m)} />
        <span>{label}</span>
        {count > 0 && (
          <small className={badge ? "sb-badge" : "sb-count"} aria-label={m.specialUse === "drafts" ? t("folder.draftCount", { count }) : t("folder.unread", { count })}>{count}</small>
        )}
      </Link>
    </li>
  );
}


import { Icon } from "@/components/ui";
import { useT } from "./i18n";
import { unlockMailbox } from "./UnlockDialog";
import "./keys.css";

/**
 * Stands in for the subject of a message the session cannot decrypt
 * ("locked": true from the webmail API): a lock and "Encrypted – unlock",
 * which opens the unlock dialog.
 */
export function LockedSubject({ className }: { className?: string }) {
  const t = useT();
  return (
    <button type="button" className={"keys-locked" + (className ? " " + className : "")} title={t("locked.title")}
      onClick={e => { e.stopPropagation(); void unlockMailbox(); }}>
      <Icon name="lock" />
      <span>{t("locked.label")}</span>
    </button>
  );
}

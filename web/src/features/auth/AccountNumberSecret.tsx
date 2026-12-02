import type { ReactNode } from "react";
import { useToast } from "@/components/providers";
import { Button, Secret } from "@/components/ui";
import { useT } from "@/i18n";
import { formatAccountNumber, maskAccountNumber } from "./accountNumber";
import "./account-number.css";

/**
 * An account number in groups of five with a Copy button (which copies the
 * grouped form). masked hides all but the last group; children go before
 * the Copy button (e.g. a Show/Hide toggle).
 */
export function AccountNumberSecret({ number, masked, children }: { number: string; masked?: boolean; children?: ReactNode }) {
  const toast = useToast();
  const t = useT();
  const grouped = formatAccountNumber(number);

  async function copy() {
    try {
      await navigator.clipboard.writeText(grouped);
      toast(t("toast.copied"));
    } catch {
      toast(t("acctNo.copyFailed"), "error");
    }
  }

  return (
    <div className="acct-no">
      <Secret value={masked ? maskAccountNumber(number) : grouped}>
        {children}
        <Button square size="sm" icon="copy" aria-label={t("acctNo.copy")} tooltip={t("action.copy")} onClick={() => void copy()} />
      </Secret>
    </div>
  );
}

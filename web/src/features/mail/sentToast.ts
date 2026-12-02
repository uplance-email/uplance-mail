import type { useT } from "./i18n";

type T = ReturnType<typeof useT>;

/**
 * The "sent" toast: for bulk mail (docs/BULK.md) it says in the user's
 * language how many recipients were left out (unsubscribed, permanently
 * undeliverable); any other server warning (e.g. the Sent copy failed) is
 * kept. The server's English "Sent. ..." text is only a fallback.
 */
export function sentToast(t: T, r: { warning?: string; skipped?: number; undeliverable?: number }): string {
  const other = r.warning && !r.warning.startsWith("Sent. ") ? r.warning : undefined;
  if (!r.skipped && !r.undeliverable) return r.warning ?? t("toast.sent");
  const msg = t("toast.sentSkipped", { skipped: r.skipped ?? 0, undeliverable: r.undeliverable ?? 0 });
  return other ? msg + " " + other : msg;
}

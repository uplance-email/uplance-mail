import { useT } from "@/i18n";
import { cx } from "@/lib/cx";

/** A small turning ring in the current text colour (mail.css .spinner). */
export function Spinner({ large, label, className }: { large?: boolean; label?: string; className?: string }) {
  const t = useT();
  return <span className={cx("spinner", large && "spinner-lg", className)} role="status" aria-label={label ?? t("word.loading")} />;
}

import { Link } from "react-router";
import { Icon } from "@/components/ui";
import { ClearnetLink, useLegalHref, useOnionLabel } from "@/features/legal/clearnet";
import { useLocale } from "@/i18n";
import { isOnion } from "@/lib/env";
import { cx } from "@/lib/cx";
import { useT } from "./linksI18n";
import { cancelPath, withdrawPath } from "./paths";
import "./links.css";

/**
 * "Vertrag widerrufen" and "Verträge hier kündigen": two separate, readable
 * links (§ 356a and § 312k BGB) that must be easy to find on every page.
 * Under the card of every public page (AuthLayout, the homepage, /status,
 * /preise) and in the app's menu (variant "sidebar"). They lead to public
 * forms that need no sign-in. On the Tor onion host both go to the clearnet
 * site (features/legal/clearnet.tsx): the forms name the operator.
 */
export function ContractLinks({ variant = "footer", className }: { variant?: "footer" | "sidebar"; className?: string }) {
  const t = useT();
  const locale = useLocale();
  const href = useLegalHref();
  const label = useOnionLabel();
  if (variant === "sidebar") {
    const item = (to: string, icon: "arrow-left" | "x", text: string) => isOnion()
      ? <a className="sb-item contract-sb-item" href={href(to)}><Icon name={icon} /><span>{label(text)}</span></a>
      : <Link className="sb-item contract-sb-item" to={to}><Icon name={icon} /><span>{text}</span></Link>;
    return (
      <nav className={cx("contract-sb", className)} aria-label={t("links.nav")}>
        {item(withdrawPath(locale), "arrow-left", t("links.withdraw"))}
        {item(cancelPath(locale), "x", t("links.cancel"))}
      </nav>
    );
  }
  return (
    <nav className={cx("contract-links", className)} aria-label={t("links.nav")}>
      <ClearnetLink to={withdrawPath(locale)}>{t("links.withdraw")}</ClearnetLink>
      <ClearnetLink to={cancelPath(locale)}>{t("links.cancel")}</ClearnetLink>
    </nav>
  );
}

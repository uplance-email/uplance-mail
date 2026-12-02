import type { ComponentProps, ReactNode } from "react";
import { cx } from "@/lib/cx";
import { Icon, type IconAlias, type IconName } from "./Icon";

/**
 * A small outlined tag. Use sparingly (a label on a thing, not its state:
 * for state use Status). Grey by default; colour says state.
 * ok/open: green · pending/expiring: amber · disabled/denied/revoked: red ·
 * owner/admin: bright · on-media: over a picture.
 */
export type ChipTone =
  | "default" | "ok" | "open" | "pending" | "expiring"
  | "disabled" | "denied" | "revoked" | "owner" | "admin" | "on-media";

export function Chip({ tone = "default", icon, className, children, ...rest }: ComponentProps<"span"> & { tone?: ChipTone; icon?: IconName | IconAlias }) {
  return (
    <span className={cx("chip", tone !== "default" && `chip-${tone}`, className)} {...rest}>
      {icon && <Icon name={icon} />}
      {children}
    </span>
  );
}

export type StatusTone = "ok" | "warn" | "danger" | "neutral";

/**
 * State as plain small text after a coloured dot: "synced", "checking",
 * "failed". Prefer this to a chip wherever a row or a value has a state.
 */
export function Status({ tone = "neutral", className, children }: { tone?: StatusTone; className?: string; children: ReactNode }) {
  return <span className={cx("status", `status-${tone}`, className)}>{children}</span>;
}

/** A small count (unread mail). */
export function Count({ children }: { children: ReactNode }) {
  return <span className="count">{children}</span>;
}

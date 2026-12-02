import { Link } from "react-router";
import type { ComponentProps, ReactNode } from "react";
import { cx } from "@/lib/cx";
import { Icon, type IconAlias, type IconName } from "./Icon";
import { Spinner } from "./Spinner";

export type ButtonVariant = "primary" | "ghost" | "danger" | "danger-ghost" | "plain";

type Common = {
  /** primary: the one filled action; ghost: everything else; plain: no chrome. */
  variant?: ButtonVariant;
  size?: "sm" | "md" | "lg";
  /** Icon only, a square. Give it an aria-label (and a tooltip). */
  square?: boolean;
  block?: boolean;
  icon?: IconName | IconAlias;
  /** Drop's CSS tooltip: data-tooltip (+ data-tooltip-side="bottom"). */
  tooltip?: string;
  tooltipSide?: "top" | "bottom";
  children?: ReactNode;
};

function classes({ variant = "ghost", size = "md", square, block }: Common, extra?: string) {
  return cx(
    "btn",
    variant !== "plain" && `btn-${variant}`,
    size !== "md" && `btn-${size}`,
    square && "btn-square",
    block && "btn-block",
    extra,
  );
}

function tip({ tooltip, tooltipSide }: Common) {
  return tooltip ? { "data-tooltip": tooltip, "data-tooltip-side": tooltipSide === "bottom" ? "bottom" : undefined } : {};
}

export type ButtonProps = Common & Omit<ComponentProps<"button">, "children"> & {
  /** Shows a spinner in place of the icon and ignores clicks, without fading.
   *  It also disables the button, so a submit button can't resubmit its form
   *  (a disabled default button blocks Enter-in-field implicit submission). */
  loading?: boolean;
};

/** Drop's .btn. Defaults to type="button" so it never submits a form by accident. */
export function Button({ variant, size, square, block, icon, tooltip, tooltipSide, loading, className, children, type = "button", onClick, disabled, style, ...rest }: ButtonProps) {
  const c: Common = { variant, size, square, block, tooltip, tooltipSide };
  return (
    <button
      type={type}
      className={classes(c, className)}
      onClick={loading ? undefined : onClick}
      {...tip(c)}
      {...rest}
      disabled={loading || disabled}
      aria-busy={loading || undefined}
      // .btn:disabled fades to 0.4; a busy button stays fully visible.
      style={loading ? { ...style, opacity: 1 } : style}
    >
      {loading ? <Spinner /> : icon && <Icon name={icon} />}
      {children}
    </button>
  );
}

export type ButtonLinkProps = Common & Omit<ComponentProps<typeof Link>, "children">;

/** A link that looks like a button (react-router <Link>: pass `to`, navigates client-side). */
export function ButtonLink({ variant, size, square, block, icon, tooltip, tooltipSide, className, children, ...rest }: ButtonLinkProps) {
  const c: Common = { variant, size, square, block, tooltip, tooltipSide };
  return (
    <Link className={classes(c, className)} {...tip(c)} {...rest}>
      {icon && <Icon name={icon} />}
      {children}
    </Link>
  );
}

/** A row of buttons; end puts them on the right. */
export function ButtonRow({ end, className, ...rest }: ComponentProps<"div"> & { end?: boolean }) {
  return <div className={cx("btn-row", end && "btn-row-end", className)} {...rest} />;
}

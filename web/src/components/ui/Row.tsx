import type { ComponentProps, ReactNode } from "react";
import { cx } from "@/lib/cx";
import { Icon, type IconAlias, type IconName } from "./Icon";

/** A list split by hairlines (ul.rows). */
export function Rows({ className, ...rest }: ComponentProps<"ul">) {
  return <ul className={cx("rows", className)} {...rest} />;
}

export type RowProps = Omit<ComponentProps<"li">, "title"> & {
  icon?: IconName | IconAlias;
  /** Anything before the text instead of an icon (an Avatar, a Checkbox). */
  leading?: ReactNode;
  title: ReactNode;
  sub?: ReactNode;
  /** After the text: a Chip, a date. */
  aside?: ReactNode;
  /** Buttons at the end (small ghost squares, usually). */
  actions?: ReactNode;
};

/** One row: icon, bold title over a muted line, a chip, buttons. */
export function Row({ icon, leading, title, sub, aside, actions, className, ...rest }: RowProps) {
  return (
    <li className={cx("row", className)} {...rest}>
      {icon && <span className="row-icon"><Icon name={icon} /></span>}
      {leading}
      <span className="row-main">
        <b title={typeof title === "string" ? title : undefined}>{title}</b>
        {sub && <small title={typeof sub === "string" ? sub : undefined}>{sub}</small>}
      </span>
      {aside}
      {actions && <span className="row-actions">{actions}</span>}
    </li>
  );
}

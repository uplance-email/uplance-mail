import type { ComponentProps, ReactNode } from "react";
import { Link } from "react-router";
import { cx } from "@/lib/cx";
import { Icon, type IconAlias, type IconName } from "./Icon";

type IconProp = IconName | IconAlias;

/** Drop's card: .panel. flush drops the padding (for lists and tables edge to edge). */
export function Panel({ flush, className, ...rest }: ComponentProps<"section"> & { flush?: boolean }) {
  return <section className={cx("panel", flush && "panel-flush", className)} {...rest} />;
}
/** Drop calls its cards panels; Card is the same thing. */
export const Card = Panel;

/** A panel's header row: its title on the left, a hint, link or buttons on the right. */
export function PanelHead({ title, icon, aside, className, children }: { title: ReactNode; icon?: IconProp; aside?: ReactNode; className?: string; children?: ReactNode }) {
  return (
    <div className={cx("panel-head", className)}>
      <h2 className="panel-title">{icon && <Icon name={icon} />}{title}</h2>
      {typeof aside === "string" ? <span className="hint">{aside}</span> : aside}
      {children}
    </div>
  );
}

/** A column of panels with Drop's gap. */
export function Panels({ className, ...rest }: ComponentProps<"div">) {
  return <div className={cx("panels", className)} {...rest} />;
}

/** The page's heading: a plain title, a line under it, actions on the right. */
export function PageTitle({ title, text, crumb, actions }: { title: ReactNode; text?: ReactNode; crumb?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-title">
      <div>
        {crumb && <div className="crumb">{crumb}</div>}
        <h1>{title}</h1>
        {text && <p>{text}</p>}
      </div>
      {actions && <div className="btn-row">{actions}</div>}
    </div>
  );
}

/** A settings block: name and explanation on the left, the controls on the right. */
export function Section({ title, icon, text, danger, children }: { title: ReactNode; icon?: IconProp; text?: ReactNode; danger?: boolean; children: ReactNode }) {
  return (
    <section className={cx("section", danger && "section-danger")}>
      <div className="section-head">
        <h2>{icon && <span className="section-icon"><Icon name={icon} /></span>}{title}</h2>
        {text && <p>{text}</p>}
      </div>
      <div className="stack">{children}</div>
    </section>
  );
}

/** A number tile: label + icon, a big value, then a meter, spark or hint. */
export function Stat({ label, icon, value, unit, hint, children }: { label: ReactNode; icon?: IconProp; value: ReactNode; unit?: ReactNode; hint?: ReactNode; children?: ReactNode }) {
  return (
    <div className="stat">
      <div className="stat-top">
        <span className="label">{label}</span>
        {icon && <span className="stat-icon"><Icon name={icon} /></span>}
      </div>
      <div className="stat-value">{value}{unit && <small>{unit}</small>}</div>
      {children}
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}
export function Stats({ className, ...rest }: ComponentProps<"div">) {
  return <div className={cx("stats", className)} {...rest} />;
}

/** Small labelled values in boxes (dl.facts). */
export function Facts({ items, single }: { items: Array<{ label: ReactNode; value: ReactNode; mono?: boolean }>; single?: boolean }) {
  return (
    <dl className={cx("facts", single && "facts-1")}>
      {items.map((f, i) => (
        <div key={i}><dt>{f.label}</dt><dd className={f.mono ? "mono" : undefined} title={typeof f.value === "string" ? f.value : undefined}>{f.value}</dd></div>
      ))}
    </dl>
  );
}

export type AlertTone = "default" | "info" | "warn" | "error";

/** A message across the page: info, warn or error. */
export function Alert({ tone = "default", icon, stack, className, children }: { tone?: AlertTone; icon?: IconProp; stack?: boolean; className?: string; children: ReactNode }) {
  return (
    <div className={cx("alert", tone !== "default" && `alert-${tone}`, stack && "alert-stack", className)} role={tone === "error" ? "alert" : undefined}>
      <Icon name={icon ?? "alert"} />
      <span>{children}</span>
    </div>
  );
}

/** A tile that links somewhere: icon tile, name and line, a chevron. */
export function Shortcut({ href, icon, title, text }: { href: string; icon: IconProp; title: ReactNode; text?: ReactNode }) {
  return (
    <Link className="shortcut" to={href}>
      <span className="icon-tile"><Icon name={icon} /></span>
      <span><b>{title}</b>{text && <small>{text}</small>}</span>
      <Icon name="chevron-right" />
    </Link>
  );
}
export function Shortcuts({ className, ...rest }: ComponentProps<"div">) {
  return <div className={cx("shortcuts", className)} {...rest} />;
}

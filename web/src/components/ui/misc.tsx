import type { ReactNode } from "react";
import { cx } from "@/lib/cx";
import { Icon, type IconAlias, type IconName } from "./Icon";

type IconProp = IconName | IconAlias;

/** An icon in a small, plain rounded square. */
export function IconTile({ name, tone, className }: { name: IconProp; tone?: "ok" | "danger"; className?: string }) {
  return <span className={cx("icon-tile", tone, className)}><Icon name={name} /></span>;
}

/** A bar for how full something is. Turns amber at warnAt, red at fullAt (Drop: 80 / 92). */
export function Meter({ value, max = 100, warnAt = 80, fullAt = 92, label, detail, className }: {
  value: number; max?: number; warnAt?: number; fullAt?: number; label?: ReactNode; detail?: ReactNode; className?: string;
}) {
  const p = max > 0 ? Math.max(0, Math.min(100, Math.round((100 * value) / max))) : 0;
  const bar = (
    <div className={cx("meter", p >= fullAt ? "is-full" : p >= warnAt && "is-warn", className)} role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={p}>
      <i style={{ width: `${p}%` }} />
    </div>
  );
  if (!label && !detail) return bar;
  return (
    <div>
      <div className="meter-label"><span className="label">{label}</span><span className="muted">{detail}</span></div>
      {bar}
    </div>
  );
}

/** A dashed box for "nothing here yet": icon, bold line, a sentence, actions. */
export function EmptyState({ icon = "inbox", art, title, children, actions }: { icon?: IconProp; art?: ReactNode; title: ReactNode; children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="empty">
      {art ?? <Icon name={icon} />}
      <b>{title}</b>
      {children && <span>{children}</span>}
      {actions && <div className="btn-row">{actions}</div>}
    </div>
  );
}

/** A round initial (or picture) for a person. */
export function Avatar({ name, src, large, className }: { name: string; src?: string; large?: boolean; className?: string }) {
  return (
    <span className={cx("avatar", large && "avatar-lg", className)} aria-hidden="true">
      
      {src ? <img src={src} alt="" /> : name.trim().charAt(0) || "?"}
    </span>
  );
}

/** "OR" between two ways in. */
export function Divider({ children }: { children?: ReactNode }) {
  return <div className="divider">{children}</div>;
}

/** Steps with a numbered square each (ol.steps). done ticks them off (Drop's .checklist). */
export function Steps({ items }: { items: Array<{ title: ReactNode; text?: ReactNode; done?: boolean }> }) {
  return (
    <ol className="steps checklist">
      {items.map((s, i) => (
        <li key={i} className={s.done ? "done" : undefined}>
          <span className="n">{i + 1}</span>
          <span className="step-main"><b>{s.title}</b>{s.text && <small>{s.text}</small>}</span>
        </li>
      ))}
    </ol>
  );
}

/** A copyable value in a box (.secret): an app password, a DNS record. */
export function Secret({ value, children }: { value: string; children?: ReactNode }) {
  return <div className="secret"><code>{value}</code>{children}</div>;
}

/** Preformatted text (DNS zones, headers). */
export function CodeBlock({ children }: { children: ReactNode }) {
  return <pre className="code-block">{children}</pre>;
}

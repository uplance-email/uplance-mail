import type { ReactNode } from "react";
import { Icon, type IconAlias, type IconName } from "./Icon";

export type TabItem<T extends string> = { id: T; label: ReactNode; icon?: IconName | IconAlias };

/**
 * Pill tabs, Drop's tab strip (.term-tabs, the same look as the top nav).
 * Controlled: render the selected panel yourself.
 */
export function Tabs<T extends string>({ items, value, onChange, label }: {
  items: TabItem<T>[]; value: T; onChange: (id: T) => void; label?: string;
}) {
  return (
    <div className="term-tabs" role="tablist" aria-label={label}>
      {items.map(t => (
        <button key={t.id} type="button" role="tab" aria-selected={t.id === value} onClick={() => onChange(t.id)}>
          {t.icon && <Icon name={t.icon} />}
          {t.label}
        </button>
      ))}
    </div>
  );
}

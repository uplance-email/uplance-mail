import { cx } from "@/lib/cx";
import { useT } from "./i18n";
import "./mail.css"; // .mq-bars / .mq-legend: also used outside the admin pages (Settings, Recent activity)

export type Series = { key: string; label: string; color: string };

/** Stacked daily bars (oldest left). rows are in any order; sorted by day here. */
export function DayBars<T extends { day: string }>({ rows, series }: { rows: T[]; series: Series[] }) {
  const t = useT();
  const sorted = [...rows].sort((a, b) => a.day.localeCompare(b.day));
  const val = (r: T, k: string) => Number((r as Record<string, unknown>)[k]) || 0;
  const max = Math.max(1, ...sorted.map(r => series.reduce((n, s) => n + val(r, s.key), 0)));
  return (
    <div>
      <div className="mq-bars" role="img" aria-label={t("admin.perDay")}>
        {sorted.map(r => {
          const total = series.reduce((n, s) => n + val(r, s.key), 0);
          return (
            <div key={r.day} className={cx("mq-bar")} style={{ height: `${Math.max(total ? 4 : 1, (100 * total) / max)}%`, background: total ? undefined : "var(--line)" }}
              title={`${r.day}: ` + series.map(s => `${s.label} ${val(r, s.key)}`).join(", ")}>
              {series.map(s => <i key={s.key} style={{ background: s.color, flex: val(r, s.key) }} />)}
            </div>
          );
        })}
      </div>
      <div className="mq-legend">{series.map(s => <span key={s.key}><i style={{ background: s.color }} />{s.label}</span>)}</div>
    </div>
  );
}

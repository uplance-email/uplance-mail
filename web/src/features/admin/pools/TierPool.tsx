// The tier dialog's sending-pool field and the tier card's fact
// (docs/BULK.md). Hidden while no pool is configured and the tier has none.

import { api } from "@/api";
import { Field, Select } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { useT } from "./i18n";
import type { Pools } from "./types";

/** The configured pool names (null while loading). */
export function usePoolNames(): string[] | null {
  const { data } = useLoad(signal => api.get<Pools>("/api/admin/outbound/pools", { signal }).then(p => p.pools.map(x => x.name)), []);
  return data;
}

/** The owner's to change (docs/TEAM.md): disabled for everyone else. */
export function TierPoolField({ value, onChange, names, error, disabled }: {
  value: string; onChange: (v: string) => void; names: string[] | null; error?: string; disabled?: boolean;
}) {
  const t = useT();
  if (!names || (names.length === 0 && value === "")) return null;
  const all = value && !names.includes(value) ? [...names, value] : names;
  return (
    <Field label={t("tier.pool")} hint={error ?? (disabled ? t("tier.ownerOnly") : t("tier.poolHint"))}>
      <Select value={value} disabled={disabled} onChange={e => onChange(e.target.value)}
        options={[{ value: "", label: t("sending.main") }, ...all.map(n => ({ value: n, label: n }))]} />
    </Field>
  );
}

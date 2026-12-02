import { useState, type FormEvent } from "react";
import { api, errorMessage, isApiError, useCan, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, Chip, Dialog, Facts, Field, Input, Panel, PanelHead, Spinner, Switch } from "@/components/ui";
import { formatBytes, useLoad } from "@/features/domains/util";
import { AdminFrame } from "./AdminFrame";
import { StripePanel } from "./billing/StripePanel";
import { t as liveT, useT, type Key } from "./i18n";
import { t as poolT } from "./pools/i18n";
import { ReferralSettingsPanel } from "./referral/ReferralSettings";
import { SalesSettingsPanel } from "./SalesSettings";
import { TierPoolField, usePoolNames } from "./pools/TierPool";
import type { Tier } from "./types";

const GB = 1024 ** 3;
const lim = (n: number) => (n < 0 ? liveT("word.unlimited") : liveT.number(n));

export function TiersPage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, error, reload } = useLoad(signal => api.get<Page<Tier>>("/api/admin/tiers", { signal }).then(p => p.items), []);
  const [edit, setEdit] = useState<Tier | "new" | null>(null);
  const remove = async (tier: Tier) => {
    if (!(await confirm({ title: t("tiers.deleteTitle", { name: tier.name }), ok: t("action.delete") }))) return;
    try {
      await api.delete(`/api/admin/tiers/${tier.id}`);
      toast(t("tiers.deleted"));
      void reload();
    } catch (e) { toast.error(e); }
  };
  return (
    <AdminFrame title={t("nav.admin.tiers")} text={t("tiers.text")}
      actions={<Button variant="primary" icon="plus" onClick={() => setEdit("new")}>{t("tiers.new")}</Button>}>
      {error && <Alert tone="error">{error}</Alert>}
      <StripePanel />
      <ReferralSettingsPanel />
      <SalesSettingsPanel />
      {!data ? !error && <Spinner /> : data.map(tier => (
        <Panel key={tier.id}>
          <PanelHead title={<>{tier.name} {tier.isDefault && <Chip tone="owner">{t("admin.chipDefault")}</Chip>}</>} icon="package"
            aside={<div className="btn-row">
              <span className="hint">{t("tiers.users", { count: tier.users })}</span>
              <Button size="sm" icon="edit" onClick={() => setEdit(tier)}>{t("action.edit")}</Button>
              {!tier.isDefault && tier.users === 0 && <Button square size="sm" icon="trash" aria-label={t("action.delete")} tooltip={t("action.delete")} onClick={() => void remove(tier)} />}
            </div>} />
          <Facts items={[
            { label: t("field.mailboxQuota"), value: tier.quotaBytes > 0 ? formatBytes(tier.quotaBytes) : t("word.unlimited") },
            { label: t("field.sendPerHour"), value: lim(tier.sendPerHour) },
            { label: t("field.sendPerDay"), value: lim(tier.sendPerDay) },
            { label: t("field.maxRcpts"), value: lim(tier.maxRcpts) },
            { label: t("field.ownDomains"), value: lim(tier.maxDomains) },
            { label: t("field.maxMailboxes"), value: lim(tier.maxMailboxes) },
            { label: t("field.aliases"), value: lim(tier.maxAliases) },
            { label: t("field.hideAliases"), value: lim(tier.maxHideAliases) },
            ...(typeof tier.maxBookingPages === "number" ? [{ label: t("field.bookingPages"), value: lim(tier.maxBookingPages) }] : []),
            ...(tier.sendPool ? [{ label: poolT("tier.pool"), value: tier.sendPool }] : []),
          ]} />
        </Panel>
      ))}
      {edit && <TierDialog tier={edit === "new" ? null : edit} onClose={() => setEdit(null)} onDone={() => { setEdit(null); void reload(); }} />}
    </AdminFrame>
  );
}

const NUM_FIELDS: ReadonlyArray<readonly ["sendPerHour" | "sendPerDay" | "maxRcpts" | "maxDomains" | "maxMailboxes" | "maxAliases" | "maxHideAliases" | "maxBookingPages", Key, Key | null]> = [
  ["sendPerHour", "field.sendPerHour", "tiers.perHourHint"],
  ["sendPerDay", "field.sendPerDay", "tiers.perDayHint"],
  ["maxRcpts", "field.maxRcpts", null],
  ["maxDomains", "field.ownDomains", null],
  ["maxMailboxes", "field.maxMailboxes", null],
  ["maxAliases", "field.aliases", null],
  ["maxHideAliases", "field.hideAliases", null],
  ["maxBookingPages", "field.bookingPages", "tiers.bookingDefaultHint"],
];

type NumKey = (typeof NUM_FIELDS)[number][0];

function TierDialog({ tier, onClose, onDone }: { tier: Tier | null; onClose: () => void; onDone: () => void }) {
  const t = useT();
  const toast = useToast();
  const [name, setName] = useState(tier?.name ?? "");
  const [isDefault, setDefault] = useState(tier?.isDefault ?? false);
  const [quotaGB, setQuotaGB] = useState(tier && tier.quotaBytes > 0 ? String(+(tier.quotaBytes / GB).toFixed(2)) : "");
  const [nums, setNums] = useState<Record<NumKey, string>>(() => {
    const out = {} as Record<NumKey, string>;
    for (const [k] of NUM_FIELDS) out[k] = tier && typeof tier[k] === "number" ? String(tier[k]) : k === "maxHideAliases" ? "50" : k === "maxBookingPages" ? "" : "-1";
    return out;
  });
  const [sendPool, setSendPool] = useState(tier?.sendPool ?? "");
  const poolNames = usePoolNames();
  const can = useCan();
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFields({});
    setError(null);
    const body: Record<string, unknown> = { name, isDefault, quotaBytes: quotaGB ? Math.round(Number(quotaGB) * GB) : 0 };
    if (poolNames) body.sendPool = sendPool;
    // An empty booking-page limit is left out: the tier keeps (or gets) the instance default.
    for (const [k] of NUM_FIELDS) if (!(k === "maxBookingPages" && nums[k] === "")) body[k] = nums[k] === "" ? -1 : Number(nums[k]);
    try {
      if (tier) await api.put(`/api/admin/tiers/${tier.id}`, body);
      else await api.post("/api/admin/tiers", body);
      toast(t("tiers.saved"));
      onDone();
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      else setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onClose={onClose} title={tier ? t("tiers.editTitle", { name: tier.name }) : t("tiers.new")}>
      <form className="stack" onSubmit={submit}>
        <div className="two">
          <Field label={t("field.name")} hint={fields.name}><Input value={name} onChange={e => setName(e.target.value)} required autoFocus /></Field>
          <Field label={t("tiers.quotaGB")} hint={fields.quotaBytes ?? t("user.quotaHint")}>
            <Input type="number" min="0.1" step="0.1" value={quotaGB} onChange={e => setQuotaGB(e.target.value)} />
          </Field>
        </div>
        <p className="faint">{t("tiers.limitsNote")}</p>
        <div className="two">
          {NUM_FIELDS.map(([k, label, hint]) => (
            <Field key={k} label={t(label)} hint={fields[k] ?? (hint ? t(hint) : undefined)}>
              <Input type="number" min="-1" step="1" value={nums[k]} onChange={e => setNums({ ...nums, [k]: e.target.value })} />
            </Field>
          ))}
        </div>
        <TierPoolField value={sendPool} onChange={setSendPool} names={poolNames} error={fields.sendPool} disabled={!can("owner")} />
        {!tier?.isDefault && <Switch label={t("tiers.default")} description={t("tiers.defaultHint")} checked={isDefault} onChange={e => setDefault(e.target.checked)} />}
        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row"><Button onClick={onClose}>{t("action.cancel")}</Button><Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button></div>
      </form>
    </Dialog>
  );
}

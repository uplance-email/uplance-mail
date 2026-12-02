// Settings → Plan & billing: the details on the invoices (name or company,
// email, address, tax ID). GET/PUT /api/billing/customer read and write them
// at Stripe; this server never stores them. Hidden before the first purchase
// (409 no_customer).

import { useEffect, useState, type FormEvent } from "react";
import { api, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Field, Input, Section, Select } from "@/components/ui";
import { Loading } from "@/features/settings/common";
import { useLocale } from "@/i18n";
import { billingError, fieldMessage } from "./billing";
import { countries } from "./countries";
import { useT } from "./i18n";
import type { CustomerDetails } from "./types";

const TAX_TYPES = ["eu_vat", "ch_vat", "gb_vat"] as const;

type Form = {
  name: string; email: string; line1: string; line2: string; postalCode: string; city: string; state: string; country: string;
  taxType: string; taxValue: string;
};

function toForm(c: CustomerDetails): Form {
  const a = c.address ?? { line1: "", line2: "", postalCode: "", city: "", state: "", country: "" };
  return {
    name: c.name ?? "", email: c.email ?? "", line1: a.line1 ?? "", line2: a.line2 ?? "", postalCode: a.postalCode ?? "",
    city: a.city ?? "", state: a.state ?? "", country: (a.country ?? "").toUpperCase(),
    taxType: c.taxId?.type ?? "", taxValue: c.taxId?.value ?? "",
  };
}

function toBody(f: Form): CustomerDetails {
  const s = (v: string) => v.trim();
  return {
    name: s(f.name), email: s(f.email),
    address: { line1: s(f.line1), line2: s(f.line2), postalCode: s(f.postalCode), city: s(f.city), state: s(f.state), country: f.country },
    taxId: f.taxType && s(f.taxValue) ? { type: f.taxType, value: s(f.taxValue).replace(/\s+/g, "") } : null,
  };
}

// Where the server may name a field in a 422 (flat or nested).
const FIELD_NAMES: Record<keyof Form, string[]> = {
  name: ["name"], email: ["email"],
  line1: ["address.line1", "line1"], line2: ["address.line2", "line2"], postalCode: ["address.postalCode", "postalCode"],
  city: ["address.city", "city"], state: ["address.state", "state"], country: ["address.country", "country"],
  taxType: ["taxId.type"], taxValue: ["taxId", "taxId.value", "taxIdValue"],
};

export function BillingDetailsSection() {
  const t = useT();
  const locale = useLocale();
  const toast = useToast();
  const [state, setState] = useState<"loading" | "hidden" | "ready">("loading");
  const [loadError, setLoadError] = useState<string | null>(null);
  const [f, setF] = useState<Form | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const ctl = new AbortController();
    api.get<CustomerDetails>("/api/billing/customer", { signal: ctl.signal }).then(
      c => { setF(toForm(c)); setState("ready"); },
      e => {
        if (ctl.signal.aborted) return;
        if (isApiError(e, "no_customer") || isApiError(e, "billing_not_configured")) setState("hidden");
        else setLoadError(billingError(e));
      },
    );
    return () => ctl.abort();
  }, []);

  if (state === "hidden") return null;
  const head = { title: t("cust.title"), icon: "pen-square" as const, text: t("cust.text") };
  if (state === "loading" || !f) return <Section {...head}><Loading error={loadError} /></Section>;

  const set = (k: keyof Form) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const hint = (k: keyof Form) => { const c = FIELD_NAMES[k].map(n => fields[n]).find(Boolean); return c ? fieldMessage(c) : undefined; };
  const known = new Set(Object.values(FIELD_NAMES).flat());
  const other = Object.entries(fields).filter(([k]) => !known.has(k)).map(([, v]) => fieldMessage(v));

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFields({});
    setError(null);
    try {
      setF(toForm(await api.put<CustomerDetails>("/api/billing/customer", toBody(f))));
      toast(t("toast.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed") && err.fields && Object.keys(err.fields).length) setFields(err.fields);
      else setError(billingError(err));
    } finally {
      setBusy(false);
    }
  };

  const list = countries(locale);
  const countryKnown = !f.country || list.some(c => c.code === f.country);
  return (
    <Section {...head}>
      <form className="stack pl-form" onSubmit={save} noValidate>
        <Field label={t("cust.name")} hint={hint("name")}>
          <Input value={f.name} onChange={set("name")} autoComplete="organization" maxLength={256} />
        </Field>
        <Field label={t("cust.email")} hint={hint("email")}>
          <Input type="email" value={f.email} onChange={set("email")} autoComplete="email" maxLength={512} inputMode="email" />
        </Field>
        <Field label={t("cust.line1")} hint={hint("line1")}>
          <Input value={f.line1} onChange={set("line1")} autoComplete="address-line1" maxLength={200} />
        </Field>
        <Field label={t("cust.line2")} hint={hint("line2")}>
          <Input value={f.line2} onChange={set("line2")} autoComplete="address-line2" maxLength={200} />
        </Field>
        <div className="two">
          <Field label={t("cust.postalCode")} hint={hint("postalCode")}>
            <Input value={f.postalCode} onChange={set("postalCode")} autoComplete="postal-code" maxLength={20} />
          </Field>
          <Field label={t("cust.city")} hint={hint("city")}>
            <Input value={f.city} onChange={set("city")} autoComplete="address-level2" maxLength={200} />
          </Field>
        </div>
        <div className="two">
          <Field label={t("cust.state")} hint={hint("state")}>
            <Input value={f.state} onChange={set("state")} autoComplete="address-level1" maxLength={200} />
          </Field>
          <Field label={t("cust.country")} hint={hint("country")}>
            <Select value={f.country} onChange={set("country")} autoComplete="country">
              <option value="">{t("cust.countryNone")}</option>
              {!countryKnown && <option value={f.country}>{f.country}</option>}
              {list.map(c => <option key={c.code} value={c.code}>{c.name}</option>)}
            </Select>
          </Field>
        </div>
        <div className="two">
          <Field label={t("cust.taxType")} hint={hint("taxType")}>
            <Select value={f.taxType} onChange={set("taxType")}
              options={[
                { value: "", label: t("cust.taxNone") },
                ...(f.taxType && !(TAX_TYPES as readonly string[]).includes(f.taxType) ? [{ value: f.taxType, label: f.taxType }] : []),
                ...TAX_TYPES.map(v => ({ value: v, label: t(`cust.tax.${v}`) })),
              ]} />
          </Field>
          {f.taxType && (
            <Field label={t("cust.taxValue")} hint={hint("taxValue") ?? t("cust.taxHint")}>
              <Input value={f.taxValue} onChange={set("taxValue")} autoComplete="off" spellCheck={false} maxLength={64} />
            </Field>
          )}
        </div>
        {other.length > 0 && <Alert tone="error">{other.join(" ")}</Alert>}
        {error && <Alert tone="error">{error}</Alert>}
        <ButtonRow><Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button></ButtonRow>
      </form>
    </Section>
  );
}

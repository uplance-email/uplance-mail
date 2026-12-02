// Settings → Plan & billing: the payment method (live from Stripe, never
// stored by us; changed on the payment page) and the invoices (Stripe's
// hosted page and PDF, opened in a new tab).

import { useCallback, useEffect, useState } from "react";
import { api, isApiError } from "@/api";
import { Alert, Button, ButtonRow, Row, Rows, Section, Status, type StatusTone } from "@/components/ui";
import { Loading } from "@/features/settings/common";
import { billingError, changePaymentMethod, invoiceHref, money, useResetOnReturn } from "./billing";
import { useT } from "./i18n";
import type { Invoice, PaymentMethod } from "./types";

const BRANDS: Record<string, string> = {
  visa: "Visa", mastercard: "Mastercard", amex: "American Express", discover: "Discover", diners: "Diners Club",
  jcb: "JCB", unionpay: "UnionPay", cartes_bancaires: "Cartes Bancaires", eftpos_au: "eftpos", interac: "Interac",
};
const RETRIES = 5;
const RETRY_MS = 2000;

/**
 * The saved payment method. updated: the visitor just came back from
 * changing it (?payment_method=updated); Stripe's webhook sets the new
 * default within seconds, so ask a few more times.
 */
export function PaymentMethodSection({ payOrigin, updated }: { payOrigin: string; updated: boolean }) {
  const t = useT();
  const [pm, setPm] = useState<PaymentMethod | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [updating, setUpdating] = useState(updated);
  const [busy, setBusy] = useState(false);
  const [payError, setPayError] = useState<string | null>(null);
  useResetOnReturn(useCallback(() => setBusy(false), []));

  const load = useCallback(async () => {
    try {
      const r = await api.get<{ paymentMethod: PaymentMethod | null }>("/api/billing/payment-method");
      setPm(r?.paymentMethod ?? null);
      setError(null);
    } catch (e) {
      if (isApiError(e, "no_customer")) setPm(null);
      else setError(t("pm.loadError"));
    }
  }, [t]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    if (!updated) return;
    let n = 0;
    const id = window.setInterval(() => {
      void load();
      if (++n >= RETRIES) { window.clearInterval(id); setUpdating(false); }
    }, RETRY_MS);
    return () => window.clearInterval(id);
  }, [updated, load]);

  const change = async () => {
    setBusy(true);
    setPayError(null);
    try {
      await changePaymentMethod(payOrigin);
    } catch (e) {
      setBusy(false);
      setPayError(billingError(e));
    }
  };

  return (
    <Section title={t("pm.title")} icon="lock" text={t("pm.text")}>
      {updating && <Alert tone="info" icon="clock">{t("pm.updating")}</Alert>}
      {pm === undefined ? (error ? <Alert tone="error">{error}</Alert> : <Loading error={null} />)
        : pm ? (
          <div className="pl-pm">
            <b>{methodName(t, pm)}</b>
            {pm.expMonth > 0 && pm.expYear > 0 && (
              <span className="muted">{t("pm.expires", { month: String(pm.expMonth).padStart(2, "0"), year: String(pm.expYear) })}</span>
            )}
          </div>
        ) : <p className="muted">{t("pm.none")}</p>}
      {payError && <Alert tone="error">{payError}</Alert>}
      {payOrigin && (
        <ButtonRow>
          <Button icon="external" loading={busy} onClick={() => void change()}>{t("pm.change")}</Button>
        </ButtonRow>
      )}
    </Section>
  );
}

/** "Visa •••• 4242", "SEPA-Lastschrift •••• 3000", "PayPal". */
function methodName(t: ReturnType<typeof useT>, pm: PaymentMethod): string {
  const name = pm.type === "card" ? BRANDS[pm.brand] ?? cap(pm.brand || "card")
    : pm.type === "sepa_debit" ? t("pm.sepa_debit")
    : pm.type === "paypal" ? "PayPal"
    : pm.type === "link" ? "Link"
    : cap(pm.type.replace(/_/g, " "));
  return pm.last4 ? `${name} •••• ${pm.last4}` : name;
}

function cap(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

const INVOICE_TONE: Record<Invoice["status"], StatusTone> = { paid: "ok", open: "warn", uncollectible: "danger", void: "neutral", draft: "neutral" };

export function InvoicesSection() {
  const t = useT();
  const [items, setItems] = useState<Invoice[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const ctl = new AbortController();
    api.get<{ items: Invoice[] }>("/api/billing/invoices", { signal: ctl.signal }).then(
      r => setItems(Array.isArray(r?.items) ? r.items : []),
      e => { if (!ctl.signal.aborted) { if (isApiError(e, "no_customer")) setItems([]); else setError(t("inv.loadError")); } },
    );
    return () => ctl.abort();
  }, [t]);

  return (
    <Section title={t("inv.title")} icon="file" text={t("inv.text")}>
      {items === null ? <Loading error={error} />
        : items.length === 0 ? <p className="muted">{t("inv.none")}</p>
        : (
          <Rows className="pl-invoices">
            {items.map(inv => {
              const number = inv.number || t("inv.untitled");
              const view = invoiceHref(inv.hostedUrl);
              const pdf = invoiceHref(inv.pdfUrl);
              const status = inv.status in INVOICE_TONE ? t(`inv.status.${inv.status}`) : inv.status;
              return (
                <Row key={inv.id} icon="file" title={number}
                  sub={<>{t.date(inv.createdAt, "date")} · {money(t, inv.total, inv.currency)} · <Status tone={INVOICE_TONE[inv.status] ?? "neutral"}>{status}</Status></>}
                  actions={(view || pdf) && (
                    <>
                      {view && <a className="btn btn-sm btn-ghost" href={view} target="_blank" rel="noopener noreferrer" aria-label={t("inv.viewLabel", { number })}>{t("inv.view")}</a>}
                      {pdf && <a className="btn btn-sm btn-ghost" href={pdf} target="_blank" rel="noopener noreferrer" aria-label={t("inv.pdfLabel", { number })}>PDF</a>}
                    </>
                  )} />
              );
            })}
          </Rows>
        )}
    </Section>
  );
}

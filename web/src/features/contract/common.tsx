// Shared parts of the two public forms: the page frame, the signed-in
// prefill, field errors and the receipt (print, save as text file).

import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api, isApiError, useSession } from "@/api";
import { AuthLayout } from "@/components/shell";
import { Alert, Button, ButtonRow, Facts, Icon } from "@/components/ui";
import { useLegalBack } from "@/features/legal/LegalLayout";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { money, planName } from "@/features/pricing/billing";
import type { BillingState } from "@/features/pricing/types";
import { BRAND } from "@/lib/brand";
import { saveFile } from "@/lib/download";
import { useT } from "./i18n";
import "./contract.css";

/** The card of a form page; under it the legal links (AuthLayout adds the contract links). */
export function ContractPage({ title, lead, children, print }: { title: string; lead?: ReactNode; children: ReactNode; print?: boolean }) {
  const t = useT();
  // The way back the legal pages use: to where the visitor came from, else
  // the mailbox when signed in, else the start page.
  const back = useLegalBack();
  return (
    <AuthLayout>
      <title>{`${title} · ${BRAND}`}</title>
      <article className={print ? "panel auth-card ct-card ct-print" : "panel auth-card ct-card"}>
        <Link className="page-back legal-back ct-noprint" to={back.href} onClick={back.onClick}>
          <Icon name="arrow-left" />
          <span>{t("link.back")}</span>
        </Link>
        <header className="ct-head">
          <h1>{title}</h1>
          {lead && <div className="ct-lead">{lead}</div>}
        </header>
        {children}
      </article>
      <LegalLinks />
    </AuthLayout>
  );
}

export type Prefill = { email: string; contract: string } | null;

/**
 * Signed in: the address, and the plan from GET /api/billing ("Uplance-Mail-Abo
 * Business (monatlich)"). null while loading or signed out.
 */
export function usePrefill(): Prefill {
  const t = useT();
  const session = useSession();
  const email = session.status === "authenticated" ? session.user.email : "";
  const [plan, setPlan] = useState<{ email: string; text: string } | null>(null);
  useEffect(() => {
    if (!email) return;
    const ctl = new AbortController();
    api.get<BillingState>("/api/billing", { signal: ctl.signal }).then(
      b => {
        const s = b.subscription;
        const name = planName(b.plan, b.tierName);
        const text = s && s.interval
          ? t("contract.withPlan", { plan: name, interval: t(s.interval === "year" ? "contract.interval.year" : "contract.interval.month") })
          : t("contract.default");
        setPlan({ email, text });
      },
      () => { if (!ctl.signal.aborted) setPlan({ email, text: t("contract.default") }); },
    );
    return () => ctl.abort();
  }, [email, t]);
  if (!email || !plan || plan.email !== email) return null;
  return { email, contract: plan.text };
}

/** A plain check of an e-mail address (the server checks again). */
export function isEmail(v: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
}

/** The local day, "YYYY-MM-DD". */
export function today(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/**
 * The fields a 422 answer names, each with our own sentence for it; codes
 * the server gives for any field (no_links: a web link in a free-text
 * field) get theirs.
 */
export function fieldErrors(e: unknown, own: Record<string, string>, codes: Record<string, string> = {}): Record<string, string> | null {
  if (!isApiError(e) || e.status !== 422) return null;
  const out: Record<string, string> = {};
  for (const k of Object.keys(e.fields ?? {})) out[k] = codes[e.fields[k]] ?? own[k] ?? e.fields[k];
  return Object.keys(out).length > 0 ? out : null;
}

/** The result page of a form: what was received, the declaration, print and save. */
export function Receipt({ kind, reference, receivedAt, declaration, endDate, refund }: {
  kind: "cancel" | "withdraw";
  reference: string;
  receivedAt: string;
  declaration: string;
  endDate?: string | null;
  refund?: { amount: number; currency: string } | null;
}) {
  const t = useT();
  const signedIn = useSession().status === "authenticated";
  const ref = typeof reference === "string" ? reference : "";
  const file = t(kind === "cancel" ? "receipt.fileCancel" : "receipt.fileWithdraw", { ref: ref.replace(/[^A-Za-z0-9-]/g, "") || "uplance" });
  const received = receivedAt ? t.date(receivedAt, { dateStyle: "long", timeStyle: "medium" }) : "–";
  // The text file: the declaration as received, with the reference and time on top.
  const text = [
    t(kind === "cancel" ? "receipt.cancelLead" : "receipt.withdrawLead"),
    `${t("receipt.reference")}: ${ref}`,
    `${t("receipt.received")}: ${received}`,
    ...(endDate ? [`${t("receipt.endDate")}: ${t.date(endDate, "longDate")}`] : []),
    "",
    declaration,
    "",
  ].join("\n");
  return (
    <ContractPage print title={t(kind === "cancel" ? "receipt.cancelTitle" : "receipt.withdrawTitle")}
      lead={<p>{t(kind === "cancel" ? "receipt.cancelLead" : "receipt.withdrawLead")}</p>}>
      <div className="ct-receipt" aria-live="polite">
        <Facts items={[
          { label: t("receipt.reference"), value: ref, mono: true },
          { label: t("receipt.received"), value: received },
          ...(endDate ? [{ label: t("receipt.endDate"), value: t.date(endDate, "longDate") }] : []),
          ...(refund ? [{ label: t("receipt.refund"), value: t("receipt.refundText", { amount: money(t, refund.amount, refund.currency) }) }] : []),
        ]} />
        <section className="ct-declaration" aria-labelledby="ct-declaration-title">
          <h2 id="ct-declaration-title">{t("receipt.declaration")}</h2>
          <pre>{typeof declaration === "string" ? declaration : ""}</pre>
        </section>
        <Alert tone="info" icon="mail">{t("receipt.sent")}</Alert>
        {!endDate && !refund && <Alert tone="info" icon="user-check">{t("receipt.holder")}</Alert>}
        <p className="ct-muted ct-noprint">{t("receipt.keep")}</p>
        <ButtonRow className="ct-actions ct-noprint">
          <Button icon="file" onClick={() => window.print()}>{t("receipt.print")}</Button>
          <Button icon="download" onClick={() => saveFile(file, text, "text/plain;charset=utf-8")}>{t("receipt.save")}</Button>
        </ButtonRow>
        <p className="ct-links ct-noprint">
          <Link to="/">{t("link.home")}</Link>
          {signedIn && <Link to="/settings/plan">{t("link.plan")}</Link>}
        </p>
      </div>
    </ContractPage>
  );
}

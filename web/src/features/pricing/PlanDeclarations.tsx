import { useState } from "react";
import { api } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Section } from "@/components/ui";
import { billingError } from "./billing";
import { useT } from "./i18n";
import type { OpenDeclaration } from "./types";

/**
 * A withdrawal or cancellation someone sent through the public forms for
 * this account without being signed in as it (internal/billing/
 * declarations.go). Nothing has happened yet: the holder confirms it (then
 * it is processed as of its time of receipt) or rejects it. A cancellation
 * goes through on its own after 7 days unless rejected; a withdrawal lapses
 * after 30 days.
 */
export function DeclarationsSection({ items, onChanged }: { items: OpenDeclaration[]; onChanged: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  if (items.length === 0) return null;

  const decide = async (d: OpenDeclaration, yes: boolean) => {
    const w = d.kind === "withdrawal";
    if (yes && !(await confirm({
      title: t(w ? "decl.confirmWithdrawalTitle" : "decl.confirmCancellationTitle"),
      body: t(w ? "decl.confirmWithdrawalBody" : "decl.confirmCancellationBody"),
      ok: t("decl.confirm"),
      danger: true,
    }))) return;
    setBusy(`${d.reference}:${yes ? "yes" : "no"}`);
    setError(null);
    try {
      await api.post(yes ? "/api/billing/declarations/confirm" : "/api/billing/declarations/reject", { reference: d.reference });
      toast(t(yes ? "decl.confirmed" : "decl.rejected"));
      onChanged();
    } catch (e) {
      setError(billingError(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Section title={t("decl.title")} icon="alert" text={t("decl.text")}>
      {items.map(d => {
        const w = d.kind === "withdrawal";
        const received = t.date(d.receivedAt, "longDate");
        const deadline = w ? (d.lapsesAt ? t.date(d.lapsesAt, "longDate") : "") : (d.autoAt ? t.date(d.autoAt, "longDate") : "");
        return (
          <Alert key={d.reference} tone="warn" icon="alert" stack className="pl-decl">
            <p>
              <b>{t(w ? "decl.withdrawal" : "decl.cancellation", { date: received })}</b>{" "}
              <span className="pl-decl-ref">{t("decl.ref", { ref: d.reference })}</span>
            </p>
            <p>{t(w ? "decl.withdrawalText" : "decl.cancellationText", { date: deadline })}</p>
            <details>
              <summary>{t("decl.show")}</summary>
              <pre className="pl-decl-text">{d.declaration}</pre>
            </details>
            <ButtonRow>
              <Button size="sm" variant="primary" loading={busy === `${d.reference}:yes`} disabled={!!busy}
                onClick={() => void decide(d, true)}>{t("decl.confirm")}</Button>
              <Button size="sm" loading={busy === `${d.reference}:no`} disabled={!!busy}
                onClick={() => void decide(d, false)}>{t("decl.reject")}</Button>
            </ButtonRow>
          </Alert>
        );
      })}
      {error && <Alert tone="error">{error}</Alert>}
    </Section>
  );
}

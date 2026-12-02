import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { AuthCard, AuthLayout } from "@/components/shell";
import { Alert, Button, ButtonLink, Field, Input } from "@/components/ui";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { BRAND } from "@/lib/brand";
import { looksLikeAccountNumber, normalizeAccountNumber } from "./accountNumber";
import { useT } from "./i18n";

/** Ask for a reset link. The answer never says whether the account exists. */
export function ForgotPage() {
  const [identifier, setIdentifier] = useState("");
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const t = useT();

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/auth/recover", { identifier: recoverValue(identifier) });
      setSent(true);
    } catch (err) {
      setError(isApiError(err, "rate_limited") ? t("forgot.rateLimited") : errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout>
      <title>{`${t("forgot.pageTitle")} · ${BRAND}`}</title>
      {sent ? (
        <AuthCard title={t("forgot.sentTitle")} text={t("forgot.sentText")}>
          <div className="stack">
            <Alert tone="info">{t("forgot.sentHint")}</Alert>
            <ButtonLink to="/login" variant="primary" block>{t("auth.backToSignIn")}</ButtonLink>
          </div>
        </AuthCard>
      ) : (
        <AuthCard title={t("forgot.title")} text={t("forgot.text")}>
          <form onSubmit={submit} className="stack">
            {error && <Alert tone="error">{error}</Alert>}
            <Field label={t("forgot.label")}>
              <Input name="username" autoComplete="username" required autoFocus spellCheck={false} autoCapitalize="none" autoCorrect="off"
                value={identifier} onChange={e => setIdentifier(e.target.value)} />
            </Field>
            <Button type="submit" variant="primary" block loading={busy}>{t("forgot.submit")}</Button>
          </form>
          <p className="muted">{t.rich("forgot.remembered", { link: s => <Link to="/login">{s}</Link> })}</p>
        </AuthCard>
      )}
      <LegalLinks />
    </AuthLayout>
  );
}

/** Account numbers go in canonical form; addresses as typed. */
function recoverValue(v: string): string {
  const s = v.trim();
  return looksLikeAccountNumber(s) ? normalizeAccountNumber(s) : s;
}

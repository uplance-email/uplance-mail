// Custom plans on the tiers page: the booking page and the address the
// pricing page and the plan-limit hints offer (instance settings
// sales.booking_url and sales.email, GET/PUT /api/admin/settings → sales;
// docs/BILLING.md, "Custom plans"). Serving such a customer: a tier with the
// agreed limits on this page, assigned on the user page.

import { useEffect, useState, type FormEvent } from "react";
import { api, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, Field, Input, Panel, PanelHead } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { defineMessages, type Translation } from "@/i18n";
import type { InstanceSettings } from "./types";

const en = {
  "sales.title": "Custom plans",
  "sales.text": "For customers who need more than the plans: the pricing page shows a Custom block, and places where a plan limit is reached show a short line with these two contacts. To serve such a customer, create a tier with the agreed limits here and assign it on the user page.",
  "sales.bookingUrl": "Booking page for a call",
  "sales.bookingHint": "An https:// link, e.g. one of your booking pages. Empty: no “Book a call” button.",
  "sales.email": "Sales address",
  "sales.emailHint": "Empty: {address}.",
  "sales.emailHintNone": "Empty: sales@ or support@ the web app's domain.",
  "sales.saved": "Saved.",
};

const de: Translation<typeof en> = {
  "sales.title": "Individuelle Pläne",
  "sales.text": "Für Kunden, die mehr brauchen als die Pläne: Die Preisseite zeigt einen Block „Individuell“, und wo ein Plan-Limit erreicht ist, steht eine kurze Zeile mit diesen beiden Kontakten. So einen Kunden bedienst du mit einem Tarif mit den vereinbarten Limits hier, zugewiesen auf der Nutzerseite.",
  "sales.bookingUrl": "Buchungsseite für ein Gespräch",
  "sales.bookingHint": "Ein https://-Link, z. B. eine deiner Buchungsseiten. Leer: kein Knopf „Termin buchen“.",
  "sales.email": "Vertriebsadresse",
  "sales.emailHint": "Leer: {address}.",
  "sales.emailHintNone": "Leer: sales@ oder support@ der Domain der Web-App.",
  "sales.saved": "Gespeichert.",
};

const { useT } = defineMessages(en, de);

export function SalesSettingsPanel() {
  const t = useT();
  const toast = useToast();
  const { data, error, setData } = useLoad(signal => api.get<InstanceSettings>("/api/admin/settings", { signal }), []);
  const [bookingUrl, setBookingUrl] = useState("");
  const [email, setEmail] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const saved = data?.sales;
  useEffect(() => {
    if (!saved) return;
    setBookingUrl(saved.bookingUrl);
    setEmail(saved.email);
  }, [saved]);
  // Servers before custom plans have no sales settings: nothing to edit.
  if (data && !saved) return null;

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setFields({});
    try {
      setData(await api.put<InstanceSettings>("/api/admin/settings", { sales: { bookingUrl: bookingUrl.trim(), email: email.trim() } }));
      toast(t("sales.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      else toast.error(err);
    } finally {
      setBusy(false);
    }
  }

  const dirty = !!saved && (bookingUrl.trim() !== saved.bookingUrl || email.trim().toLowerCase() !== saved.email);
  const bad = (k: string) => fields[k] && <span style={{ color: "var(--danger-text)" }}>{fields[k]}</span>;
  return (
    <Panel>
      <PanelHead title={t("sales.title")} icon="mail" />
      <div className="stack">
        <p className="muted">{t("sales.text")}</p>
        {error && <Alert tone="error">{error}</Alert>}
        {saved && (
          <form className="stack" onSubmit={e => void save(e)}>
            <Field label={t("sales.bookingUrl")} hint={bad("salesBookingUrl") || t("sales.bookingHint")}>
              <Input type="url" inputMode="url" spellCheck={false} autoCapitalize="off" value={bookingUrl} maxLength={500}
                placeholder="https://" onChange={e => setBookingUrl(e.target.value)} />
            </Field>
            <Field label={t("sales.email")}
              hint={bad("salesEmail") || (data?.salesEmailDefault ? t("sales.emailHint", { address: data?.salesEmailDefault }) : t("sales.emailHintNone"))}>
              <Input type="email" inputMode="email" spellCheck={false} autoCapitalize="off" value={email} maxLength={254}
                placeholder={data?.salesEmailDefault || "sales@example.org"} onChange={e => setEmail(e.target.value)} />
            </Field>
            <div className="btn-row"><Button type="submit" variant="primary" loading={busy} disabled={!dirty}>{t("action.save")}</Button></div>
          </form>
        )}
      </div>
    </Panel>
  );
}

// The words of the transparency form on /admin/legal (TransparencyForm.tsx).

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "tr.title": "Transparency page",
  "tr.text": "The warrant canary and the number of requests for user data, shown on <link>/transparenz</link>.",
  "tr.status": "Status: {status}",
  "tr.ok": "confirmed on {date}",
  "tr.stale": "older than 100 days – confirm it again",
  "tr.never": "not published yet",
  "tr.reviewedAt": "Last confirmed on",
  "tr.reviewedAtHint": "Confirm the canary at least every three months.",
  "tr.today": "Today",
  "tr.canary": "No secret orders, gag orders or forced backdoors so far",
  "tr.canaryText": "Turn this off only when it is no longer true. The page then says so.",
  "tr.period": "Reporting period",
  "tr.periodHint": "For example 2026 or 2026 H1.",
  "tr.received": "Requests received",
  "tr.disclosed": "Of those, data handed over",
  "tr.note": "Note (optional, one line)",
  "tr.securityContact": "Security contact (security.txt)",
  "tr.securityContactHint": "An email address or an https:// page. Empty: the server's default. Now: {current}",
  "tr.save": "Save transparency page",
  "tr.saved": "Transparency page saved.",
} as const;

const de: Translation<typeof en> = {
  "tr.title": "Transparenzseite",
  "tr.text": "Der Warrant Canary und die Zahl der Anfragen nach Nutzerdaten, angezeigt auf <link>/transparenz</link>.",
  "tr.status": "Status: {status}",
  "tr.ok": "bestätigt am {date}",
  "tr.stale": "älter als 100 Tage – bestätig ihn neu",
  "tr.never": "noch nicht veröffentlicht",
  "tr.reviewedAt": "Zuletzt bestätigt am",
  "tr.reviewedAtHint": "Bestätige den Canary mindestens alle drei Monate.",
  "tr.today": "Heute",
  "tr.canary": "Bisher keine geheimen Anordnungen, Schweigepflichten oder erzwungenen Hintertüren",
  "tr.canaryText": "Schalt das nur aus, wenn es nicht mehr stimmt. Die Seite sagt das dann.",
  "tr.period": "Berichtszeitraum",
  "tr.periodHint": "Zum Beispiel 2026 oder 2026 H1.",
  "tr.received": "Eingegangene Anfragen",
  "tr.disclosed": "Davon Daten herausgegeben",
  "tr.note": "Hinweis (optional, eine Zeile)",
  "tr.securityContact": "Sicherheitskontakt (security.txt)",
  "tr.securityContactHint": "Eine E-Mail-Adresse oder eine https://-Seite. Leer: der Standard des Servers. Jetzt: {current}",
  "tr.save": "Transparenzseite speichern",
  "tr.saved": "Transparenzseite gespeichert.",
};

export const { useT } = defineMessages(en, de);

// Words of the account suspension dialog (statement of reasons, DSA Art. 17)
// and the accepted terms on the user page.

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "suspend.title": "Suspend {email}?",
  "suspend.text": "The account is signed out everywhere and can no longer sign in. It receives a statement of reasons (into its mailbox and to its confirmed recovery address) with your reason, the ground in the terms of use and how to appeal.",
  "suspend.reason": "Reason (facts) for the account holder",
  "suspend.reasonHint": "Say what happened, in plain words. No content of anyone's mail.",
  "suspend.automated": "Automated checks helped to detect it",
  "suspend.ok": "Suspend",
  "terms.label": "Terms accepted",
  "terms.value": "Version {version}, {date}",
  "terms.none": "Not recorded (made by staff, import or before v1.8)",
} as const;

const de: Translation<typeof en> = {
  "suspend.title": "{email} sperren?",
  "suspend.text": "Das Konto wird überall abgemeldet und kann sich nicht mehr anmelden. Es bekommt eine Begründung (ins Postfach und an die bestätigte Wiederherstellungsadresse) mit deinem Grund, der Grundlage in den Nutzungsbedingungen und dem Weg zum Einspruch.",
  "suspend.reason": "Grund (Sachverhalt) für den Kontoinhaber",
  "suspend.reasonHint": "Beschreib in klaren Worten, was passiert ist. Keine Inhalte aus E-Mails.",
  "suspend.automated": "Automatische Prüfungen haben zur Erkennung beigetragen",
  "suspend.ok": "Sperren",
  "terms.label": "Nutzungsbedingungen akzeptiert",
  "terms.value": "Version {version}, {date}",
  "terms.none": "Nicht erfasst (vom Team angelegt, importiert oder vor v1.8)",
};

export const { useT, t } = defineMessages(en, de);

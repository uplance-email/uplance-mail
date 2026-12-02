// The two footer links (ContractLinks.tsx): in the main bundle, so only
// these words; the forms keep theirs in i18n.ts.

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "links.nav": "Contracts",
  "links.withdraw": "Withdraw from contract",
  "links.cancel": "Cancel contracts here",
} as const;

const de: Translation<typeof en> = {
  "links.nav": "Verträge",
  "links.withdraw": "Vertrag widerrufen",
  "links.cancel": "Verträge hier kündigen",
};

export const { useT, t } = defineMessages(en, de);

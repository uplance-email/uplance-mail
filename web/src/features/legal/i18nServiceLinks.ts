// The words of ServiceLinks (footer links to /melden, /lizenzen and /jobs).

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "links.report": "Report illegal content",
  "links.licenses": "Licences and source code",
  "links.jobs": "Jobs",
} as const;

const de: Translation<typeof en> = {
  "links.report": "Rechtswidrige Inhalte melden",
  "links.licenses": "Lizenzen und Quellcode",
  "links.jobs": "Jobs",
};

export const { useT, t } = defineMessages(en, de);

// Feature: legal — the few short words outside the long-form pages (the
// footer link to the whitepaper). The pages themselves keep their German and
// English text inline, side by side, so both versions change together.
// onion.*: the links and the short page on the Tor onion host (clearnet.tsx).

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "legal.whitepaper": "Whitepaper",
  "legal.more": "More",
  "onion.label": "{label} ({host})",
  "onion.gateTitle": "On the clearnet site",
  "onion.gateText": "You can find this page at {host}:",
} as const;

const de: Translation<typeof en> = {
  "legal.whitepaper": "Whitepaper",
  "legal.more": "Mehr",
  "onion.label": "{label} ({host})",
  "onion.gateTitle": "Im offenen Web",
  "onion.gateText": "Diese Seite findest du unter {host}:",
};

export const { useT, t } = defineMessages(en, de);

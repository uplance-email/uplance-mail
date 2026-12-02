// The words of the domain invitation card (DomainInvitesBanner). Kept apart
// from ./i18n so the card, shown on every signed-in page, stays small.

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "banner.title": "Invitation to administer {domain}",
  "banner.text": "{by} invites you to manage the mailboxes, aliases and forwards of {domain}. You can step down at any time. Valid until {date}.",
  "banner.textNoBy": "You are invited to manage the mailboxes, aliases and forwards of {domain}. You can step down at any time. Valid until {date}.",
  "banner.more": { one: "One more invitation waits after this one.", other: "{count} more invitations wait after this one." },
  "banner.later": "Later",
  "banner.decline": "Decline",
  "banner.accept": "Accept",
  "banner.accepted": "You now administer {domain}.",
  "banner.declined": "Invitation declined.",
} as const;

const de: Translation<typeof en> = {
  "banner.title": "Einladung als Admin von {domain}",
  "banner.text": "{by} lädt dich ein, Postfächer, Aliasse und Weiterleitungen von {domain} zu verwalten. Du kannst die Rolle jederzeit abgeben. Gültig bis {date}.",
  "banner.textNoBy": "Du bist eingeladen, Postfächer, Aliasse und Weiterleitungen von {domain} zu verwalten. Du kannst die Rolle jederzeit abgeben. Gültig bis {date}.",
  "banner.more": { one: "Danach wartet noch eine Einladung.", other: "Danach warten noch {count} Einladungen." },
  "banner.later": "Später",
  "banner.decline": "Ablehnen",
  "banner.accept": "Annehmen",
  "banner.accepted": "Du verwaltest jetzt {domain}.",
  "banner.declined": "Einladung abgelehnt.",
};

export const { useT, t } = defineMessages(en, de);

// The words of the invite banner above the inbox (InviteBanner.tsx).

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "banner.text": "Tell your friends about {host}: you get {referrer} of extra storage for every friend who joins, on us (up to {cap}). They get {referred} too.",
  "banner.cta": "Get your invite link",
  "banner.small": {
    one: "Counts once their account is {count} day old and in use.",
    other: "Counts once their account is {count} days old and in use.",
  },
  "banner.dismiss": "Dismiss",
};

const de: Translation<typeof en> = {
  "banner.text": "Erzähl deinen Freunden von {host}: Für jeden Freund, der mitmacht, bekommst du {referrer} zusätzlichen Speicher geschenkt (bis zu {cap}). Dein Freund bekommt auch {referred}.",
  "banner.cta": "Einladungslink holen",
  "banner.small": {
    one: "Zählt, sobald sein Konto {count} Tag alt ist und genutzt wird.",
    other: "Zählt, sobald sein Konto {count} Tage alt ist und genutzt wird.",
  },
  "banner.dismiss": "Schließen",
};

export const { useT } = defineMessages(en, de);

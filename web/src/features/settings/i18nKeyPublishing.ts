// The words of public key publishing (WKD, Autocrypt) in KeyPublishingSection.tsx.

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "keypub.title": "Publish your public key",
  "keypub.intro": "Help others find your public key so they can write to you encrypted.",
  "keypub.wkd": "Publish my public key in the Web Key Directory (WKD)",
  "keypub.wkdText": "Mail apps that support WKD can look up your key by your address.",
  "keypub.autocrypt": "Attach my public key to outgoing mail (Autocrypt)",
  "keypub.autocryptText": "Adds your key to the header of every message you send, so replies can be encrypted.",
  "keypub.noKey": "This only applies once you have set up an encryption key.",
} as const;

const de: Translation<typeof en> = {
  "keypub.title": "Öffentlichen Schlüssel veröffentlichen",
  "keypub.intro": "Hilf anderen, deinen öffentlichen Schlüssel zu finden, damit sie dir verschlüsselt schreiben können.",
  "keypub.wkd": "Meinen öffentlichen Schlüssel im Web Key Directory (WKD) veröffentlichen",
  "keypub.wkdText": "Mail-Apps mit WKD-Unterstützung finden deinen Schlüssel über deine Adresse.",
  "keypub.autocrypt": "Meinen öffentlichen Schlüssel an ausgehende Mails anhängen (Autocrypt)",
  "keypub.autocryptText": "Fügt deinen Schlüssel in den Kopf jeder gesendeten Nachricht ein, damit Antworten verschlüsselt werden können.",
  "keypub.noKey": "Das greift erst, wenn du einen Schlüssel für die Verschlüsselung eingerichtet hast.",
};

export const { useT, t } = defineMessages(en, de);

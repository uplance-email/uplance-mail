// The words of /help and /help/requests/:id.

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "title": "Help & support",
  "text": "Answers to common questions, and a direct line to the Uplance team.",
  "desk": "Open the support desk",

  "faq": "Common questions",
  "faq.empty": "No articles yet.",
  "guides": "Guides:",
  "guides.move": "Move your email",
  "guides.ownDomain": "Free email with your own domain",
  "guides.articles": "All guides",

  "notE2ee": "Support requests are read by the Uplance team. They are not end-to-end encrypted, so never send passwords or recovery keys.",

  "contact": "Contact support",
  "contact.text": "Describe what happened. We usually answer within a day: here, and by mail from {email} to your address.",
  "contact.subject": "Subject",
  "contact.category": "Category (optional)",
  "contact.message": "Message",
  "contact.send": "Send request",
  "contact.sent": "Request #{id} sent.",
  "contact.noAddress": "Support is not set up on this server yet.",

  "cat.": "No category",
  "cat.account": "Account and sign-in",
  "cat.mail": "Sending and receiving",
  "cat.domains": "Own domains",
  "cat.security": "Security and encryption",
  "cat.illegal_content": "Illegal content (notice)",
  "cat.other": "Something else",

  "mine": "My requests",
  "mine.empty": "You have no requests yet.",
  "mine.new": "New reply",

  "status.open": "Open",
  "status.waiting": "Answered",
  "status.solved": "Solved",
  "status.spam": "Spam",

  "mail.title": "Support by mail",
  "mail.text": "Write to us, or sign in to send a request here and follow it. Our answer comes from the support address you wrote to; reply to it to continue the request.",
  "mail.signIn": "Sign in",

  "req.back": "My requests",
  "req.you": "You",
  "req.team": "Uplance team",
  "req.reply": "Reply",
  "req.replyHint": "Your reply opens the request again.",
  "req.send": "Send reply",
  "req.sent": "Reply sent.",

  "err.subject.required": "Enter a subject.",
  "err.subject.too_long": "The subject is too long.",
  "err.message.required": "Write a message.",
  "err.message.too_long": "The message is too long (at most 20,000 characters).",
} as const;

const de: Translation<typeof en> = {
  "title": "Hilfe & Support",
  "text": "Antworten auf häufige Fragen und ein direkter Draht zum Uplance-Team.",
  "desk": "Support-Desk öffnen",

  "faq": "Häufige Fragen",
  "faq.empty": "Noch keine Artikel.",
  "guides": "Anleitungen:",
  "guides.move": "E-Mail-Umzug",
  "guides.ownDomain": "Kostenlose E-Mail mit eigener Domain",
  "guides.articles": "Alle Ratgeber",

  "notE2ee": "Support-Anfragen liest das Uplance-Team. Sie sind nicht Ende-zu-Ende-verschlüsselt, schick uns also nie Passwörter oder Wiederherstellungsschlüssel.",

  "contact": "Support kontaktieren",
  "contact.text": "Beschreib kurz, was passiert ist. Wir antworten meist innerhalb eines Tages: hier und per Mail von {email} an deine Adresse.",
  "contact.subject": "Betreff",
  "contact.category": "Kategorie (optional)",
  "contact.message": "Nachricht",
  "contact.send": "Anfrage senden",
  "contact.sent": "Anfrage #{id} gesendet.",
  "contact.noAddress": "Der Support ist auf diesem Server noch nicht eingerichtet.",

  "cat.": "Keine Kategorie",
  "cat.account": "Konto und Anmeldung",
  "cat.mail": "Senden und Empfangen",
  "cat.domains": "Eigene Domains",
  "cat.security": "Sicherheit und Verschlüsselung",
  "cat.illegal_content": "Rechtswidrige Inhalte (Meldung)",
  "cat.other": "Etwas anderes",

  "mine": "Meine Anfragen",
  "mine.empty": "Du hast noch keine Anfragen.",
  "mine.new": "Neue Antwort",

  "status.open": "Offen",
  "status.waiting": "Beantwortet",
  "status.solved": "Gelöst",
  "status.spam": "Spam",

  "mail.title": "Support per Mail",
  "mail.text": "Schreib uns, oder melde dich an, um hier eine Anfrage zu senden und zu verfolgen. Unsere Antwort kommt von der Support-Adresse, an die du geschrieben hast; antworte darauf, um die Anfrage fortzusetzen.",
  "mail.signIn": "Anmelden",

  "req.back": "Meine Anfragen",
  "req.you": "Du",
  "req.team": "Uplance-Team",
  "req.reply": "Antworten",
  "req.replyHint": "Mit deiner Antwort ist die Anfrage wieder offen.",
  "req.send": "Antwort senden",
  "req.sent": "Antwort gesendet.",

  "err.subject.required": "Gib einen Betreff ein.",
  "err.subject.too_long": "Der Betreff ist zu lang.",
  "err.message.required": "Schreib eine Nachricht.",
  "err.message.too_long": "Die Nachricht ist zu lang (höchstens 20.000 Zeichen).",
};

export const { useT, t } = defineMessages(en, de);

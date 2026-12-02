// The words of /jobs and /jobs/:slug (the public job board and the application form).

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "title": "Jobs",
  "lead": "Help us build private email. Open positions at Uplance Mail.",
  "loading": "Loading the openings…",
  "empty": "No open positions right now",
  "empty.text": "We are not hiring at the moment. Check back later.",
  "notFound": "This position does not exist or is no longer open.",
  "back": "All jobs",
  "published": "Posted {date}",

  "type.full_time": "Full-time",
  "type.part_time": "Part-time",
  "type.contract": "Contract",
  "type.internship": "Internship",
  "type.volunteer": "Volunteer",
  "place.onsite": "On-site",
  "place.hybrid": "Hybrid",
  "place.remote": "Remote",

  "apply": "Apply",
  "apply.text": "No CV upload needed: tell us about yourself and link what shows your work.",
  "f.name": "Name",
  "f.email": "Email address",
  "f.emailHint": "We only use it to confirm receipt and to reply to your application.",
  "f.links": "Links (optional)",
  "f.linksHint": "LinkedIn, GitHub, portfolio, … up to {max}. Only http(s) links.",
  "f.link": "Link {n}",
  "f.addLink": "Add link",
  "f.removeLink": "Remove link {n}",
  "f.message": "Message",
  "f.messageHint": "Why this position, and what you would bring.",
  "f.consent": "I agree that my details are processed for this application.",
  "f.website": "Website",
  "send": "Send application",

  "privacy": "We keep your application only for the hiring process and delete it at the latest 12 months after the last activity, or 6 months after a rejection. Details in our <a>privacy policy</a>.",

  "err.fields": "Please check the highlighted fields.",
  "err.name": "Please enter your name.",
  "err.email": "Please enter a valid email address.",
  "err.links": "Please enter full http(s) links, e.g. https://github.com/you.",
  "err.message": "Please write a short message.",
  "err.consent": "Please agree to the processing of your details.",
  "err.notFound": "This position is no longer open.",
  "err.rateLimited": "Too many attempts. Please wait a moment and try again.",

  "done.title": "Thank you for your application",
  "done.text": "We have received it and will get back to you by email. This can take a few days.",
  "done.back": "Back to all jobs",
} as const;

const de: Translation<typeof en> = {
  "title": "Jobs",
  "lead": "Hilf uns, private E-Mail zu bauen. Offene Stellen bei Uplance Mail.",
  "loading": "Stellen werden geladen …",
  "empty": "Gerade keine offenen Stellen",
  "empty.text": "Im Moment suchen wir niemanden. Schau später wieder vorbei.",
  "notFound": "Diese Stelle gibt es nicht oder sie ist nicht mehr offen.",
  "back": "Alle Jobs",
  "published": "Veröffentlicht am {date}",

  "type.full_time": "Vollzeit",
  "type.part_time": "Teilzeit",
  "type.contract": "Freie Mitarbeit",
  "type.internship": "Praktikum",
  "type.volunteer": "Ehrenamtlich",
  "place.onsite": "Vor Ort",
  "place.hybrid": "Hybrid",
  "place.remote": "Remote",

  "apply": "Bewerben",
  "apply.text": "Kein Lebenslauf-Upload nötig: Erzähl uns von dir und verlinke, was deine Arbeit zeigt.",
  "f.name": "Name",
  "f.email": "E-Mail-Adresse",
  "f.emailHint": "Wir nutzen sie nur für eine Eingangsbestätigung und um dir auf deine Bewerbung zu antworten.",
  "f.links": "Links (optional)",
  "f.linksHint": "LinkedIn, GitHub, Portfolio, … bis zu {max}. Nur http(s)-Links.",
  "f.link": "Link {n}",
  "f.addLink": "Link hinzufügen",
  "f.removeLink": "Link {n} entfernen",
  "f.message": "Nachricht",
  "f.messageHint": "Warum diese Stelle, und was du mitbringst.",
  "f.consent": "Ich bin einverstanden, dass meine Angaben für diese Bewerbung verarbeitet werden.",
  "f.website": "Website",
  "send": "Bewerbung senden",

  "privacy": "Wir speichern deine Bewerbung nur für das Bewerbungsverfahren und löschen sie spätestens 12 Monate nach der letzten Aktivität, nach einer Absage nach 6 Monaten. Mehr dazu in unserer <a>Datenschutzerklärung</a>.",

  "err.fields": "Bitte prüf die markierten Felder.",
  "err.name": "Bitte gib deinen Namen ein.",
  "err.email": "Bitte gib eine gültige E-Mail-Adresse ein.",
  "err.links": "Bitte gib vollständige http(s)-Links ein, z. B. https://github.com/du.",
  "err.message": "Bitte schreib eine kurze Nachricht.",
  "err.consent": "Bitte stimm der Verarbeitung deiner Angaben zu.",
  "err.notFound": "Diese Stelle ist nicht mehr offen.",
  "err.rateLimited": "Zu viele Versuche. Bitte warte kurz und versuch es dann noch mal.",

  "done.title": "Danke für deine Bewerbung",
  "done.text": "Sie ist bei uns angekommen. Wir melden uns per E-Mail bei dir, das kann ein paar Tage dauern.",
  "done.back": "Zurück zu allen Jobs",
};

export const { useT, t } = defineMessages(en, de);

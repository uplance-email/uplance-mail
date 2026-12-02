// The words of /admin/home (HomeAdminPage.tsx).

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "h.text": "The texts and sections of the public homepage. Plain text only.",
  "h.preview": "Open preview",
  "h.previewTip": "Shows the page with your unsaved changes in a new tab.",
  "h.language": "Language",
  "h.lang.de": "German",
  "h.lang.en": "English",
  "h.lang.errors": { one: "{lang} ({count} error)", other: "{lang} ({count} errors)" },
  "h.customized": "Last saved {date}.",
  "h.defaults": "Showing the built-in texts.",
  "h.reset": "Reset to default",

  "h.sections": "Sections",
  "h.sections.text": "Applies to both languages.",
  "h.sections.steps": "Steps over the 3D scene",
  "h.sections.features": "Features",
  "h.sections.status": "Server status card",
  "h.sections.community": "Community links",

  "h.hero": "Hero",
  "h.hero.title": "Title",
  "h.hero.text": "Subtitle",
  "h.hero.primary": "Primary button",
  "h.hero.primaryHint": "Leads to sign-up.",
  "h.hero.secondary": "Secondary button",
  "h.hero.secondaryHint": "Leads to sign-in.",

  "h.steps": "Steps",
  "h.steps.text": "The four stops of the 3D scene: a title and one sentence each.",
  "h.step": "Step {n}",
  "h.step.title": "Title",
  "h.step.text": "Sentence",

  "h.features": "Features",
  "h.features.text": "A title and one short line each. Up to {max}.",
  "h.feature.icon": "Icon",
  "h.feature.title": "Title",
  "h.feature.text": "Line",
  "h.feature.add": "Add feature",

  "h.links": "Community",
  "h.links.text": "Label and https link. Up to {max}.",
  "h.link.label": "Label",
  "h.link.url": "URL",
  "h.link.add": "Add link",

  "h.up": "Move up",
  "h.down": "Move down",
  "h.remove": "Remove",
  "h.save": "Save homepage",
  "h.saved": "Homepage saved.",
  "h.invalid": "Some fields are invalid. Check both languages.",
} as const;

const de: Translation<typeof en> = {
  "h.text": "Texte und Bereiche der öffentlichen Startseite. Nur reiner Text.",
  "h.preview": "Vorschau öffnen",
  "h.previewTip": "Zeigt die Seite mit deinen ungespeicherten Änderungen in einem neuen Tab.",
  "h.language": "Sprache",
  "h.lang.de": "Deutsch",
  "h.lang.en": "Englisch",
  "h.lang.errors": { one: "{lang} ({count} Fehler)", other: "{lang} ({count} Fehler)" },
  "h.customized": "Zuletzt gespeichert am {date}.",
  "h.defaults": "Es werden die eingebauten Texte angezeigt.",
  "h.reset": "Auf Standard zurücksetzen",

  "h.sections": "Bereiche",
  "h.sections.text": "Gilt für beide Sprachen.",
  "h.sections.steps": "Schritte über der 3D-Szene",
  "h.sections.features": "Funktionen",
  "h.sections.status": "Serverstatus-Karte",
  "h.sections.community": "Community-Links",

  "h.hero": "Hero",
  "h.hero.title": "Titel",
  "h.hero.text": "Untertitel",
  "h.hero.primary": "Hauptbutton",
  "h.hero.primaryHint": "Führt zur Registrierung.",
  "h.hero.secondary": "Zweiter Button",
  "h.hero.secondaryHint": "Führt zur Anmeldung.",

  "h.steps": "Schritte",
  "h.steps.text": "Die vier Stationen der 3D-Szene: je ein Titel und ein Satz.",
  "h.step": "Schritt {n}",
  "h.step.title": "Titel",
  "h.step.text": "Satz",

  "h.features": "Funktionen",
  "h.features.text": "Je ein Titel und eine kurze Zeile. Höchstens {max}.",
  "h.feature.icon": "Icon",
  "h.feature.title": "Titel",
  "h.feature.text": "Zeile",
  "h.feature.add": "Funktion hinzufügen",

  "h.links": "Community",
  "h.links.text": "Bezeichnung und https-Link. Höchstens {max}.",
  "h.link.label": "Bezeichnung",
  "h.link.url": "URL",
  "h.link.add": "Link hinzufügen",

  "h.up": "Nach oben",
  "h.down": "Nach unten",
  "h.remove": "Entfernen",
  "h.save": "Startseite speichern",
  "h.saved": "Startseite gespeichert.",
  "h.invalid": "Einige Felder sind ungültig. Prüf beide Sprachen.",
};

export const { useT } = defineMessages(en, de);

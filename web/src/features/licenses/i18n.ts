// Feature: licenses — the /licenses page (third-party components and their licences).

import { defineMessages, type Translation } from "@/i18n";

const en = {
  "licenses.title": "Licences",
  "licenses.intro": "Uplance Mail uses open-source software. These are all the components we ship, with their licences.",
  "licenses.introDetail": "The lists are made when the app is built, from what really ends up in it: the web app's JavaScript and WebAssembly, the server program and the fonts and icons. Open an entry to read its licence text.",
  "licenses.source": "Source code",
  "licenses.sourceNote": "{brand} itself is free software under the GNU Affero General Public License, version 3 (AGPL-3.0). You can get the complete source code of this server, study it, change it and run it yourself.",
  "licenses.sourceLink": "Source code on GitHub",
  "licenses.web": "Web app",
  "licenses.webNote": "Runs in your browser. Entries marked WebAssembly are Go code in the contacts and calendar component.",
  "licenses.server": "Server",
  "licenses.serverNote": "Compiled into the mail server program.",
  "licenses.assets": "Fonts and icons",
  "licenses.count": { one: "{count} component", other: "{count} components" },
  "licenses.wasm": "WebAssembly",
  "licenses.licence": "Licence",
  "licenses.homepage": "Project page",
  "licenses.unavailable": "This list could not be loaded.",
  "licenses.devNote": "The web app's list is created by the production build (vite build) and is missing in the development server.",
} as const;

const de: Translation<typeof en> = {
  "licenses.title": "Lizenzen",
  "licenses.intro": "Uplance Mail nutzt Open-Source-Software. Hier stehen alle Komponenten, die wir ausliefern, mit ihren Lizenzen.",
  "licenses.introDetail": "Die Listen entstehen beim Bauen der App aus dem, was tatsächlich darin landet: JavaScript und WebAssembly der Web-App, das Serverprogramm sowie Schriften und Icons. Öffne einen Eintrag, um den Lizenztext zu lesen.",
  "licenses.source": "Quellcode",
  "licenses.sourceNote": "{brand} selbst ist freie Software unter der GNU Affero General Public License, Version 3 (AGPL-3.0). Du kannst den vollständigen Quellcode dieses Servers bekommen, ihn lesen, ändern und selbst betreiben.",
  "licenses.sourceLink": "Quellcode auf GitHub",
  "licenses.web": "Web-App",
  "licenses.webNote": "Läuft in deinem Browser. Mit WebAssembly markierte Einträge sind Go-Code im Baustein für Kontakte und Kalender.",
  "licenses.server": "Server",
  "licenses.serverNote": "Im Mailserver-Programm enthalten.",
  "licenses.assets": "Schriften und Icons",
  "licenses.count": { one: "{count} Komponente", other: "{count} Komponenten" },
  "licenses.wasm": "WebAssembly",
  "licenses.licence": "Lizenz",
  "licenses.homepage": "Projektseite",
  "licenses.unavailable": "Diese Liste konnte nicht geladen werden.",
  "licenses.devNote": "Die Liste der Web-App entsteht beim Produktions-Build (vite build) und fehlt im Entwicklungsserver.",
};

export const { useT, t } = defineMessages(en, de);

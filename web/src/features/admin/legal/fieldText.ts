// The server's field messages for the operator data and the transparency
// report (internal/legal) are English; the German admin shows them in
// German. Unknown messages pass through unchanged.

const DE: Record<string, string> = {
  "Invalid characters": "Ungültige Zeichen",
  "Plain text only (no < or >)": "Nur einfacher Text (ohne < oder >)",
  "One line of plain text": "Eine Zeile einfacher Text",
  "Enter a plain email address": "Gib eine einfache E-Mail-Adresse ein",
  "Digits, spaces and + ( ) / - only": "Nur Ziffern, Leerzeichen und + ( ) / -",
  "Use the format DE123456789": "Format: DE123456789",
  "Enter an https:// link": "Gib einen https://-Link ein",
  "Required for a complete address": "Für eine vollständige Anschrift nötig",
  "An email address or an https:// address": "Eine E-Mail-Adresse oder eine https://-Adresse",
  "Use the format YYYY-MM-DD": "Format: JJJJ-MM-TT",
  "Must not be in the future": "Darf nicht in der Zukunft liegen",
  "Required for the canary statement": "Für die Canary-Erklärung nötig",
  "Out of range": "Außerhalb des erlaubten Bereichs",
  "Between 0 and the number received": "Zwischen 0 und der Zahl der erhaltenen Anfragen",
};

/** One field message in the admin's language. */
export function fieldText(message: string, locale: string): string {
  if (locale !== "de") return message;
  const m = /^At most (\d+) characters$/.exec(message);
  if (m) return `Höchstens ${m[1]} Zeichen`;
  return DE[message] ?? message;
}

/** All field messages of a 422 answer in the admin's language. */
export function fieldTexts(fields: Record<string, string>, locale: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(fields)) out[k] = fieldText(v, locale);
  return out;
}

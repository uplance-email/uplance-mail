// Account numbers: 34 characters of Crockford base32 (0-9, A-Z without I, L,
// O, U). The server stores and sends the canonical form (uppercase, no
// spaces); people see it in groups of five.

const ALPHABET = /^[0-9A-HJKMNP-TV-Z]{34}$/;

/** "ABCDE FGHJK … WXYZ": groups of five, the last one of four. */
export function formatAccountNumber(n: string): string {
  const s = normalizeAccountNumber(n);
  return (s.match(/.{1,5}/g) ?? []).join(" ");
}

/** What someone typed or pasted, as the server expects it: uppercase, no spaces or dashes, I/L→1, O→0. */
export function normalizeAccountNumber(s: string): string {
  return s.toUpperCase().replace(/[\s-]+/g, "").replace(/[IL]/g, "1").replace(/O/g, "0");
}

/** True for a complete account number in any of the forms people write it. */
export function looksLikeAccountNumber(s: string): boolean {
  return !s.includes("@") && ALPHABET.test(normalizeAccountNumber(s));
}

/** "••••• ••••• … WXYZ": only the last group shows. */
export function maskAccountNumber(n: string): string {
  const groups = formatAccountNumber(n).split(" ");
  return groups.map((g, i) => (i === groups.length - 1 ? g : "•".repeat(g.length))).join(" ");
}

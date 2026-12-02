// The plain-text format of help articles (FaqBody.tsx).

export type FaqBlock = { kind: "p" | "list"; lines: string[] };

/**
 * Splits an article into paragraphs and lists: paragraphs are split by blank
 * lines; a run of lines starting with "- " (or "* ", "• ") is a list, also
 * inside a paragraph (a lead-in line directly above it, text directly below).
 */
export function faqBlocks(text: string): FaqBlock[] {
  const out: FaqBlock[] = [];
  for (const para of text.replace(/\r\n?/g, "\n").split(/\n\s*\n/)) {
    let cur: FaqBlock | null = null;
    for (const raw of para.split("\n")) {
      const line = raw.trim();
      if (!line) continue;
      const item = /^[-*•] /.test(line);
      const kind = item ? "list" : "p";
      if (!cur || cur.kind !== kind) {
        cur = { kind, lines: [] };
        out.push(cur);
      }
      cur.lines.push(item ? line.slice(2).trim() : line);
    }
  }
  return out;
}

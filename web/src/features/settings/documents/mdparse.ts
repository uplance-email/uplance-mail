// A small Markdown reader for the documents the team signs (Markdown.tsx
// renders it). It knows what those documents use: headings, paragraphs,
// lists, tables, quotes, code, rules, bold, italic, inline code and links.
// It makes plain data, never HTML: React escapes every text, and HTML in the
// source shows as the characters it is (help articles: help/faqtext.ts).

export type Inline =
  | { t: "text"; v: string }
  | { t: "code"; v: string }
  | { t: "strong" | "em"; c: Inline[] }
  | { t: "link"; href: string; c: Inline[] };

export type Align = "left" | "center" | "right" | null;

export type Block =
  | { t: "h"; level: number; c: Inline[] }
  | { t: "p"; c: Inline[] }
  | { t: "hr" }
  | { t: "list"; ordered: boolean; start: number; items: Inline[][] }
  | { t: "quote"; c: Block[] }
  | { t: "code"; v: string }
  | { t: "table"; align: Align[]; head: Inline[][]; rows: Inline[][][] };

const ESCAPABLE = /[\\`*_{}[\]()#+\-.!|>~<]/;

/** Where the single-character emphasis that opens at i closes, or -1. */
function closeEm(s: string, ch: string, from: number): number {
  if (from >= s.length || /\s/.test(s[from])) return -1;
  for (let j = from + 1; j < s.length; j++) {
    if (s[j] === "\\") { j++; continue; }
    if (s[j] === ch && s[j + 1] !== ch && !/\s/.test(s[j - 1]) && (ch !== "_" || !/\w/.test(s[j + 1] ?? ""))) return j;
  }
  return -1;
}

/**
 * The link that starts at s[i] ("[text](url)"): its text, its URL and its
 * length, or null. The URL has no spaces and may hold balanced parentheses
 * ("https://de.wikipedia.org/wiki/Brief_(Post)"); it ends at the ")" that
 * closes the one after "]".
 */
function readLink(s: string, i: number): { text: string; url: string; end: number } | null {
  const close = s.indexOf("]", i + 1);
  if (close <= i + 1 || s[close + 1] !== "(") return null;
  let depth = 0;
  for (let j = close + 2; j < s.length; j++) {
    const ch = s[j];
    if (/\s/.test(ch)) return null;
    if (ch === "\\" && j + 1 < s.length) { j++; continue; }
    if (ch === "(") depth++;
    else if (ch === ")") {
      if (depth === 0) return j > close + 2 ? { text: s.slice(i + 1, close), url: s.slice(close + 2, j), end: j + 1 } : null;
      depth--;
    }
  }
  return null;
}

/** Only web and mail links become links; anything else stays text. */
export function safeHref(href: string): string | null {
  return /^(https?:\/\/|mailto:)/i.test(href) ? href : null;
}

export function parseInline(s: string): Inline[] {
  const out: Inline[] = [];
  let text = "";
  const flush = () => {
    if (text) out.push({ t: "text", v: text });
    text = "";
  };
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === "\\" && i + 1 < s.length && ESCAPABLE.test(s[i + 1])) {
      text += s[i + 1];
      i += 2;
      continue;
    }
    if (ch === "`") {
      const j = s.indexOf("`", i + 1);
      if (j > i + 1) {
        flush();
        out.push({ t: "code", v: s.slice(i + 1, j) });
        i = j + 1;
        continue;
      }
    }
    if ((ch === "*" || ch === "_") && s[i + 1] === ch && !/\s/.test(s[i + 2] ?? " ")) {
      const j = s.indexOf(ch + ch, i + 3);
      if (j > 0 && !/\s/.test(s[j - 1])) {
        flush();
        out.push({ t: "strong", c: parseInline(s.slice(i + 2, j)) });
        i = j + 2;
        continue;
      }
    }
    if ((ch === "*" || ch === "_") && s[i + 1] !== ch && !(ch === "_" && i > 0 && /\w/.test(s[i - 1]))) {
      const j = closeEm(s, ch, i + 1);
      if (j > 0) {
        flush();
        out.push({ t: "em", c: parseInline(s.slice(i + 1, j)) });
        i = j + 1;
        continue;
      }
    }
    if (ch === "[") {
      const m = readLink(s, i);
      if (m) {
        flush();
        const href = safeHref(m.url);
        if (href) out.push({ t: "link", href, c: parseInline(m.text) });
        else out.push(...parseInline(m.text));
        i = m.end;
        continue;
      }
    }
    text += ch;
    i++;
  }
  flush();
  return out;
}

const RE_FENCE = /^\s{0,3}(```|~~~)/;
const RE_HEADING = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
const RE_HR = /^\s{0,3}([-*_])(\s*\1){2,}\s*$/;
const RE_ITEM = /^(\s*)([-*+•]|(\d{1,9})[.)])\s+(.*)$/;
const RE_TABLE_SEP = /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/;
const RE_QUOTE = /^\s{0,3}>\s?(.*)$/;

function cells(line: string): string[] {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
  const out: string[] = [];
  let cur = "";
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\\" && s[i + 1] === "|") { cur += "\\|"; i++; continue; }
    if (s[i] === "|") { out.push(cur.trim()); cur = ""; continue; }
    cur += s[i];
  }
  out.push(cur.trim());
  return out;
}

function isTableStart(lines: string[], i: number): boolean {
  return lines[i].includes("|") && i + 1 < lines.length && lines[i + 1].includes("-") && RE_TABLE_SEP.test(lines[i + 1]);
}

function startsBlock(lines: string[], i: number): boolean {
  const l = lines[i];
  return RE_FENCE.test(l) || RE_HEADING.test(l) || RE_HR.test(l) || RE_ITEM.test(l) || RE_QUOTE.test(l) || isTableStart(lines, i);
}

/** A paragraph's lines: joined by spaces, a hard break (two spaces or "\" at the end) kept as "\n". */
function joinLines(ls: string[]): string {
  return ls.map((l, k) => {
    const last = k === ls.length - 1;
    if (!last && / {2,}$/.test(l)) return l.trimEnd() + "\n";
    if (!last && /\\$/.test(l)) return l.slice(0, -1).trimEnd() + "\n";
    return last ? l.trim() : l.trim() + " ";
  }).join("").trim();
}

export function parseMarkdown(src: string): Block[] {
  const lines = src.replace(/\r\n?/g, "\n").split("\n");
  const out: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }

    const fence = RE_FENCE.exec(line);
    if (fence) {
      const body: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trimStart().startsWith(fence[1])) body.push(lines[i++]);
      i++;
      out.push({ t: "code", v: body.join("\n") });
      continue;
    }
    const h = RE_HEADING.exec(line);
    if (h) {
      out.push({ t: "h", level: h[1].length, c: parseInline(h[2]) });
      i++;
      continue;
    }
    if (RE_HR.test(line)) {
      out.push({ t: "hr" });
      i++;
      continue;
    }
    if (isTableStart(lines, i)) {
      const head = cells(line);
      const align: Align[] = cells(lines[i + 1]).map(c => {
        const l = c.startsWith(":"), r = c.endsWith(":");
        return l && r ? "center" : r ? "right" : l ? "left" : null;
      });
      i += 2;
      const rows: Inline[][][] = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        const row = cells(lines[i++]);
        rows.push(head.map((_, k) => parseInline(row[k] ?? "")));
      }
      out.push({ t: "table", align: head.map((_, k) => align[k] ?? null), head: head.map(parseInline), rows });
      continue;
    }
    if (RE_QUOTE.test(line)) {
      const body: string[] = [];
      while (i < lines.length && lines[i].trim()) {
        const q = RE_QUOTE.exec(lines[i]);
        body.push(q ? q[1] : lines[i]);
        i++;
      }
      out.push({ t: "quote", c: parseMarkdown(body.join("\n")) });
      continue;
    }
    const item = RE_ITEM.exec(line);
    if (item) {
      const ordered = item[3] !== undefined;
      const start = ordered ? Number(item[3]) : 1;
      const items: string[][] = [];
      while (i < lines.length) {
        const m = RE_ITEM.exec(lines[i]);
        if (m && (m[3] !== undefined) === ordered) {
          items.push([m[4]]);
          i++;
          continue;
        }
        if (m) break; // the other kind of list starts
        if (lines[i].trim() && /^\s+/.test(lines[i]) && items.length) {
          items[items.length - 1].push(lines[i]); // a continuation line
          i++;
          continue;
        }
        // A blank line between items keeps the list going.
        if (!lines[i].trim() && i + 1 < lines.length) {
          const next = RE_ITEM.exec(lines[i + 1]);
          if (next && (next[3] !== undefined) === ordered) { i++; continue; }
        }
        break;
      }
      out.push({ t: "list", ordered, start, items: items.map(ls => parseInline(joinLines(ls))) });
      continue;
    }
    const para: string[] = [line];
    i++;
    while (i < lines.length && lines[i].trim() && !startsBlock(lines, i)) para.push(lines[i++]);
    out.push({ t: "p", c: parseInline(joinLines(para)) });
  }
  return out;
}

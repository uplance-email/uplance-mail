// A small RFC 5322 / MIME message builder for the browser (docs/E2EE.md,
// stage B drafts): multipart/mixed, /alternative and /related, base64
// attachments, quoted-printable text, RFC 2047 headers, CRLF line ends.
// No imports, so web/scripts/mail-check.mjs can run it in Node.

export type MimeAddress = { name?: string; email: string };

export type MimeAttachment = {
  filename: string;
  contentType: string;
  data: Uint8Array;
  /** Content-ID without brackets; with inline, the HTML refers to it as cid:. */
  contentId?: string;
  inline?: boolean;
};

export type MimeMessage = {
  from: MimeAddress;
  to?: MimeAddress[];
  cc?: MimeAddress[];
  /** Kept in drafts only. */
  bcc?: MimeAddress[];
  replyTo?: MimeAddress[];
  subject?: string;
  date?: Date;
  /** Without brackets. */
  messageId?: string;
  inReplyTo?: string;
  references?: string[];
  text?: string;
  html?: string;
  attachments?: MimeAttachment[];
  /** Extra headers (ASCII names; values are encoded when needed). */
  headers?: Record<string, string>;
  /**
   * The inner part of an encrypted message (docs/E2EE.md, stage C): the root
   * Content-Type gets protected-headers="v1", so readers take Subject, From,
   * To, Cc, Date and the ids from these (protected) headers.
   */
  protectedHeaders?: boolean;
};

const CRLF = "\r\n";
const enc = new TextEncoder();

/** The message as UTF-8 bytes (the MIME itself is 7-bit ASCII). */
export function buildMimeBytes(m: MimeMessage): Uint8Array {
  return enc.encode(buildMime(m));
}

/** The message as a string with CRLF line ends. */
export function buildMime(m: MimeMessage): string {
  const h: string[] = [];
  h.push(header("Date", formatDate(m.date ?? new Date())));
  h.push(header("From", formatAddresses([m.from])));
  if (m.to?.length) h.push(header("To", formatAddresses(m.to)));
  if (m.cc?.length) h.push(header("Cc", formatAddresses(m.cc)));
  if (m.bcc?.length) h.push(header("Bcc", formatAddresses(m.bcc)));
  if (m.replyTo?.length) h.push(header("Reply-To", formatAddresses(m.replyTo)));
  h.push(header("Subject", encodeWords(m.subject ?? "")));
  if (m.messageId) h.push(header("Message-ID", `<${m.messageId}>`));
  if (m.inReplyTo) h.push(header("In-Reply-To", `<${m.inReplyTo}>`));
  if (m.references?.length) h.push(header("References", m.references.map(r => `<${r}>`).join(" ")));
  for (const [k, v] of Object.entries(m.headers ?? {})) {
    if (/^[\x21-\x39\x3b-\x7e]+$/.test(k)) h.push(header(k, encodeWords(v)));
  }
  h.push("MIME-Version: 1.0");
  return h.join(CRLF) + CRLF + bodyPart(m);
}

// ── structure ──────────────────────────────────────────────────────────────

/** A part: its headers (without the final blank line) and its body. */
type Part = { headers: string[]; body: string };

function bodyPart(m: MimeMessage): string {
  const atts = m.attachments ?? [];
  const inline = m.html ? atts.filter(a => a.inline && a.contentId) : [];
  const files = atts.filter(a => !inline.includes(a));

  const text = m.text ?? "";
  let part: Part;
  if (m.html && text) part = multipart("alternative", [textPart("plain", text), textPart("html", m.html)]);
  else if (m.html) part = textPart("html", m.html);
  else part = textPart("plain", text);

  if (inline.length) part = multipart("related", [part, ...inline.map(attachmentPart)]);
  if (files.length) part = multipart("mixed", [part, ...files.map(attachmentPart)]);
  if (m.protectedHeaders) part.headers[0] += ";" + CRLF + ' protected-headers="v1"';
  return renderPart(part);
}

function renderPart(p: Part): string {
  return p.headers.join(CRLF) + CRLF + CRLF + p.body;
}

function multipart(kind: "mixed" | "alternative" | "related", parts: Part[]): Part {
  const b = boundary();
  const type = kind === "related" ? `multipart/related; type="${partType(parts[0])}"` : `multipart/${kind}`;
  let body = "";
  for (const p of parts) body += `--${b}${CRLF}${renderPart(p)}${CRLF}`;
  body += `--${b}--${CRLF}`;
  return { headers: [header("Content-Type", `${type}; boundary="${b}"`)], body };
}

function partType(p: Part): string {
  const ct = p.headers.find(h => /^content-type:/i.test(h)) ?? "";
  return ct.replace(/^content-type:\s*/i, "").split(";")[0].trim();
}

function textPart(sub: "plain" | "html", s: string): Part {
  return {
    headers: [`Content-Type: text/${sub}; charset=utf-8`, "Content-Transfer-Encoding: quoted-printable"],
    body: quotedPrintable(s),
  };
}

function attachmentPart(a: MimeAttachment): Part {
  const ct = /^[\w.+-]+\/[\w.+-]+$/.test(a.contentType) ? a.contentType.toLowerCase() : "application/octet-stream";
  const name = a.filename || "attachment";
  const headers = [
    header("Content-Type", `${ct}; ${paramValue("name", name, true)}`),
    "Content-Transfer-Encoding: base64",
    header("Content-Disposition", `${a.inline ? "inline" : "attachment"}; ${paramValue("filename", name, false)}`),
  ];
  if (a.contentId) headers.push(header("Content-ID", `<${a.contentId.replace(/[<>\s]/g, "")}>`));
  return { headers, body: base64Lines(a.data) };
}

/**
 * A parameter: quoted ASCII, else RFC 2231 (filename*=utf-8''…); for the
 * legacy name= of Content-Type an RFC 2047 word, which most readers expect.
 */
function paramValue(key: string, value: string, legacy: boolean): string {
  const clean = value.replace(/[\r\n]/g, " ");
  if (/^[\x20-\x7e]*$/.test(clean)) return `${key}="${clean.replace(/[\\"]/g, "\\$&")}"`;
  if (legacy) return `${key}="${encodeWords(clean)}"`;
  const pct = Array.from(enc.encode(clean), b =>
    /[A-Za-z0-9!#$&+\-.^_`|~]/.test(String.fromCharCode(b)) ? String.fromCharCode(b) : "%" + b.toString(16).toUpperCase().padStart(2, "0"),
  ).join("");
  return `${key}*=utf-8''${pct}`;
}

function boundary(): string {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return "=_uplance_" + Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
}

// ── headers ────────────────────────────────────────────────────────────────

/** "Name: value", folded at spaces to lines of at most 78 characters. */
export function headerField(name: string, value: string): string {
  return header(name, value);
}

function header(name: string, value: string): string {
  const v = value.replace(/[\r\n]+/g, " ");
  const words = v.split(" ");
  const lines: string[] = [];
  let line = name + ":";
  for (const w of words) {
    if (line.length + 1 + w.length > 78 && line.length > name.length + 1) {
      lines.push(line);
      line = "";
    }
    line += " " + w;
  }
  lines.push(line);
  return lines.join(CRLF);
}

/**
 * RFC 2047: the text as is when it is printable ASCII, else UTF-8 "B"
 * encoded words (never splitting a character) short enough that a folded
 * header line with one stays within 76 characters, separated by spaces
 * (header() folds there).
 */
export function encodeWords(s: string): string {
  if (/^[\x20-\x7e]*$/.test(s) && !s.includes("=?")) return s;
  const words: string[] = [];
  let chunk: number[] = [];
  for (const ch of s) {
    const bytes = Array.from(enc.encode(ch));
    if (chunk.length + bytes.length > 39) {
      words.push(bWord(chunk));
      chunk = [];
    }
    chunk.push(...bytes);
  }
  if (chunk.length) words.push(bWord(chunk));
  return words.join(" ");
}

function bWord(bytes: number[]): string {
  return `=?UTF-8?B?${toBase64(new Uint8Array(bytes))}?=`;
}

/** Address list for To, Cc, …: names quoted or encoded as needed. */
export function formatAddresses(list: MimeAddress[]): string {
  return list.filter(a => a.email).map(a => {
    const email = a.email.replace(/[\s<>",;]/g, "");
    const name = (a.name ?? "").replace(/[\r\n]/g, " ").trim();
    if (!name) return email;
    if (!/^[\x20-\x7e]*$/.test(name)) return `${encodeWords(name)} <${email}>`;
    if (/^[\w!#$%&'*+\-/=?^`{|}~ ]+$/.test(name)) return `${name} <${email}>`;
    return `"${name.replace(/[\\"]/g, "\\$&")}" <${email}>`;
  }).join(", ");
}

const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** RFC 5322 date in UTC: "Thu, 26 Nov 2026 10:00:00 +0000". */
export function formatDate(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${DAYS[d.getUTCDay()]}, ${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} ` +
    `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} +0000`;
}

/** A new Message-ID (without brackets) at the sender's domain. */
export function newMessageId(fromEmail: string): string {
  const domain = fromEmail.split("@")[1]?.replace(/[^\w.-]/g, "") || "localhost";
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return `${Array.from(b, x => x.toString(16).padStart(2, "0")).join("")}@${domain}`;
}

// ── encodings ──────────────────────────────────────────────────────────────

/** Quoted-printable of the UTF-8 text, CRLF line ends, lines ≤ 76. */
export function quotedPrintable(s: string): string {
  const out: string[] = [];
  for (const line of s.replace(/\r\n?/g, "\n").split("\n")) {
    const bytes = enc.encode(line);
    let cur = "";
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      const last = i === bytes.length - 1;
      let t: string;
      if ((b === 0x20 || b === 0x09) && !last) t = String.fromCharCode(b);
      else if (b >= 33 && b <= 126 && b !== 61) t = String.fromCharCode(b);
      else t = "=" + b.toString(16).toUpperCase().padStart(2, "0");
      // A leading "." could be taken for the end of an SMTP message.
      if (cur === "" && b === 0x2e) t = "=2E";
      if (cur.length + t.length > 75) {
        out.push(cur + "=");
        cur = "";
      }
      cur += t;
    }
    out.push(cur);
  }
  return out.join(CRLF) + CRLF;
}

function base64Lines(data: Uint8Array): string {
  const b = toBase64(data);
  let out = "";
  for (let i = 0; i < b.length; i += 76) out += b.slice(i, i + 76) + CRLF;
  return out;
}

/** Standard base64 of bytes. */
export function toBase64(data: Uint8Array): string {
  let s = "";
  for (let i = 0; i < data.length; i += 0x8000) s += String.fromCharCode(...data.subarray(i, i + 0x8000));
  return btoa(s);
}

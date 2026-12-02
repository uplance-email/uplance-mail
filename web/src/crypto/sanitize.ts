// The browser's sanitizer for mail HTML (docs/E2EE.md, stage B): a strict
// DOMPurify allow-list. No scripts, frames, objects, forms or event
// handlers; CSS without @import, @font-face, positioning or anything that
// loads (url(), image-set(), cross-fade() …: cleanCss); remote images never
// reach the message frame: each one is held back as a placeholder that
// names its index in remoteUrls (data-remote="<i>"), and only when the
// reader allows images does the app page fetch them through the image proxy
// with its own session and put them in as data: URLs (withRemoteImages,
// clientmsg.ts loadRemoteImages); tracking pixels dropped; tracking
// parameters removed from links; links open in a new tab without referrer;
// cid: references resolved to the message's own parts. The result is still
// shown in a sandboxed iframe without scripts, whose own CSP allows images
// from data: only (util.ts frameDocument). Mirrors internal/webmail/sanitize.go.
//
// HTML from outside that lands in the app's own document (quoted replies and
// forwards, signatures, pasted HTML) goes through sanitizeQuoteHtml, a
// stricter profile: there CSS would restyle the whole app, and its requests
// carry the session cookie. So no <style>, no class or id, and inline styles
// only from a short list of properties with plain values.
//
// Trusted Types (lib/tt.ts): this module owns the policies uplance-quote
// (sanitizeQuoteHtml's output for the app's own document: trustedQuoteHtml)
// and uplance-parse (DOMParser input; the document is inert: parseInert).
// Only imports dompurify and lib/tt.ts, so web/scripts/mail-check.mjs can
// run it in Node.

import DOMPurify, { type Config, type DOMPurify as Purifier } from "dompurify";
import { htmlPolicy, type SafeHTML } from "../lib/tt.ts";

const quotePolicy = htmlPolicy("uplance-quote");
const parsePolicy = htmlPolicy("uplance-parse");

/**
 * An inert document of html (DOMParser): nothing in it runs or loads. Use it
 * to read or rewrite HTML; what goes back into the page goes through the
 * sanitizer. parser: jsdom's in mail-check.mjs.
 */
export function parseInert(html: string, parser?: DOMParser): Document {
  if (parser) return parser.parseFromString(html, "text/html");
  return new DOMParser().parseFromString(parsePolicy(html) as unknown as string, "text/html");
}

export type SanitizeOptions = {
  /** Content-ID (without brackets, any case) → URL of the inline part (data: or blob:). */
  cid?: (id: string) => string | undefined;
  /**
   * Milliseconds sanitizing may take; past them it stops and throws
   * SanitizeTimeout (the caller shows the text instead). DOMPurify runs on
   * the main thread, so a crafted mail must not hold it for long. No limit
   * when unset.
   */
  budgetMs?: number;
};

/**
 * The budget the app gives sanitizing a message from outside (reader,
 * protected message page, quoting): past it, the text is shown or quoted.
 */
export const SANITIZE_BUDGET_MS = 1500;

/** sanitizeMailHtml or sanitizeQuoteHtml ran past opts.budgetMs. */
export class SanitizeTimeout extends Error {
  constructor() {
    super("sanitizing took too long");
    this.name = "SanitizeTimeout";
  }
}

/**
 * remoteUrls: the remote images held back, each once, in order; an <img
 * data-remote="i"> placeholder stands for remoteUrls[i].
 */
export type Sanitized = { html: string; blockedImages: number; remoteUrls: string[] };

/** At most this many distinct remote images get an index (mirrors the server). */
export const MAX_REMOTE_URLS = 500;

const TAGS = [
  "a", "abbr", "address", "b", "bdi", "bdo", "big", "blockquote", "br", "caption", "center", "cite", "code", "col",
  "colgroup", "dd", "del", "dfn", "div", "dl", "dt", "em", "font", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img",
  "ins", "kbd", "li", "mark", "ol", "p", "pre", "q", "s", "samp", "small", "span", "strike", "strong", "style", "sub",
  "sup", "table", "tbody", "td", "tfoot", "th", "thead", "tr", "tt", "u", "ul", "var", "wbr",
];

const ATTRS = [
  "href", "src", "alt", "title", "width", "height", "align", "valign", "bgcolor", "color", "border", "cellpadding",
  "cellspacing", "colspan", "rowspan", "style", "dir", "lang", "face", "size", "start", "type", "class", "span", "nowrap",
];

const CONFIG: Config = {
  ALLOWED_TAGS: TAGS,
  ALLOWED_ATTR: ATTRS,
  ALLOW_DATA_ATTR: false,
  ALLOW_ARIA_ATTR: false,
  // DOMPurify's own URI check stays; the hook below narrows links to
  // http(s), mailto and fragments, and images to cid:, data: and http(s).
  ALLOW_UNKNOWN_PROTOCOLS: false,
  FORBID_TAGS: ["script", "iframe", "frame", "frameset", "object", "embed", "applet", "form", "input", "button", "textarea",
    "select", "option", "link", "meta", "base", "svg", "math", "audio", "video", "source", "template", "noscript"],
  FORCE_BODY: true,
  WHOLE_DOCUMENT: false,
  RETURN_TRUSTED_TYPE: false,
};

/** Elements nested deeper than this lose their tags (their content stays). */
export const MAX_HTML_DEPTH = 100;

const VOID_TAGS = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "keygen", "link", "meta", "param", "source", "track", "wbr"]);
const RAW_TEXT = new Set(["script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript", "plaintext"]);

/** s with A-Z lower-cased and nothing else: the same length, so an index into it is one into s. */
export function asciiLower(s: string): string {
  return s.replace(/[A-Z]+/g, c => c.toLowerCase());
}

const isLetter = (c: number) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
/** The HTML tokenizer's whitespace: tab, LF, FF, CR, space. */
const isHtmlSpace = (c: number) => c === 32 || c === 10 || c === 9 || c === 13 || c === 12;

/**
 * Where the tag whose name ends at i ends (just after its ">"), read as the
 * browser's tokenizer does: a quote only opens an attribute value (after an
 * attribute name and "="), anywhere else it is an ordinary character. -1
 * when the tag never ends: a browser drops the rest of the document as part
 * of it. One forward pass, no backtracking.
 */
function tagEnd(html: string, i: number): number {
  const n = html.length;
  let named = false; // in an attribute's name, or in the whitespace after it
  for (; i < n; i++) {
    const c = html.charCodeAt(i);
    if (c === 62) return i + 1; // >
    if (c === 61 && named) { // = after a name: the value
      i++;
      while (i < n && isHtmlSpace(html.charCodeAt(i))) i++;
      const q = html.charCodeAt(i);
      if (q === 34 || q === 39) {
        i = html.indexOf(q === 34 ? '"' : "'", i + 1);
        if (i < 0) return -1;
      } else {
        while (i < n && !isHtmlSpace(html.charCodeAt(i)) && html.charCodeAt(i) !== 62) i++;
        i--; // whitespace or ">" is read again
      }
      named = false;
    } else if (c === 47) named = false; // /
    else if (!isHtmlSpace(c)) named = true;
  }
  return -1;
}

/**
 * Flattens HTML nested deeper than max: the tags of elements beyond it are
 * dropped, their text kept. One forward pass over the string (linear: no
 * regular expression that could backtrack), before DOMPurify (which takes
 * seconds on 50,000 nested elements); it only ever removes tags, and
 * DOMPurify still sanitizes what is left.
 */
export function flattenDeepHtml(html: string, max = MAX_HTML_DEPTH): string {
  // Cheap test first: mail that is not deep comes back as it was.
  let opens = 0;
  for (let i = html.indexOf("<"); i >= 0 && opens <= max; i = html.indexOf("<", i + 1)) if (isLetter(html.charCodeAt(i + 1))) opens++;
  if (opens <= max) return html;
  const lower = asciiLower(html);
  const n = html.length;
  const stack: { name: string; kept: boolean }[] = [];
  const unclosed = new Set<string>(); // raw-text elements with no end tag after some point
  let depth = 0;
  let out = "";
  let last = 0;
  for (let i = html.indexOf("<"); i >= 0; i = html.indexOf("<", i)) {
    if (html.startsWith("<!--", i)) {
      const end = html.indexOf("-->", i + 4);
      if (end < 0) break; // the rest is a comment
      i = end + 3;
      continue;
    }
    const close = html.charCodeAt(i + 1) === 47;
    const start = close ? i + 2 : i + 1;
    if (!isLetter(html.charCodeAt(start))) {
      i++;
      continue;
    }
    let nameEnd = start + 1;
    for (let c = html.charCodeAt(nameEnd); nameEnd < n && !isHtmlSpace(c) && c !== 47 && c !== 62; c = html.charCodeAt(++nameEnd));
    const end = tagEnd(html, nameEnd);
    if (end < 0) break; // a tag that never ends: the browser drops the rest
    const name = lower.slice(start, nameEnd);
    let keep = true;
    if (close) {
      // The nearest open element of that name (a stray end tag stays for DOMPurify).
      let at = stack.length - 1;
      while (at >= 0 && at >= stack.length - 256 && stack[at].name !== name) at--;
      if (at >= 0 && stack[at].name === name) {
        keep = stack[at].kept;
        for (const s of stack.splice(at)) if (s.kept) depth--;
      }
    } else if (!VOID_TAGS.has(name)) {
      // "/>" does not close an HTML element (<div/> opens a div that stays
      // open): counted like <div>, or 300,000 of them nest beyond the cap.
      keep = depth < max;
      stack.push({ name, kept: keep });
      if (keep) depth++;
      if (RAW_TEXT.has(name) && !unclosed.has(name)) {
        // Their content is text, not tags: skip to the end tag.
        const endTag = lower.indexOf("</" + name, end);
        if (endTag >= 0) {
          out += html.slice(last, keep ? end : i);
          last = keep ? end : endTag;
          i = endTag;
          continue;
        }
        unclosed.add(name);
      }
    }
    if (!keep) {
      out += html.slice(last, i);
      last = end;
    }
    i = end;
  }
  return out + html.slice(last);
}

/**
 * Sanitizes mail HTML. purify: a DOMPurify instance bound to a window (the
 * page's by default; mail-check.mjs passes one on jsdom). HTML nested
 * deeper than MAX_HTML_DEPTH is flattened first. Throws SanitizeTimeout
 * past opts.budgetMs.
 */
export function sanitizeMailHtml(html: string, opts: SanitizeOptions = {}, purify: Purifier = DOMPurify): Sanitized {
  const deadline = opts.budgetMs === undefined ? Infinity : performance.now() + opts.budgetMs;
  html = flattenDeepHtml(html);
  if (performance.now() > deadline) throw new SanitizeTimeout();
  let blocked = 0;
  let nodes = 0;
  const remoteUrls = new Map<string, number>();
  const elementHook = (node: Node, data: { tagName: string }) => {
    // Called for every node: the clock is read every 256th.
    if ((++nodes & 255) === 0 && performance.now() > deadline) throw new SanitizeTimeout();
    if (data.tagName === "style" && node.textContent !== null) node.textContent = cleanCss(node.textContent, true);
  };
  const attrHook = (node: Element) => {
    if (node.hasAttribute("style")) {
      const css = cleanCss(node.getAttribute("style") ?? "", false);
      if (css) node.setAttribute("style", css);
      else node.removeAttribute("style");
    }
    const tag = node.tagName.toLowerCase();
    if (tag === "a") {
      const href = (node.getAttribute("href") ?? "").trim();
      if (/^https?:/i.test(href)) node.setAttribute("href", stripTracking(href));
      else if (!/^(mailto:|#)/i.test(href)) node.removeAttribute("href");
      node.setAttribute("target", "_blank");
      node.setAttribute("rel", "noopener noreferrer");
      return;
    }
    if (tag !== "img") return;
    node.removeAttribute("srcset");
    const src = (node.getAttribute("src") ?? "").trim();
    if (/^cid:/i.test(src)) {
      const url = opts.cid?.(cidOf(src));
      if (url) node.setAttribute("src", url);
      else node.removeAttribute("src");
      return;
    }
    if (/^(data:image\/|blob:)/i.test(src)) return;
    if (!/^https?:/i.test(src)) {
      node.removeAttribute("src");
      return;
    }
    if (isTrackingPixel(node, src)) {
      node.parentNode?.removeChild(node);
      return;
    }
    // Never a remote URL in the frame: a placeholder that names its index.
    blocked++;
    let i = remoteUrls.get(src);
    if (i === undefined && remoteUrls.size < MAX_REMOTE_URLS) remoteUrls.set(src, (i = remoteUrls.size));
    node.removeAttribute("src");
    node.setAttribute("data-remote", i === undefined ? "x" : String(i));
  };
  purify.addHook("uponSanitizeElement", elementHook as never);
  purify.addHook("afterSanitizeAttributes", attrHook as never);
  try {
    const out = purify.sanitize(html, CONFIG) as unknown as string;
    return { html: out, blockedImages: blocked, remoteUrls: [...remoteUrls.keys()] };
  } finally {
    purify.removeHook("afterSanitizeAttributes", attrHook as never);
    purify.removeHook("uponSanitizeElement", elementHook as never);
  }
}

function cidOf(src: string): string {
  let id = src.slice(4).trim();
  try {
    id = decodeURIComponent(id);
  } catch {
    // keep as is
  }
  return id.replace(/^<|>$/g, "").toLowerCase();
}

/**
 * The sanitized HTML (sanitizeMailHtml, or the server's: the same
 * placeholders) with the remote images the app page loaded: every <img
 * data-remote="i"> whose remoteUrls[i] has a data:image/ URL in loaded gets
 * it as src; the others stay placeholders. Nothing else changes. parser: a
 * DOMParser (the page's by default; mail-check.mjs passes jsdom's). The
 * document it parses is inert: nothing loads.
 */
export function withRemoteImages(html: string, urls: string[], loaded: (url: string) => string | undefined, parser?: DOMParser): string {
  if (!html.includes("data-remote")) return html;
  const doc = parseInert("<!doctype html><html><head></head><body>" + html, parser);
  let changed = false;
  for (const img of doc.body.querySelectorAll("img[data-remote]")) {
    const i = img.getAttribute("data-remote") ?? "";
    const url = /^\d+$/.test(i) ? urls[Number(i)] : undefined;
    const data = url ? loaded(url) : undefined;
    if (!data || !/^data:image\//i.test(data)) continue;
    img.removeAttribute("data-remote");
    img.setAttribute("src", data);
    changed = true;
  }
  return changed ? doc.body.innerHTML : html;
}

// ── text without a DOM ─────────────────────────────────────────────────────

/** Characters of a "\b" in a regular expression: [A-Za-z0-9_]. */
const isWordChar = (c: number) => isLetter(c) || (c >= 48 && c <= 57) || c === 95;

/**
 * html without its <style>, <script> and <head> elements, each replaced by
 * a space: /<(style|script|head)\b[\s\S]*?<\/\1\s*>/gi in one pass.
 */
function dropHiddenBlocks(html: string): string {
  const lower = asciiLower(html);
  const unclosed = new Set<string>(); // no end tag of that name after some point
  let out = "";
  let last = 0;
  for (let i = lower.indexOf("<"); i >= 0; i = lower.indexOf("<", i)) {
    const name = ["style", "script", "head"].find(n => lower.startsWith(n, i + 1) && !isWordChar(lower.charCodeAt(i + 1 + n.length)));
    let end = -1;
    if (name && !unclosed.has(name)) {
      // The first "</name" with only whitespace before its ">".
      for (let at = lower.indexOf("</" + name, i + 1 + name.length); at >= 0; at = lower.indexOf("</" + name, at + 1)) {
        let j = at + 2 + name.length;
        while (j < html.length && /\s/.test(html[j])) j++;
        if (html[j] === ">") {
          end = j + 1;
          break;
        }
      }
      if (end < 0) unclosed.add(name);
    }
    if (end < 0) {
      i++;
      continue;
    }
    out += html.slice(last, i) + " ";
    i = last = end;
  }
  return out + html.slice(last);
}

/**
 * replace on the part of s up to its last ">", the rest as it was: the same
 * as on all of s for a pattern whose matches end in ">", but a "<" after
 * the last ">" is not scanned to the end again for each one of them.
 */
function untilLastGt(s: string, pattern: RegExp, replacement: string): string {
  const end = s.lastIndexOf(">") + 1;
  return s.slice(0, end).replace(pattern, replacement) + s.slice(end);
}

/** s without the spaces and tabs at the end of each line but the last. */
function trimLineEnds(s: string): string {
  const lines = s.split("\n");
  for (let k = 0; k < lines.length - 1; k++) {
    const l = lines[k];
    let e = l.length;
    while (e > 0 && (l.charCodeAt(e - 1) === 32 || l.charCodeAt(e - 1) === 9)) e--;
    if (e < l.length) lines[k] = l.slice(0, e);
  }
  return lines.join("\n");
}

/**
 * The text of HTML without a DOM (for the reader's simplified view of very
 * large or slow mail). Linear in the length of html: a crafted mail cannot
 * make it scan the same characters over and over.
 */
export function roughText(html: string): string {
  let s = untilLastGt(dropHiddenBlocks(html), /<(br|\/p|\/div|\/tr|\/li|\/h[1-6])\b[^>]*>/gi, "\n");
  s = untilLastGt(s, /<[^>]*>/g, "");
  s = s.replace(/&nbsp;/gi, " ").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;/g, "'").replace(/&amp;/gi, "&");
  return trimLineEnds(s).replace(/\n{3,}/g, "\n\n").trim();
}

// ── CSS ────────────────────────────────────────────────────────────────────

const BAD_PROP = /^(position|behavior|-moz-binding|content|cursor|pointer-events|z-index)$/i;

/**
 * Properties that take an image (or another resource): a quoted string in
 * them goes with the declaration (content keeps only "").
 */
const IMAGE_PROP = /^(-webkit-|-moz-)?(background(-image)?|list-style(-image)?|border-image(-source)?|content|cursor|mask(-image|-border(-source)?)?|shape-outside|filter|clip-path|offset-path|box-reflect)$/i;

/**
 * CSS functions that load or reference something: url(), src(), image(),
 * image-set() and -webkit-image-set(), cross-fade(), element(), paint(),
 * with any prefix. Their name is spoiled, so the declaration is invalid and
 * the browser drops it.
 */
const LOADING_NAME = /(url|src|image|image-set|cross-fade|element|paint)\s*\($/i;
/**
 * A whole run of name characters and the "(" after it; a run whose name ends
 * in a LOADING_NAME becomes "x-blocked(". The same as replacing
 * /[a-z0-9_-]*(url|…)\s*\(/gi, but linear: a match only starts where a run
 * starts (the lookbehind), so a long run is not scanned again from each of
 * its characters.
 */
const LOADING_RUN = /(?<![a-z0-9_-])[a-z0-9_-]+\s*\(/gi;

/** CSS without its comments (the same as replacing /\/\*[\s\S]*?\*\//g, in one pass). */
function stripCssComments(css: string): string {
  let out = "";
  let last = 0;
  for (let i = css.indexOf("/*"); i >= 0; i = css.indexOf("/*", last)) {
    const end = css.indexOf("*/", i + 2);
    if (end < 0) break; // no comment ends after here
    out += css.slice(last, i);
    last = end + 2;
  }
  return out + css.slice(last);
}

/**
 * Replaces every word (any case), optional whitespace, open, anything but
 * close, close with replacement: /word\s*\(open)[^close]*\(close)/gi in one
 * pass (the regular expression scans to the end from each word when no
 * close follows: quadratic on "url(" repeated).
 */
function cutBlocks(s: string, word: string, open: string, close: string, replacement: string): string {
  const lower = asciiLower(s);
  let out = "";
  let last = 0;
  for (let i = lower.indexOf(word); i >= 0; i = lower.indexOf(word, i)) {
    let j = i + word.length;
    while (j < s.length && /\s/.test(s[j])) j++;
    if (s[j] !== open) {
      i++;
      continue;
    }
    const end = s.indexOf(close, j + 1);
    if (end < 0) break; // no block closes after here
    out += s.slice(last, i) + replacement;
    i = last = end + 1;
  }
  return out + s.slice(last);
}

/**
 * CSS of a style element (sheet) or attribute: comments, escapes, @import,
 * @font-face, every function that loads something (LOADING_NAME),
 * expression() and -moz-binding go, and so do quoted strings in properties
 * that take images; for attributes, positioning and the like too.
 */
export function cleanCss(css: string, sheet: boolean): string {
  let s = stripCssComments(css).replace(/\\/g, "");
  s = cutBlocks(s.replace(/@import[^;]*;?/gi, ""), "@font-face", "{", "}", "");
  s = cutBlocks(s, "url", "(", ")", "none")
    .replace(LOADING_RUN, run => (LOADING_NAME.test(run) ? "x-blocked(" : run))
    .replace(/expression\s*\(/gi, "x(").replace(/javascript:/gi, "");
  if (sheet) {
    s = s.replace(/position\s*:\s*(fixed|sticky)/gi, "position:static");
    return s.replace(/{([^{}]*)}/g, (_, body: string) => "{" + declarations(body, true) + "}");
  }
  return declarations(s, false);
}

/** The declarations of a rule (sheet) or a style attribute that may stay. */
function declarations(css: string, sheet: boolean): string {
  return css.split(";").map(d => d.trim()).filter(d => {
    const i = d.indexOf(":");
    if (i < 0) return false;
    const prop = d.slice(0, i).trim();
    const value = d.slice(i + 1).trim();
    if (!sheet && BAD_PROP.test(prop)) return false;
    if (IMAGE_PROP.test(prop) && /["']/.test(value)) return /^content$/i.test(prop) && /^(""|'')$/.test(value);
    return true;
  }).join("; ");
}

// ── the strict profile: HTML in the app's own document ─────────────────────

/** Inline styles the strict profile keeps (sanitizeQuoteHtml). */
const QUOTE_PROPS = new Set([
  "color", "background-color", "font-weight", "font-style",
  "text-decoration", "text-decoration-line", "text-decoration-color", "text-decoration-style", "text-align",
  "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
  "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
  "border", "border-top", "border-right", "border-bottom", "border-left", "border-color", "border-style", "border-width",
]);

/**
 * A style attribute in the strict profile: only QUOTE_PROPS, with plain
 * values (words, numbers, colours, rgb()/hsl()): no quotes, no other
 * functions, no !important, and no negative margins (nothing overlaps).
 */
export function quoteCss(css: string): string {
  const out: string[] = [];
  for (const d of stripCssComments(css).split(";")) {
    const i = d.indexOf(":");
    if (i < 0) continue;
    const prop = d.slice(0, i).trim().toLowerCase();
    const value = d.slice(i + 1).trim();
    if (!QUOTE_PROPS.has(prop) || !value || value.length > 200) continue;
    if (!/^[#a-z0-9\s.,%()+-]*$/i.test(value)) continue;
    if ([...value.matchAll(/([a-z-]*)\s*\(/gi)].some(m => !/^(rgba?|hsla?)$/i.test(m[1]))) continue;
    if (prop.startsWith("margin") && /(^|[\s(,])-/.test(value)) continue;
    out.push(`${prop}: ${value}`);
  }
  return out.join("; ");
}

const QUOTE_CONFIG: Config = {
  ...CONFIG,
  ALLOWED_TAGS: TAGS.filter(t => t !== "style"),
  ALLOWED_ATTR: ATTRS.filter(a => a !== "class"),
  FORBID_TAGS: [...(CONFIG.FORBID_TAGS ?? []), "style"],
};

/** The class of the compose editor's signature slot (composeInit, signature.ts). */
export const SIG_SLOT = "mc-sig";

export type QuoteOptions = {
  /** Keep class="mc-sig" (the editor's own signature slot), and no other class. */
  sigSlot?: boolean;
  /** As SanitizeOptions.budgetMs: throws SanitizeTimeout past it; no limit when unset. */
  budgetMs?: number;
};

/**
 * Sanitizes HTML from outside for the app's own document (quoted replies
 * and forwards in the compose editor, signatures, pasted HTML): what
 * sanitizeMailHtml allows, but no <style>, no class (with sigSlot, but the
 * editor's signature slot), inline styles only through quoteCss, and images
 * only from data: or blob: (never an image proxy link, nor a held-back
 * remote image). purify as in sanitizeMailHtml. Throws SanitizeTimeout past
 * opts.budgetMs.
 */
export function sanitizeQuoteHtml(html: string, opts: QuoteOptions = {}, purify: Purifier = DOMPurify): string {
  const deadline = opts.budgetMs === undefined ? Infinity : performance.now() + opts.budgetMs;
  html = flattenDeepHtml(html);
  if (performance.now() > deadline) throw new SanitizeTimeout();
  let nodes = 0;
  const elementHook = () => {
    // Called for every node: the clock is read every 256th.
    if ((++nodes & 255) === 0 && performance.now() > deadline) throw new SanitizeTimeout();
  };
  const attrHook = (node: Element) => {
    if (node.hasAttribute("class") && node.getAttribute("class") !== SIG_SLOT) node.removeAttribute("class");
    if (node.hasAttribute("style")) {
      const css = quoteCss(node.getAttribute("style") ?? "");
      if (css) node.setAttribute("style", css);
      else node.removeAttribute("style");
    }
    const tag = node.tagName.toLowerCase();
    if (/^(table|thead|tbody|tfoot|tr|td|th|col|colgroup)$/.test(tag)) {
      // A newsletter's fixed widths would not fit the editor on a phone.
      node.removeAttribute("width");
      node.removeAttribute("nowrap");
      return;
    }
    if (tag === "a") {
      const href = (node.getAttribute("href") ?? "").trim();
      if (/^https?:/i.test(href)) node.setAttribute("href", stripTracking(href));
      else if (!/^(mailto:|#)/i.test(href)) node.removeAttribute("href");
      node.setAttribute("target", "_blank");
      node.setAttribute("rel", "noopener noreferrer");
      return;
    }
    if (tag !== "img") return;
    node.removeAttribute("srcset");
    const src = (node.getAttribute("src") ?? "").trim();
    if (/^(data:image\/|blob:)/i.test(src)) return;
    // Held back, remote, cid: or anything else: nothing to show here.
    node.parentNode?.removeChild(node);
  };
  const config = opts.sigSlot ? { ...QUOTE_CONFIG, ALLOWED_ATTR: [...(QUOTE_CONFIG.ALLOWED_ATTR ?? []), "class"] } : QUOTE_CONFIG;
  if (deadline !== Infinity) purify.addHook("uponSanitizeElement", elementHook as never);
  purify.addHook("afterSanitizeAttributes", attrHook as never);
  try {
    return purify.sanitize(html, config) as unknown as string;
  } finally {
    purify.removeHook("afterSanitizeAttributes", attrHook as never);
    if (deadline !== Infinity) purify.removeHook("uponSanitizeElement", elementHook as never);
  }
}

// ── trackers ───────────────────────────────────────────────────────────────

/** Hosts that only serve open-tracking pixels and beacons (subdomains match too). */
const TRACKER_HOSTS = [
  "google-analytics.com", "doubleclick.net", "googleadservices.com", "googletagmanager.com",
  "mailtrack.io", "getnotify.com", "bananatag.com", "yesware.com", "mixmax.com", "mailfoogae.appspot.com",
  "r.superhuman.com", "t.sidekickopen.com", "track.hubspot.com", "t.hubspotemail.net", "t.hubspotfree.net",
  "pixel.wp.com", "stats.wp.com", "open.convertkit-mail.com", "emltrk.com", "trk.klclick.com",
  "mailstat.us", "pixel.app.returnpath.net", "pixel.monitor1.returnpath.net", "links.iterable.com",
  "ct.sendgrid.net", "click.pstmrk.it",
];

/** Paths of open trackers on hosts that also serve real images. */
const TRACKER_PATH = /\/(track|tracking)\/open|\/wf\/open|\/e\/o\/|\/open\.(php|aspx|gif|png)|\/o\.gif|\/pixel(\.gif|\.png)?$|\/beacon(\.gif)?$|^\/tr\/?$/i;

/**
 * sanitizeQuoteHtml for an HTML sink of the app's own document (innerHTML of
 * the compose editor and its signature slot, execCommand("insertHTML")): the
 * only way such HTML becomes trusted (uplance-quote).
 */
export function trustedQuoteHtml(html: string, opts: QuoteOptions = {}): SafeHTML {
  return quotePolicy(sanitizeQuoteHtml(html, opts));
}

export function isTrackerUrl(raw: string): boolean {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  const host = u.hostname.toLowerCase();
  if (TRACKER_HOSTS.some(t => host === t || host.endsWith("." + t))) return true;
  if ((host === "facebook.com" || host.endsWith(".facebook.com")) && u.pathname.startsWith("/tr")) return true;
  return TRACKER_PATH.test(u.pathname);
}

/** 1×1 or hidden images, and images from tracker hosts or paths. */
function isTrackingPixel(img: Element, src: string): boolean {
  const tiny = (v: string | null) => v !== null && /^\s*[01](px)?\s*$/i.test(v);
  if (tiny(img.getAttribute("width")) || tiny(img.getAttribute("height"))) return true;
  const style = (img.getAttribute("style") ?? "").toLowerCase().replace(/\s+/g, "");
  if (/display:none|visibility:hidden|opacity:0(?![.\d])|(^|;)(max-)?(width|height):[01](px)?(;|$)/.test(style)) return true;
  return isTrackerUrl(src);
}

/** Query parameters that only identify the reader or the campaign. */
const TRACKING_PARAMS = new Set([
  "fbclid", "gclid", "dclid", "gbraid", "wbraid", "msclkid", "yclid", "igshid", "twclid", "ttclid", "li_fat_id",
  "mc_eid", "mc_cid", "_hsenc", "_hsmi", "__hssc", "__hstc", "__hsfp", "hsctatracking", "ref_src", "ref_url",
  "mkt_tok", "oly_anon_id", "oly_enc_id", "vero_id", "vero_conv", "rb_clickid", "s_cid", "_openstat", "wickedid",
  "epik", "ml_subscriber", "ml_subscriber_hash", "trk", "trkcampaign", "sc_cid", "spm",
]);

export function isTrackingParam(k: string): boolean {
  const l = k.toLowerCase();
  return l.startsWith("utm_") || TRACKING_PARAMS.has(l);
}

/** Removes tracking parameters from an http(s) link; anything else stays as is. */
export function stripTracking(raw: string): string {
  const s = raw.trim();
  if (!/^https?:/i.test(s)) return raw;
  const q = s.indexOf("?");
  if (q < 0) return s;
  const hash = s.indexOf("#", q);
  const base = s.slice(0, q);
  const query = s.slice(q + 1, hash < 0 ? undefined : hash);
  const frag = hash < 0 ? "" : s.slice(hash);
  const kept = query.split("&").filter(p => {
    if (!p) return false;
    const k = p.split("=")[0];
    let name = k;
    try {
      name = decodeURIComponent(k.replace(/\+/g, " "));
    } catch {
      // keep the raw name
    }
    return !isTrackingParam(name);
  });
  return base + (kept.length ? "?" + kept.join("&") : "") + frag;
}

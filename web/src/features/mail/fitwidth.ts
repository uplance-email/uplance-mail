// Fitting fixed-width mail into a narrow message frame (a 600 px newsletter
// on a 390 px phone). The frame runs no script and has an origin of its own
// (SandboxedFrame.tsx), so neither it nor the app can measure its layout.
// Instead the width the mail asks for is read from its markup here, and the
// frame document gets media queries that zoom the whole page out just enough
// whenever the frame is narrower than that: the browser picks the rule from
// the frame's own width, on load and on every resize, with nothing running.
// Below MIN_FIT_SCALE the zoom stops and the frame scrolls sideways instead.
// Mails that need no more than the frame has match none of the rules and
// render exactly as before. No imports: mail-check.mjs runs this in Node.

/** The smallest zoom; narrower frames scroll horizontally. */
export const MIN_FIT_SCALE = 0.5;
/** frameDocument's body padding, left plus right. */
const BODY_PADDING = 32;
/** Room for a classic vertical scrollbar inside the frame. */
const SCROLLBAR = 16;
/** Breakpoint spacing: the zoom is at most this many px short of a perfect fit. */
const STEP = 8;
/** Wider declarations are capped (the zoom stops at MIN_FIT_SCALE anyway). */
const MAX_WIDTH = 1600;

const PX = /^(\d+(?:\.\d+)?)(px)?$/i;

function px(value: string | undefined): number {
  const m = PX.exec((value ?? "").trim().replace(/\s*!important$/i, ""));
  return m ? Number(m[1]) : 0;
}

function declarations(css: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const d of css.split(";")) {
    const i = d.indexOf(":");
    if (i > 0) out.set(d.slice(0, i).trim().toLowerCase(), d.slice(i + 1).trim().toLowerCase());
  }
  return out;
}

/** A fixed width the declarations force, 0 if they leave the box free to shrink. */
function forcedWidth(decl: Map<string, string>, attr?: string): number {
  const min = px(decl.get("min-width"));
  const max = decl.get("max-width");
  const width = decl.get("width");
  // max-width: 100% (or any %) or a percent width lets the box shrink.
  if ((max && max.includes("%")) || (width && width.includes("%"))) return min;
  const fixed = width !== undefined ? px(width) : px(attr);
  return Math.max(min, fixed);
}

function attribute(attrs: string, name: string): string | undefined {
  const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(attrs);
  return m ? (m[2] ?? m[3] ?? m[4]) : undefined;
}

const SKIP = new Set(["img", "video", "picture", "svg"]);
const CELL = new Set(["td", "th"]);
const TABLE_PART = new Set(["td", "th", "tr", "col", "colgroup", "thead", "tbody", "tfoot", "caption"]);

/**
 * The width in CSS px the sanitized mail html needs, judged from its markup
 * the way the frame (frameDocument: img and table max-width: 100%) lays it
 * out: a fixed width (attribute, inline style or style sheet rule) of a box
 * that cannot shrink. A table outside any table cell shrinks to the frame,
 * and so do cells and images; a table inside a cell does not (its 100% has
 * nothing definite to refer to), nor does any other box with a px width, and
 * min-width always holds. A percent width or max-width leaves a box free.
 * 0 when nothing is fixed, or when the mail's own style sheet adapts to the
 * screen width (a responsive mail reflows on its own and must not be zoomed).
 */
export function declaredWidth(html: string): number {
  let widest = 0;
  for (const sheet of html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi)) {
    const css = sheet[1];
    if (/@media[^{]*\b(max|min)-(device-)?width\b/i.test(css)) return 0;
    for (const rule of css.matchAll(/{([^{}]*)}/g)) widest = Math.max(widest, forcedWidth(declarations(rule[1])));
  }
  const body = html.replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, " ");
  let cells = 0;
  for (const tag of body.matchAll(/<(\/?)([a-z][a-z0-9]*)\b([^>]*)>/gi)) {
    const name = tag[2].toLowerCase();
    if (tag[1]) {
      if (CELL.has(name) && cells > 0) cells--;
      continue;
    }
    if (CELL.has(name)) cells++;
    if (SKIP.has(name)) continue;
    const decl = declarations(attribute(tag[3], "style") ?? "");
    const shrinks = TABLE_PART.has(name) || (name === "table" && cells === 0);
    widest = Math.max(widest, shrinks ? px(decl.get("min-width")) : forcedWidth(decl, attribute(tag[3], "width")));
  }
  return Math.min(Math.round(widest), MAX_WIDTH);
}

/**
 * CSS for the frame document that zooms the page out to fit a frame
 * narrower than the mail's declared width ("" when nothing is fixed). Each
 * rule covers STEP px of frame width and zooms to the bottom of its range,
 * so the content always fits; the last one holds MIN_FIT_SCALE.
 */
export function fitCss(html: string): string {
  const width = declaredWidth(html);
  if (width <= 0) return "";
  const need = width + BODY_PADDING + SCROLLBAR;
  const floor = Math.ceil(need * MIN_FIT_SCALE);
  const rules: string[] = [];
  for (let x = need - 1; x > floor; x -= STEP) {
    const scale = Math.max(MIN_FIT_SCALE, (x - STEP) / need);
    rules.push(`@media (max-width:${x}px){:root{zoom:${scale.toFixed(3)}}}`);
  }
  rules.push(`@media (max-width:${floor}px){:root{zoom:${MIN_FIT_SCALE}}}`);
  return rules.join("\n");
}

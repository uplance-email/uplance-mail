// The desktop app's start animation: the Uplance logo "decrypts" out of
// noise. Cipher characters fly in from all over the window, a scan line
// sweeps down and locks each one into its place in an ASCII rendering of the
// logo, "uplance.email" decrypts letter by letter underneath, then the
// characters scatter and the app shows through.
//
// Plain Canvas 2D (no WebGL, no canvas filters: WebKitGTK lacks them), one
// fillText per character. Every frame is a pure function of the time, so
// the timing can be tuned without state bugs. It plays only on a real cold
// start (startIntro); a click or any key skips it, and it never runs with
// "reduce motion" turned on.

const LOGO =
  "M48.6 5.6Q50 3.4 51.4 5.6C59.6 19 79.5 39.4 79.5 61a29.5 29.5 0 0 1-59 0C20.5 39.4 40.4 19 48.6 5.6ZM45 49.5A5 5 0 0 1 55 49.5L55 60.92L57.96 57.96A5 5 0 0 1 65.04 65.04L53.54 76.54A5 5 0 0 1 46.46 76.54L34.96 65.04A5 5 0 0 1 42.04 57.96L45 60.92Z";
/** Light to dense: the "decrypted" characters. */
const RAMP = " .:-=+*xo%#&@";
/** The "encrypted" ones, while flying and in the dust. */
const CIPHER = "01<>/\\[]{}#$%&*+=?!";
const WORD = "uplance.email";
const MONO = `"JetBrains Mono", ui-monospace, "Cascadia Code", Consolas, monospace`;

// Timeline, in seconds.
const FLY_SPREAD = 0.35, FLY = 0.8;
const SCAN_FROM = 0.75, SCAN_TO = 1.35;
const WORD_FROM = 1.2, WORD_STEP = 0.045;
/** The exit starts here at the earliest (later if the app is not ready yet). */
const MIN_END = 2.0;
/** And here at the latest, ready or not. */
const MAX_END = 4.0;
const EXIT = 0.55;

type Particle = {
  tx: number; ty: number; sx: number; sy: number; ex: number; ey: number;
  b: number; glyph: string; delay: number; lock: number; seed: number;
};
type Letter = { c: string; x: number; y: number; from: number; lock: number; seed: number };
type Dust = { x: number; y: number; vy: number; a: number; seed: number };
type Scene = {
  W: number; H: number; light: boolean; font: string; wfont: string;
  cw: number; ch: number; x0: number; y0: number; cols: number; rows: number;
  parts: Particle[]; word: Letter[]; dust: Dust[];
};

const clamp = (x: number, a = 0, b = 1) => Math.max(a, Math.min(b, x));
const easeOut = (p: number) => 1 - Math.pow(1 - p, 3);
const easeIn = (p: number) => p * p * p;
function hash(a: number, b: number): number {
  let h = Math.imul(a ^ 0x9e3779b9, 0x85ebca6b) ^ Math.imul(b + 0x632be5ab, 0xc2b2ae35);
  h ^= h >>> 13;
  return h >>> 0;
}
/** A small seeded random source (mulberry32): the same picture every start. */
function rng(seed: number): () => number {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Separable box blur of a w×h alpha map, run twice (close to a Gaussian). */
function blur(src: Float32Array<ArrayBuffer>, w: number, h: number, r: number): Float32Array<ArrayBuffer> {
  let a = src, b: Float32Array<ArrayBuffer> = new Float32Array(w * h);
  for (let pass = 0; pass < 2; pass++) {
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        let s = 0, n = 0;
        for (let k = Math.max(0, x - r); k <= Math.min(w - 1, x + r); k++) { s += a[y * w + k]; n++; }
        b[y * w + x] = s / n;
      }
    }
    [a, b] = [b, a];
    for (let x = 0; x < w; x++) {
      for (let y = 0; y < h; y++) {
        let s = 0, n = 0;
        for (let k = Math.max(0, y - r); k <= Math.min(h - 1, y + r); k++) { s += a[k * w + x]; n++; }
        b[y * w + x] = s / n;
      }
    }
    [a, b] = [b, a];
  }
  return a;
}

function build(W: number, H: number, light: boolean): Scene {
  const fs = Math.round(clamp(Math.min(W, H) / 78, 7, 11));
  const font = `${fs}px ${MONO}`;
  const m = document.createElement("canvas").getContext("2d")!;
  m.font = font;
  const cw = Math.ceil(m.measureText("M").width), ch = Math.round(fs * 1.18);
  // The logo box: 58% of the short side, a little above the middle.
  const size = Math.min(W, H) * 0.58;
  const cols = Math.ceil(size / cw), rows = Math.ceil(size / ch);
  const x0 = Math.round((W - cols * cw) / 2), y0 = Math.round(H * 0.44 - (rows * ch) / 2);

  // Rasterize the logo 4× per cell: coverage per cell, and a blurred copy for depth.
  const S = 4, ow = cols * S, oh = Math.round((rows * S * ch) / cw);
  const c = document.createElement("canvas");
  c.width = ow; c.height = oh;
  const g = c.getContext("2d", { willReadFrequently: true })!;
  g.scale(ow / 100, oh / 100);
  g.fill(new Path2D(LOGO), "evenodd");
  const px = g.getImageData(0, 0, ow, oh).data;
  const sharp = new Float32Array(ow * oh);
  for (let i = 0; i < sharp.length; i++) sharp[i] = px[i * 4 + 3] / 255;
  const soft = blur(sharp, ow, oh, Math.max(1, Math.round(ow * 0.035)));
  const cellAvg = (d: Float32Array, cx: number, cy: number) => {
    let s = 0, n = 0;
    const xa = Math.floor((cx * ow) / cols), xb = Math.floor(((cx + 1) * ow) / cols);
    const ya = Math.floor((cy * oh) / rows), yb = Math.floor(((cy + 1) * oh) / rows);
    for (let y = ya; y < yb; y++) for (let x = xa; x < xb; x++) { s += d[y * ow + x]; n++; }
    return n ? s / n : 0;
  };

  const r = rng(7);
  const parts: Particle[] = [];
  for (let cy = 0; cy < rows; cy++) {
    for (let cx = 0; cx < cols; cx++) {
      const cov = cellAvg(sharp, cx, cy);
      if (cov < 0.12) continue;
      const inner = cellAvg(soft, cx, cy);
      const u = cx / cols, v = cy / rows;
      // A round drop lit from the upper left: depth from the blur, a soft highlight.
      const hl = Math.exp(-(((u - 0.4) / 0.2) ** 2 + ((v - 0.52) / 0.22) ** 2));
      const lightness = 0.62 + 0.25 * (1 - v) - 0.12 * u + 0.45 * hl;
      const b = clamp(cov * (0.15 + 0.85 * Math.pow(inner, 1.3) * lightness), 0.07, 1);
      const tx = x0 + cx * cw, ty = y0 + cy * ch;
      const ang = r() * Math.PI * 2, dist = (0.35 + r() * 0.75) * Math.max(W, H);
      const out = Math.atan2(ty - H / 2, tx - W / 2) + (r() - 0.5), push = 60 + r() * 220;
      parts.push({
        tx, ty, b,
        glyph: RAMP[Math.max(1, Math.round(b * (RAMP.length - 1)))],
        sx: W / 2 + Math.cos(ang) * dist * 0.7, sy: H / 2 + Math.sin(ang) * dist * 0.5,
        ex: Math.cos(out) * push, ey: Math.sin(out) * push,
        delay: r() * FLY_SPREAD + v * 0.12,
        lock: SCAN_FROM + v * (SCAN_TO - SCAN_FROM) + r() * 0.05,
        seed: (r() * 1e9) | 0,
      });
    }
  }

  const wfs = Math.round(fs * 1.55);
  const wfont = `500 ${wfs}px ${MONO}`;
  m.font = wfont;
  const wcw = m.measureText("M").width;
  const wx = W / 2 - (WORD.length * wcw) / 2, wy = y0 + rows * ch + wfs * 2.2;
  const word = [...WORD].map((c, i) => ({
    c, x: wx + i * wcw, y: wy, from: WORD_FROM + i * 0.02, lock: WORD_FROM + 0.18 + i * WORD_STEP, seed: hash(i, 99),
  }));
  const dust = Array.from({ length: Math.round((W * H) / 9000) }, () => ({
    x: r() * W, y: r() * H, vy: -8 - r() * 18, a: 0.05 + r() * 0.12, seed: (r() * 1e9) | 0,
  }));
  return { W, H, light, font, wfont, cw, ch, x0, y0, cols, rows, parts, word, dust };
}

/** Draws the frame at time t (exitAt: when the exit began, or Infinity). False once it is over. */
function draw(ctx: CanvasRenderingContext2D, s: Scene, t: number, exitAt: number): boolean {
  const { W, H, light } = s;
  const pe = clamp((t - exitAt) / EXIT);
  const fade = 1 - pe;
  ctx.clearRect(0, 0, W, H);
  ctx.fillStyle = light ? `rgba(243,243,244,${1 - easeOut(pe)})` : `rgba(0,0,0,${1 - easeOut(pe)})`;
  ctx.fillRect(0, 0, W, H);
  const ink = (v: number, a: number) => {
    const k = light ? 24 + (1 - v) * 150 : 80 + v * 175;
    return `rgba(${k | 0},${k | 0},${(k + (light ? 3 : 6)) | 0},${a})`;
  };
  ctx.textBaseline = "top";

  // Dust in the dark while the logo forms.
  ctx.font = s.font;
  const dustA = clamp(1 - (t - 1.0) / 0.6) * fade;
  if (dustA > 0) {
    for (const d of s.dust) {
      ctx.fillStyle = ink(0.4, d.a * dustA);
      ctx.fillText(CIPHER[hash(d.seed, Math.floor(t * 8)) % CIPHER.length], d.x, (((d.y + d.vy * t) % H) + H) % H);
    }
  }

  // The scan line: thin, as wide as the logo, soft at both ends.
  const scanP = (t - SCAN_FROM) / (SCAN_TO - SCAN_FROM);
  if (scanP > 0 && scanP < 1.08 && pe === 0) {
    const y = s.y0 + clamp(scanP) * s.rows * s.ch;
    const w = s.cols * s.cw + 60, xl = s.x0 - 30, a = clamp(1.08 - scanP) * 0.9;
    const base = light ? "0,0,0" : "255,255,255";
    const ln = ctx.createLinearGradient(xl, 0, xl + w, 0);
    ln.addColorStop(0, `rgba(${base},0)`);
    ln.addColorStop(0.5, `rgba(${base},${0.55 * a})`);
    ln.addColorStop(1, `rgba(${base},0)`);
    ctx.fillStyle = ln;
    ctx.fillRect(xl, y, w, 1);
  }

  // The logo.
  for (const p of s.parts) {
    const fp = clamp((t - p.delay) / FLY);
    if (fp <= 0) continue;
    const e = easeOut(fp);
    let x = p.sx + (p.tx - p.sx) * e, y = p.sy + (p.ty - p.sy) * e;
    let a: number, v: number, g: string;
    if (t >= p.lock && fp >= 1) {
      const flash = clamp(1 - (t - p.lock) / 0.3);
      g = p.glyph; v = clamp(p.b + flash * 0.6); a = clamp(0.35 + p.b * 0.65 + flash * 0.4);
    } else {
      g = CIPHER[hash(p.seed, Math.floor(t * 22)) % CIPHER.length]; v = 0.45; a = 0.25 + 0.45 * fp;
    }
    if (pe > 0) {
      const k = easeIn(pe);
      x += p.ex * k; y += p.ey * k; a *= fade;
    }
    ctx.fillStyle = ink(v, a);
    ctx.fillText(g, x, y);
  }

  // uplance.email
  ctx.font = s.wfont;
  for (const c of s.word) {
    if (t < c.from) continue;
    const locked = t >= c.lock;
    const flash = locked ? clamp(1 - (t - c.lock) / 0.35) : 0;
    ctx.fillStyle = ink(locked ? 0.82 + flash * 0.18 : 0.45, (locked ? 0.85 + flash * 0.15 : 0.45) * fade);
    ctx.fillText(locked ? c.c : CIPHER[hash(c.seed, Math.floor(t * 24)) % CIPHER.length], c.x, c.y - easeIn(pe) * 24);
  }
  return pe < 1;
}

/** Whether this start should get the animation. */
export function wantIntro(): boolean {
  try {
    // A real cold start opens "/"; a mailto: link opens compose, a reload keeps its path.
    if (location.pathname !== "/" || location.search) return false;
    // Restarted into the tray by an update: the window is hidden.
    if (document.visibilityState !== "visible") return false;
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return false;
    // Once per app run, not again after a reload of the page.
    if (sessionStorage.getItem("uplance-intro")) return false;
    sessionStorage.setItem("uplance-intro", "1");
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves once the app under the intro has something to show: the root has
 * content and no loading spinner left (the session check, the mailbox).
 */
export function appSettled(root: HTMLElement): Promise<void> {
  return new Promise(resolve => {
    const check = () => {
      if (root.childElementCount > 0 && !root.querySelector(".spinner")) resolve();
      else setTimeout(check, 100);
    };
    check();
  });
}

/**
 * Plays the intro over the page. ready: when the app below is ready to be
 * seen (the exit waits for it, up to MAX_END). Resolves when it is gone.
 */
export function playIntro(ready: Promise<unknown> = Promise.resolve()): Promise<void> {
  const canvas = document.createElement("canvas");
  canvas.setAttribute("aria-hidden", "true");
  Object.assign(canvas.style, { position: "fixed", inset: "0", width: "100%", height: "100%", zIndex: "2147483000", display: "block", cursor: "default" });
  const ctx = canvas.getContext("2d");
  if (!ctx) return Promise.resolve();
  const light = document.documentElement.dataset.theme === "light";
  let scene: Scene;
  const size = () => {
    const dpr = window.devicePixelRatio || 1, W = window.innerWidth, H = window.innerHeight;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    scene = build(W, H, light);
  };
  size();
  document.body.append(canvas);

  let isReady = false;
  void ready.then(() => { isReady = true; }, () => { isReady = true; });
  let start = -1, exitAt = Infinity, skip = false;
  const onSkip = () => { skip = true; };
  window.addEventListener("pointerdown", onSkip, true);
  window.addEventListener("keydown", onSkip, true);
  window.addEventListener("resize", size);

  return new Promise(resolve => {
    const frame = (now: number) => {
      if (start < 0) start = now;
      const t = (now - start) / 1000;
      if (exitAt === Infinity && (skip || t >= MAX_END || (t >= MIN_END && isReady))) exitAt = t;
      if (draw(ctx, scene, t, exitAt)) {
        requestAnimationFrame(frame);
        return;
      }
      window.removeEventListener("pointerdown", onSkip, true);
      window.removeEventListener("keydown", onSkip, true);
      window.removeEventListener("resize", size);
      canvas.remove();
      resolve();
    };
    requestAnimationFrame(frame);
  });
}

/**
 * The geometry of the decorations that are fitted to a panel's width: snow
 * lying on its top edge, icicles under it, a string of lights, things resting
 * on it, and the frost and cobwebs in its corners. Pure functions of a width
 * and a seed, so a decoration looks the same on every render and only changes
 * when its panel does. Coordinates are CSS pixels with y = 0 on the top edge
 * and negative y above it.
 */

/** A small seeded generator (mulberry32): the same seed gives the same shape. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

type Pt = readonly [number, number];
const f = (n: number) => Math.round(n * 10) / 10;

/** A closed, smooth outline through every point (a Catmull-Rom spline as cubic curves). */
function blob(pts: readonly Pt[]): string {
  const n = pts.length, at = (i: number) => pts[((i % n) + n) % n];
  let d = `M${f(pts[0][0])} ${f(pts[0][1])}`;
  // A handle is never longer than 0.4 of its own segment, so close points next to far ones don't loop.
  const handle = (a: Pt, b: Pt, max: number): Pt => {
    const x = (b[0] - a[0]) / 6, y = (b[1] - a[1]) / 6, k = Math.min(1, max / (Math.hypot(x, y) || 1));
    return [x * k, y * k];
  };
  for (let i = 0; i < n; i++) {
    const p0 = at(i - 1), p1 = at(i), p2 = at(i + 1), p3 = at(i + 2);
    const max = Math.hypot(p2[0] - p1[0], p2[1] - p1[1]) * 0.4, h1 = handle(p0, p2, max), h2 = handle(p1, p3, max);
    d += `C${f(p1[0] + h1[0])} ${f(p1[1] + h1[1])} ${f(p2[0] - h2[0])} ${f(p2[1] - h2[1])} ${f(p2[0])} ${f(p2[1])}`;
  }
  return d + "Z";
}

export interface SnowShape {
  /** Mounds up to `rise` px above the edge. */
  rise: number;
  /** How far the snow hangs over the edge, and how much further a drip goes. */
  over: number;
  drip: number;
  /** The panel's corner radius: the ends of the pile follow it down. */
  radius: number;
}

/** A pile of snow along a top edge `w` wide: uneven mounds above, an overhang with a few drips below. */
export function snowPath(w: number, s: SnowShape, seed: number): string {
  const r = rng(seed), end = Math.min(s.radius * 0.4, s.over + 2.5), a = Math.max(4, s.radius * 0.5), x0 = 1, x1 = w - 1;
  const top: Pt[] = [[x0, end], [x0 + a * 0.55, -s.rise * 0.42]];
  for (let x = x0 + a * 1.2; x < x1 - a * 1.2 - s.rise * 1.5;) {
    const big = r() < 0.22, m = s.rise * (big ? 4.2 + 2 * r() : 2 + 2.6 * r());
    const m1 = Math.min(m, x1 - a * 1.2 - x);
    top.push([x + m1 * (0.4 + 0.2 * r()), -s.rise * (big ? 1 : 0.5 + 0.38 * r())]);
    top.push([x + m1, -s.rise * (0.26 + 0.2 * r())]);
    x += m1;
  }
  top.push([x1 - a * 0.55, -s.rise * 0.42], [x1, end]);
  const bottom: Pt[] = [];
  for (let x = x1 - a * 0.9; x > x0 + a * 0.9;) {
    if (s.drip > 0 && r() < 0.2 && x > x0 + a + 14) {
      const k = 3 + 2 * r(), y = s.over + s.drip * (0.55 + 0.45 * r());
      bottom.push([x, s.over * 0.8], [x - k, y], [x - k * 2, s.over * 0.8]);
      x -= k * 2 + 8;
    } else {
      bottom.push([x, s.over * (0.5 + 0.5 * r())]);
    }
    x -= 13 + 22 * r();
  }
  return blob([...top, ...bottom]);
}

/** Icicles hanging from a top edge: a few clusters of thin spikes, up to `len` px long. */
export function iciclePath(w: number, len: number, radius: number, seed: number): string {
  const r = rng(seed);
  let d = "";
  for (let x = radius + 2 + r() * 14; x < w - radius - 4;) {
    const n = 1 + Math.floor(r() * 4);
    for (let i = 0; i < n && x < w - radius - 4; i++) {
      const l = len * (0.3 + 0.7 * r() ** 1.4), k = 2 + l * 0.13 + r() * 1.2;
      d += `M${f(x - k)} 0C${f(x - k * 0.5)} ${f(l * 0.45)} ${f(x - 0.5)} ${f(l * 0.85)} ${f(x)} ${f(l)}C${f(x + 0.5)} ${f(l * 0.85)} ${f(x + k * 0.5)} ${f(l * 0.45)} ${f(x + k)} 0Z`;
      x += k * 2 + r() * 3;
    }
    x += 22 + r() * 70;
  }
  return d;
}

export interface Bulb { x: number; y: number; rot: number; color: number; delay: number; dur: number; flicker: boolean }
export interface LightString { wire: string; bulbs: Bulb[]; depth: number }

/**
 * A string of lights draped along a top edge: hung at points about `span`
 * apart at height `top`, sagging between them, with a bulb about every `gap`
 * px. Colours go round in order so two neighbours never match.
 */
export function lightString(w: number, o: { inset: number; top: number; span: number; sag: readonly [number, number]; gap: number }, seed: number): LightString {
  const r = rng(seed), inner = w - 2 * o.inset, n = Math.max(1, Math.round(inner / o.span));
  const xs = [o.inset];
  for (let i = 1; i < n; i++) xs.push(o.inset + (inner * (i + (r() - 0.5) * 0.36)) / n);
  xs.push(w - o.inset);
  const bulbs: Bulb[] = [];
  let wire = `M${f(xs[0])} ${o.top}`, depth = 0, color = Math.floor(r() * 4);
  for (let i = 0; i < n; i++) {
    const ax = xs[i], bx = xs[i + 1], len = bx - ax;
    const sag = (o.sag[0] + (o.sag[1] - o.sag[0]) * r()) * Math.min(1.15, Math.max(0.55, len / o.span));
    const cx = (ax + bx) / 2 + (r() - 0.5) * len * 0.16, cy = o.top + sag * 2;
    wire += `Q${f(cx)} ${f(cy)} ${f(bx)} ${o.top}`;
    const k = Math.max(1, Math.round(len / o.gap));
    for (let j = 0; j < k; j++) {
      const t = (j + 0.5 + (r() - 0.5) * 0.3) / k, u = 1 - t;
      const x = u * u * ax + 2 * u * t * cx + t * t * bx, y = u * u * o.top + 2 * u * t * cy + t * t * o.top;
      const slope = Math.atan2(2 * u * (cy - o.top) + 2 * t * (o.top - cy), 2 * u * (cx - ax) + 2 * t * (bx - cx));
      bulbs.push({
        x: f(x), y: f(y), rot: Math.round((slope * 180) / Math.PI * 0.7 + (r() - 0.5) * 26), color: color++ % 4,
        delay: -f(r() * 6), dur: f(2.6 + r() * 3.2), flicker: r() < 0.16,
      });
      depth = Math.max(depth, y);
    }
  }
  return { wire, bulbs, depth };
}

export interface Resting { x: number; y: number; rot: number; size: number; kind: number }

/** Small things lying on a top edge (leaves, petals, confetti): about one per `per` px, a little denser near the ends. */
export function scatter(w: number, per: number, radius: number, seed: number): Resting[] {
  const r = rng(seed), out: Resting[] = [];
  const n = Math.max(2, Math.round((w / per) * (0.8 + 0.4 * r())));
  for (let i = 0; i < n; i++) {
    const u = r(), edge = r() < 0.3 ? (r() < 0.5 ? u * 0.12 : 1 - u * 0.12) : u;
    out.push({ x: f(radius + edge * (w - 2 * radius)), y: f(r()), rot: Math.round(r() * 360), size: f(0.75 + r() * 0.5), kind: Math.floor(r() * 12) });
  }
  return out;
}

/** A corner cobweb `size` px across, spun from 0,0 into the +x/+y quadrant. */
export function webPath(size: number, seed: number): string {
  const r = rng(seed), spokes = 6, rings = Math.max(3, Math.round(size / 14));
  const ang: number[] = [], len: number[] = [];
  for (let i = 0; i <= spokes; i++) {
    ang.push(((i / spokes) * Math.PI) / 2 + (i > 0 && i < spokes ? (r() - 0.5) * 0.09 : 0));
    len.push(size * (i === 0 || i === spokes ? 1 : 0.8 + 0.2 * r()));
  }
  let d = "";
  for (let i = 0; i <= spokes; i++) d += `M0 0L${f(Math.cos(ang[i]) * len[i])} ${f(Math.sin(ang[i]) * len[i])}`;
  for (let k = 1; k <= rings; k++) {
    const q = (k / (rings + 0.35)) ** 1.12;
    for (let i = 0; i < spokes; i++) {
      const ra = len[i] * q, rb = len[i + 1] * q, am = (ang[i] + ang[i + 1]) / 2, rm = ((ra + rb) / 2) * (0.84 + 0.05 * r());
      d += `M${f(Math.cos(ang[i]) * ra)} ${f(Math.sin(ang[i]) * ra)}Q${f(Math.cos(am) * rm)} ${f(Math.sin(am) * rm)} ${f(Math.cos(ang[i + 1]) * rb)} ${f(Math.sin(ang[i + 1]) * rb)}`;
    }
  }
  return d;
}

/** Frost growing out of a corner at 0,0: feathery branches that split and split again. */
export function frostPath(size: number, seed: number): string {
  const r = rng(seed);
  let d = "";
  const grow = (x: number, y: number, a: number, len: number, depth: number) => {
    const ex = x + Math.cos(a) * len, ey = y + Math.sin(a) * len;
    d += `M${f(x)} ${f(y)}L${f(ex)} ${f(ey)}`;
    if (depth === 0 || len < 4) return;
    const n = Math.max(2, Math.round(len / 11));
    for (let i = 1; i <= n; i++) {
      const t = i / (n + 0.6), l = len * (0.4 - 0.24 * t) * (0.7 + 0.5 * r());
      for (const s of [-1, 1]) if (r() < 0.82) grow(x + (ex - x) * t, y + (ey - y) * t, a + s * (0.95 + 0.2 * r()), l, depth - 1);
    }
  };
  for (const a of [0.1, 0.45, 0.8, 1.14, 1.48]) grow(0, 0, a + (r() - 0.5) * 0.14, size * (0.55 + 0.45 * r()), 2);
  return d;
}

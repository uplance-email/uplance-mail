import type { Season } from "./season";

/**
 * The procedural scenes of each season. A scene has two layers: `back` is
 * drawn on the canvas under the app (dense, bright, behind the panels) and
 * `front` on the canvas over it (a few faint particles only, so text stays
 * readable). What only drifts or turns (fog, sun rays, glows) is not here: it
 * is CSS in styles/seasons.css, moved by the compositor. Shapes are pre-rendered sprites, so a frame is a few hundred
 * drawImage calls at most. Sizes are CSS pixels; draw() gets the device pixel
 * ratio and must leave the transform at (dpr, 0, 0, dpr, 0, 0).
 */
export interface Painter {
  /** Advance by dt seconds. */
  update(dt: number): void;
  draw(ctx: CanvasRenderingContext2D, dpr: number): void;
  /** A click or tap on bare page background at x, y (CSS px). */
  poke?(x: number, y: number): void;
}

/**
 * The pointer as the scenes feel it (BackgroundEffects keeps it current):
 * where it is, how present (0..1, fading out a while after it rests or
 * leaves), and its sweep, a smoothed sideways speed in px/s that blows
 * through what falls like a gust.
 */
export interface Field { x: number; y: number; presence: number; sweep: number }

/** Something the pointer can push and a click can kick; kx, ky is the kick's speed, fading. */
interface Body { x: number; y: number; kx: number; ky: number }
export interface Scene { back: Painter | null; front: Painter | null }

type RGB = readonly [number, number, number];
type Sprite = HTMLCanvasElement;
const TAU = Math.PI * 2;
const rnd = (a: number, b: number) => a + Math.random() * (b - a);
const pick = <T,>(xs: readonly T[]) => xs[Math.floor(Math.random() * xs.length)];
/** Particles for this area at one per `per` square pixels, within [min, max]. */
const count = (w: number, h: number, per: number, min: number, max: number) => Math.round(Math.min(max, Math.max(min, (w * h) / per)));

function surface(size: number): [Sprite, CanvasRenderingContext2D] {
  const c = document.createElement("canvas");
  c.width = c.height = Math.ceil(size);
  return [c, c.getContext("2d")!];
}

/** A soft round dot: a bright core fading to nothing at the edge. */
function glow([r, g, b]: RGB, core = 0.18): Sprite {
  const s = 64, [c, x] = surface(s);
  const grad = x.createRadialGradient(s / 2, s / 2, 0, s / 2, s / 2, s / 2);
  grad.addColorStop(0, `rgba(${r},${g},${b},1)`);
  grad.addColorStop(core, `rgba(${r},${g},${b},0.75)`);
  grad.addColorStop(0.45, `rgba(${r},${g},${b},0.18)`);
  grad.addColorStop(1, `rgba(${r},${g},${b},0)`);
  x.fillStyle = grad;
  x.fillRect(0, 0, s, s);
  return c;
}

/** An out-of-focus disc: nearly flat, with a soft rim. */
function bokeh([r, g, b]: RGB): Sprite {
  const s = 96, [c, x] = surface(s);
  const grad = x.createRadialGradient(s / 2, s / 2, 0, s / 2, s / 2, s / 2);
  grad.addColorStop(0, `rgba(${r},${g},${b},0.85)`);
  grad.addColorStop(0.55, `rgba(${r},${g},${b},0.7)`);
  grad.addColorStop(0.8, `rgba(${r},${g},${b},0.28)`);
  grad.addColorStop(1, `rgba(${r},${g},${b},0)`);
  x.fillStyle = grad;
  x.fillRect(0, 0, s, s);
  return c;
}

function dot(ctx: CanvasRenderingContext2D, img: Sprite, x: number, y: number, radius: number, alpha: number) {
  if (alpha <= 0.004) return;
  ctx.globalAlpha = alpha;
  ctx.drawImage(img, x - radius, y - radius, radius * 2, radius * 2);
}

/** Draws a sprite centred on x,y, turned by rot and squashed to sx (a flat thing seen edge-on). */
function stamp(ctx: CanvasRenderingContext2D, dpr: number, img: Sprite, x: number, y: number, size: number, rot: number, sx = 1) {
  const c = Math.cos(rot) * dpr, s = Math.sin(rot) * dpr;
  ctx.setTransform(c * sx, s * sx, -s, c, x * dpr, y * dpr);
  ctx.drawImage(img, -size / 2, -size / 2, size, size);
}

function layers(...ps: (Painter | null)[]): Painter | null {
  const list = ps.filter((p): p is Painter => !!p);
  if (!list.length) return null;
  return {
    update(dt) { for (const p of list) p.update(dt); },
    draw(ctx, dpr) { for (const p of list) { p.draw(ctx, dpr); ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.globalAlpha = 1; } },
    poke(x, y) { for (const p of list) p.poke?.(x, y); },
  };
}

const NO_FIELD: Field = { x: 0, y: 0, presence: 0, sweep: 0 };

/** Moves b away from the pointer (push px/s at its centre; a negative push draws it in) and by its fading kick. */
function steer(b: Body, f: Field, dt: number, push: number, radius: number) {
  if (b.kx || b.ky) {
    const k = Math.exp(-dt * 2.2);
    b.kx = Math.abs(b.kx) < 0.5 ? 0 : b.kx * k;
    b.ky = Math.abs(b.ky) < 0.5 ? 0 : b.ky * k;
    b.x += b.kx * dt;
    b.y += b.ky * dt;
  }
  if (f.presence < 0.02 || !push) return;
  const dx = b.x - f.x, dy = b.y - f.y, d2 = dx * dx + dy * dy;
  if (d2 >= radius * radius || d2 < 1) return;
  const d = Math.sqrt(d2), k = (1 - d / radius) ** 2 * push * f.presence * dt;
  b.x += (dx / d) * k;
  b.y += (dy / d) * k;
}

/** A click's shove: bodies within radius fly out from x, y (and a little up). */
function kick(list: Body[], x: number, y: number, power: number, radius: number) {
  for (const b of list) {
    const dx = b.x - x, dy = b.y - y, d = Math.hypot(dx, dy);
    if (d >= radius || d < 0.5) continue;
    const k = power * (1 - d / radius) * rnd(0.7, 1.15);
    b.kx += (dx / d) * k;
    b.ky += (dy / d) * k - power * 0.15;
  }
}

// ---------------------------------------------------------------- sparks (what a click throws out)

interface Spark2 { x: number; y: number; vx: number; vy: number; age: number; life: number; r: number; img: Sprite; tw: number }
interface SparkOpts { n: number; speed: number; life: readonly [number, number]; size: readonly [number, number]; grav: number }

/** Soft sparks thrown out of a clicked point; they slow down, drift (grav px/s², negative rises) and fade. */
function sparks(colors: readonly RGB[], o: SparkOpts): Painter {
  const imgs = colors.map(c => glow(c, 0.2));
  const list: Spark2[] = [];
  return {
    update(dt) {
      const k = Math.exp(-dt * 2.4);
      for (let i = list.length - 1; i >= 0; i--) {
        const s = list[i];
        if ((s.age += dt) >= s.life) { list[i] = list[list.length - 1]; list.pop(); continue; }
        s.vx *= k;
        s.vy = s.vy * k + o.grav * dt;
        s.x += s.vx * dt;
        s.y += s.vy * dt;
      }
    },
    draw(ctx) {
      for (const s of list) {
        const p = s.age / s.life, a = (p < 0.12 ? p / 0.12 : 1 - (p - 0.12) / 0.88) * (0.7 + 0.3 * Math.sin(s.age * s.tw));
        dot(ctx, s.img, s.x, s.y, s.r, a);
      }
    },
    poke(x, y) {
      for (let i = 0; i < o.n && list.length < 240; i++) {
        const a = Math.random() * TAU, v = o.speed * Math.sqrt(Math.random()) * rnd(0.6, 1);
        list.push({ x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, age: 0, life: rnd(o.life[0], o.life[1]), r: rnd(o.size[0], o.size[1]), img: pick(imgs), tw: rnd(6, 14) });
      }
    },
  };
}

// ---------------------------------------------------------------- stars

interface Star { x: number; y: number; r: number; a: number; speed: number; phase: number; c: string; halo: Sprite | null }

/** Star colours as in the 3D sky: mostly white, some blue-white, some warm. */
const STAR_TINTS: readonly RGB[] = [[255, 255, 255], [255, 255, 255], [255, 255, 255], [202, 216, 255], [155, 180, 255], [255, 241, 216], [255, 201, 150]];
interface Meteor { x: number; y: number; vx: number; vy: number; age: number; life: number }

/**
 * A twinkling star field over the top `top` of the view. With `tints` the
 * stars take the 3D sky's colours and the brightest few get a soft halo.
 */
function stars(w: number, h: number, per: number, maxAlpha: number, meteors: boolean, top = 1, field = NO_FIELD, tints = false): Painter {
  let t = 0;
  const halos = tints ? STAR_TINTS.map(c => glow(c, 0.12)) : [];
  const list: Star[] = Array.from({ length: count(w, h * top, per, 12, tints ? 340 : 260) }, () => {
    const big = Math.random() < 0.08, k = tints ? Math.floor(Math.random() * STAR_TINTS.length) : 0;
    return {
      x: Math.random() * w, y: Math.random() * h * top, r: big ? rnd(1, 1.4) : rnd(0.6, 1.05),
      a: big ? rnd(0.35, maxAlpha) : rnd(0.18, maxAlpha * 0.85), speed: rnd(0.25, 1.1), phase: Math.random() * TAU,
      c: `rgb(${STAR_TINTS[k].join(",")})`, halo: tints && big && Math.random() < 0.6 ? halos[k] : null,
    };
  });
  let meteor: Meteor | null = null;
  let nextMeteor = rnd(8, 18);
  const shoot = (x: number, y: number, dir = Math.random() < 0.5 ? -1 : 1) => {
    const angle = rnd(0.32, 0.6), speed = rnd(650, 900);
    meteor = { x, y, vx: dir * Math.cos(angle) * speed, vy: Math.sin(angle) * speed, age: 0, life: rnd(0.7, 1.1) };
  };

  return {
    update(dt) {
      t += dt;
      if (!meteors) return;
      if (meteor) {
        meteor.age += dt;
        meteor.x += meteor.vx * dt;
        meteor.y += meteor.vy * dt;
        if (meteor.age > meteor.life) { meteor = null; nextMeteor = rnd(20, 40); }
      } else if ((nextMeteor -= dt) <= 0) {
        const dir = Math.random() < 0.5 ? -1 : 1;
        shoot(dir > 0 ? rnd(0.05, 0.55) * w : rnd(0.45, 0.95) * w, rnd(0.02, 0.35) * h, dir);
      }
    },
    draw(ctx) {
      ctx.fillStyle = "#fff";
      const near = field.presence > 0.02, R = 130;
      for (const s of list) {
        let a = s.a * (0.65 + 0.35 * Math.sin(t * s.speed + s.phase)) * (top < 1 ? 1 - (s.y / (h * top)) ** 2 : 1), r = s.r;
        if (near) {
          // Stars by the pointer wake up a little.
          const d = Math.hypot(s.x - field.x, s.y - field.y);
          if (d < R) { const k = (1 - d / R) * field.presence; a = Math.min(1, a * (1 + 1.6 * k)); r *= 1 + 0.45 * k; }
        }
        if (s.halo) dot(ctx, s.halo, s.x, s.y, r * 7, a * 0.35);
        ctx.globalAlpha = a;
        if (tints) ctx.fillStyle = s.c;
        ctx.beginPath();
        ctx.arc(s.x, s.y, r, 0, TAU);
        ctx.fill();
      }
      if (meteor) {
        const m = meteor, p = m.age / m.life, fade = Math.sin(Math.PI * p) * 0.45;
        const len = 0.16, tx = m.x - m.vx * len, ty = m.y - m.vy * len;
        const grad = ctx.createLinearGradient(m.x, m.y, tx, ty);
        grad.addColorStop(0, "rgba(255,255,255,1)");
        grad.addColorStop(1, "rgba(255,255,255,0)");
        ctx.globalAlpha = fade;
        ctx.strokeStyle = grad;
        ctx.lineWidth = 1.2;
        ctx.lineCap = "round";
        ctx.beginPath();
        ctx.moveTo(m.x, m.y);
        ctx.lineTo(tx, ty);
        ctx.stroke();
      }
    },
    poke(x, y) { if (meteors) { shoot(x, y); nextMeteor = rnd(20, 40); } },
  };
}

// ---------------------------------------------------------------- snow

/**
 * A six-armed snow crystal, `px` CSS pixels across, drawn at twice that for
 * sharp edges. Four kinds: fern (branched arms), plate (a hexagon heart),
 * dendrite (three pairs of branches) and star (twelve rays, long and short).
 */
function crystal(kind: number, px: number, [r, g, b]: RGB): Sprite {
  const s = px * 2, [c, x] = surface(s);
  const R = s / 2 - Math.max(2, s * 0.09);
  x.translate(s / 2, s / 2);
  x.lineCap = "round";
  x.lineJoin = "round";
  x.strokeStyle = `rgb(${r},${g},${b})`;
  x.lineWidth = Math.max(1.25, s * 0.052);
  x.shadowColor = "rgba(170,210,255,0.9)";
  x.shadowBlur = s * 0.1;
  const branch = (at: number, len: number) => {
    for (const d of [-1, 1]) {
      x.moveTo(0, -R * at);
      x.lineTo(d * R * len * 0.82, -R * at - R * len * 0.58);
    }
  };
  for (let i = 0; i < 6; i++) {
    x.rotate(TAU / 6);
    x.beginPath();
    x.moveTo(0, 0);
    x.lineTo(0, -R);
    if (kind === 0) { branch(0.42, 0.3); branch(0.7, 0.2); }
    else if (kind === 1) { branch(0.62, 0.26); x.moveTo(0, -R * 0.34); x.lineTo(R * 0.34 * Math.sin(TAU / 6), -R * 0.34 * Math.cos(TAU / 6)); }
    else if (kind === 2) { branch(0.3, 0.3); branch(0.52, 0.24); branch(0.74, 0.16); }
    else { x.moveTo(0, 0); x.lineTo(R * 0.55 * Math.sin(TAU / 12), -R * 0.55 * Math.cos(TAU / 12)); branch(0.66, 0.2); }
    x.stroke();
  }
  return c;
}

interface Flake extends Body {
  size: number; a: number; vy: number; depth: number;
  sway: number; speed: number; phase: number; rot: number; vr: number; img: Sprite | null;
}
interface SnowOpts {
  /** Area (px²) per particle of each kind; 0 for none. */
  dots: number; crystals: number; discs: number;
  /** Overall brightness and fall speed, 1 = Christmas. */
  alpha: number; speed: number; tint: RGB;
  /** Crystal sizes in px, and the size and alpha of the discs. */
  sizes: readonly number[]; disc?: readonly [number, number]; discAlpha?: readonly [number, number];
}

/** Falling snow: far dots, mid crystals that turn as they fall, near out-of-focus discs. One wind for all. */
function snow(w: number, h: number, o: SnowOpts, field = NO_FIELD): Painter {
  const dotImg = glow(o.tint, 0.3), discImg = bokeh(o.tint);
  const kinds = o.crystals ? o.sizes.flatMap(px => [0, 1, 2, 3].map(k => crystal(k, px, o.tint))) : [];
  let t = 0;
  const list: Flake[] = [];
  const place = (f: Flake, y: number) => { f.x = Math.random() * w; f.y = y; return f; };
  const add = (n: number, make: () => Omit<Flake, "x" | "y" | "phase" | "kx" | "ky">) => {
    for (let i = 0; i < n; i++) list.push(place({ ...make(), x: 0, y: 0, kx: 0, ky: 0, phase: Math.random() * TAU }, Math.random() * h));
  };
  if (o.dots) add(count(w, h, o.dots, 10, 240), () => {
    const d = Math.random() ** 1.5;
    return { size: 0.9 + d * 1.5, a: (0.2 + d * 0.45) * o.alpha, vy: (11 + d * 22) * o.speed, depth: 0.25 + d * 0.3, sway: rnd(4, 12), speed: rnd(0.3, 0.8), rot: 0, vr: 0, img: null };
  });
  if (o.crystals) add(count(w, h, o.crystals, 4, 90), () => {
    const img = pick(kinds), size = img.width / 2, d = Math.min(1, (size - o.sizes[0]) / Math.max(1, o.sizes[o.sizes.length - 1] - o.sizes[0]));
    return { size, a: (0.5 + d * 0.4) * o.alpha, vy: (24 + d * 30 + rnd(-4, 6)) * o.speed, depth: 0.55 + d * 0.35, sway: rnd(10, 26), speed: rnd(0.35, 0.9), rot: Math.random() * TAU, vr: rnd(-0.7, 0.7), img };
  });
  if (o.discs && o.disc && o.discAlpha) {
    const [s0, s1] = o.disc, [a0, a1] = o.discAlpha;
    add(count(w, h, o.discs, 2, 14), () => {
      const d = Math.random();
      return { size: s0 + d * (s1 - s0), a: a1 - d * (a1 - a0), vy: (58 + d * 40) * o.speed, depth: 1 + d * 0.5, sway: rnd(14, 30), speed: rnd(0.3, 0.6), rot: 0, vr: 0, img: discImg };
    });
  }
  return {
    update(dt) {
      t += dt;
      const wind = Math.sin(t * 0.13) * 13 + Math.sin(t * 0.31 + 1.3) * 6 + 4 + field.sweep * 0.12;
      for (const f of list) {
        f.y += f.vy * dt;
        f.x += (wind * f.depth + Math.cos(t * f.speed + f.phase) * f.sway) * dt;
        steer(f, field, dt, 150 * f.depth, 70 + 60 * f.depth);
        f.rot += (f.vr + f.kx * 0.004) * dt;
        const m = f.size + 4;
        if (f.y > h + m) { place(f, -m); f.kx = f.ky = 0; }
        if (f.x < -m) f.x += w + 2 * m; else if (f.x > w + m) f.x -= w + 2 * m;
      }
    },
    poke(x, y) { kick(list, x, y, 260, 190); },
    draw(ctx, dpr) {
      for (const f of list) {
        if (!f.img) { dot(ctx, dotImg, f.x, f.y, f.size * 1.8, f.a); continue; }
        if (f.img === discImg) { dot(ctx, discImg, f.x, f.y, f.size / 2, f.a); continue; }
        ctx.globalAlpha = f.a * (0.82 + 0.18 * Math.sin(t * 1.7 + f.phase));
        stamp(ctx, dpr, f.img, f.x, f.y, f.size, f.rot);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
    },
  };
}

const SNOW: RGB = [255, 255, 255], ICE: RGB = [214, 234, 255];

// ---------------------------------------------------------------- soft lights (Christmas bokeh, fireflies)

interface Light { x: number; y: number; r: number; a: number; img: Sprite; speed: number; phase: number }

/** Out-of-focus fairy lights far in the background, breathing slowly. */
const FAIRY: RGB[] = [[255, 196, 92], [255, 196, 92], [255, 74, 74], [64, 214, 122], [86, 160, 255]];

function lights(w: number, h: number, colors: readonly RGB[] = FAIRY, per = 52000, alpha = 1): Painter {
  const imgs = colors.map(c => bokeh(c));
  let t = 0;
  const list: Light[] = Array.from({ length: count(w, h, per, 6, 34) }, () => ({
    x: Math.random() * w, y: Math.random() * h, r: rnd(7, 22), a: rnd(0.1, 0.3) * alpha, img: pick(imgs),
    speed: rnd(0.4, 1.1), phase: Math.random() * TAU,
  }));
  return {
    update(dt) { t += dt; },
    draw(ctx) {
      for (const l of list) dot(ctx, l.img, l.x, l.y, l.r, l.a * (0.4 + 0.6 * (0.5 + 0.5 * Math.sin(t * l.speed + l.phase))));
    },
  };
}

interface Fly extends Body { heading: number; v: number; r: number; a: number; speed: number; phase: number }

/** Fireflies wandering over the bottom `band` of the viewport. */
function fireflies(w: number, h: number, per: number, max: number, band: number, alpha: number, field = NO_FIELD): Painter {
  const img = glow([226, 240, 110], 0.12);
  let t = 0;
  const top = h * (1 - band);
  const list: Fly[] = Array.from({ length: count(w, h * band, per, 4, max) }, () => ({
    x: Math.random() * w, y: top + (h - top) * Math.random() ** 0.6, kx: 0, ky: 0, heading: Math.random() * TAU, v: rnd(5, 14),
    r: rnd(7, 12), a: rnd(0.55, 1) * alpha, speed: rnd(0.5, 1.1), phase: Math.random() * TAU,
  }));
  return {
    update(dt) {
      t += dt;
      for (const f of list) {
        f.heading += (Math.random() - 0.5) * 2.4 * dt;
        f.x += Math.cos(f.heading) * f.v * dt;
        f.y += Math.sin(f.heading) * f.v * dt * 0.7;
        // Drawn to the pointer, gently, from a fair way off.
        steer(f, field, dt, -38, 280);
        if (f.x < -10) f.x = w + 10; else if (f.x > w + 10) f.x = -10;
        if (f.y < top) f.heading = Math.abs(f.heading) % Math.PI; // turn back down
        else if (f.y > h - 4) f.heading = -(Math.abs(f.heading) % Math.PI); // and back up
      }
    },
    draw(ctx) {
      for (const f of list) {
        const p = 0.5 + 0.5 * Math.sin(t * f.speed + f.phase);
        dot(ctx, img, f.x, f.y, f.r, f.a * (0.08 + 0.92 * p * p));
      }
    },
    poke(x, y) { kick(list, x, y, 140, 220); },
  };
}

// ---------------------------------------------------------------- flat things that tumble (petals, leaves, confetti)

interface Tumbler extends Body {
  size: number; a: number; vy: number; drift: number; sway: number; speed: number; phase: number;
  rot: number; vr: number; flip: number; vflip: number; img: Sprite;
}
interface TumbleOpts {
  per: number; min: number; max: number; size: readonly [number, number]; alpha: readonly [number, number];
  fall: readonly [number, number]; sway: readonly [number, number]; spin: number; flip: readonly [number, number]; wind: number;
}

/** Sprites that fall, sway from side to side, spin and turn over. */
function tumble(w: number, h: number, imgs: readonly Sprite[], o: TumbleOpts, field = NO_FIELD): Painter {
  let t = 0;
  const make = (y: number): Tumbler => ({
    x: Math.random() * w, y, kx: 0, ky: 0, size: rnd(o.size[0], o.size[1]), a: rnd(o.alpha[0], o.alpha[1]), vy: rnd(o.fall[0], o.fall[1]),
    drift: rnd(0.5, 1.2), sway: rnd(o.sway[0], o.sway[1]), speed: rnd(0.7, 1.6), phase: Math.random() * TAU,
    rot: Math.random() * TAU, vr: rnd(-o.spin, o.spin), flip: Math.random() * TAU, vflip: rnd(o.flip[0], o.flip[1]), img: pick(imgs),
  });
  const list = Array.from({ length: count(w, h, o.per, o.min, o.max) }, () => make(Math.random() * h));
  return {
    update(dt) {
      t += dt;
      const gust = o.wind * (0.6 + 0.4 * Math.sin(t * 0.17) + 0.25 * Math.sin(t * 0.43 + 2)) + field.sweep * 0.14;
      for (let i = 0; i < list.length; i++) {
        const f = list[i], swing = Math.cos(t * f.speed + f.phase);
        f.y += f.vy * (0.72 + 0.28 * Math.abs(swing)) * dt;
        f.x += (gust * f.drift + swing * f.sway) * dt;
        steer(f, field, dt, 190, 130);
        // A shove spins it and turns it over faster for a while.
        const shove = Math.min(4, (Math.abs(f.kx) + Math.abs(f.ky)) * 0.012);
        f.rot += (f.vr * (1 + shove) + swing * 0.5) * dt;
        f.flip += f.vflip * shove * dt;
        f.flip += f.vflip * dt;
        const m = f.size + 6;
        if (f.y > h + m) list[i] = make(-m);
        if (f.x < -m) f.x += w + 2 * m; else if (f.x > w + m) f.x -= w + 2 * m;
      }
    },
    draw(ctx, dpr) {
      for (const f of list) {
        const sx = Math.cos(f.flip);
        ctx.globalAlpha = f.a * (0.75 + 0.25 * Math.abs(sx));
        stamp(ctx, dpr, f.img, f.x, f.y, f.size, f.rot, Math.abs(sx) < 0.12 ? 0.12 : sx);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    },
    poke(x, y) { kick(list, x, y, 300, 200); },
  };
}

/** A cherry-blossom petal: a rounded heart with a notch at the top, deeper pink at the base. */
function petal(light: string, deep: string): Sprite {
  const s = 40, [c, x] = surface(s), R = 17;
  x.translate(s / 2, s / 2);
  const g = x.createRadialGradient(0, R * 0.8, 1, 0, 0, R * 1.5);
  g.addColorStop(0, deep);
  g.addColorStop(0.75, light);
  g.addColorStop(1, "#fff");
  x.fillStyle = g;
  x.beginPath();
  x.moveTo(0, R);
  x.bezierCurveTo(-R * 1.05, R * 0.35, -R * 0.85, -R * 0.9, -R * 0.14, -R * 0.82);
  x.quadraticCurveTo(0, -R * 0.55, R * 0.14, -R * 0.82);
  x.bezierCurveTo(R * 0.85, -R * 0.9, R * 1.05, R * 0.35, 0, R);
  x.fill();
  x.strokeStyle = "rgba(214,84,132,0.35)";
  x.lineWidth = 1;
  x.beginPath();
  x.moveTo(0, R * 0.85);
  x.lineTo(0, -R * 0.2);
  x.stroke();
  return c;
}

const MAPLE = [[0, -50], [8, -33], [17, -37], [13, -13], [33, -25], [32, -16], [48, -12], [39, -2], [45, 7], [23, 17], [27, 30], [4, 24], [3, 46]] as const;

/** An autumn leaf: maple (0), oak (1) or a plain pointed one (2), lit from one side. */
function leaf(kind: number, light: string, dark: string): Sprite {
  const s = 64, [c, x] = surface(s), k = s / 112;
  x.translate(s / 2, s / 2);
  x.scale(k, k);
  const g = x.createLinearGradient(-40, -40, 40, 40);
  g.addColorStop(0, light);
  g.addColorStop(1, dark);
  x.fillStyle = g;
  x.lineJoin = "round";
  x.beginPath();
  if (kind === 0) {
    x.moveTo(0, -50);
    for (const [px, py] of MAPLE) x.lineTo(px, py);
    for (let i = MAPLE.length - 1; i >= 0; i--) x.lineTo(-MAPLE[i][0], MAPLE[i][1]);
  } else {
    const n = 40, half = (u: number) => kind === 1
      ? 25 * Math.sin(Math.PI * u) ** 0.7 * (0.72 + 0.28 * Math.cos(u * TAU * 4.5)) + 1.5
      : 24 * Math.sin(Math.PI * u ** 0.8) ** 1.2;
    x.moveTo(0, -48);
    for (let i = 1; i <= n; i++) x.lineTo(half(i / n), -48 + (i / n) * 88);
    for (let i = n; i >= 0; i--) x.lineTo(-half(i / n), -48 + (i / n) * 88);
  }
  x.closePath();
  x.fill();
  x.strokeStyle = "rgba(60,24,6,0.45)";
  x.lineWidth = 2.2;
  x.lineCap = "round";
  x.beginPath();
  x.moveTo(0, -38); x.lineTo(0, 52);
  for (const y of [-14, 6]) { x.moveTo(0, y + 12); x.lineTo(20, y - 4); x.moveTo(0, y + 12); x.lineTo(-20, y - 4); }
  x.stroke();
  return c;
}

function chip(color: string, round: boolean): Sprite {
  const s = 24, [c, x] = surface(s);
  x.fillStyle = color;
  if (round) { x.beginPath(); x.arc(s / 2, s / 2, s * 0.3, 0, TAU); x.fill(); } else x.fillRect(s * 0.2, s * 0.08, s * 0.6, s * 0.84);
  return c;
}

const PETALS = () => [petal("#ffd3e2", "#ff8db5"), petal("#ffe4ee", "#ffa3c4"), petal("#ffc4d9", "#f9719f"), petal("#fff1f6", "#ffb7d0")];
const LEAVES = () => [
  leaf(0, "#f6b23c", "#d9601f"), leaf(0, "#e8552b", "#a3231c"), leaf(0, "#f3c64a", "#e08a1e"),
  leaf(1, "#c9853a", "#7c4a1e"), leaf(1, "#e39a2f", "#b0561c"), leaf(2, "#f0a63a", "#c3501f"), leaf(2, "#b5492a", "#75301c"),
];
const CONFETTI = () => ["#ffd257", "#ff5e8a", "#5fd4ff", "#ffffff", "#a98bff", "#6ee7a8"].flatMap(c => [chip(c, false), chip(c, false), chip(c, true)]);

// ---------------------------------------------------------------- New Year fireworks

interface Rocket { x: number; y: number; vx: number; vy: number; top: number; hue: number }
interface Spark { x: number; y: number; vx: number; vy: number; age: number; life: number; hue: number; size: number; drag: number; grav: number; crackle: boolean }
interface Flash { x: number; y: number; age: number; img: Sprite }

const SHELLS: { rgb: RGB; css: string }[] = ([
  [255, 208, 96], [255, 92, 110], [108, 208, 255], [196, 140, 255], [120, 240, 170], [255, 150, 60], [255, 255, 255],
] as RGB[]).map(rgb => ({ rgb, css: `rgb(${rgb.join(",")})` }));

/** Rockets climb from the bottom edge and burst into shells of sparks that fall, fade and crackle. */
function fireworks(w: number, h: number): Painter {
  const flashes = SHELLS.map(s => glow(s.rgb, 0.1));
  const rockets: Rocket[] = [], sparks: Spark[] = [], flares: Flash[] = [];
  const busy = Math.max(0.55, Math.min(1.4, w / 1300));
  let next = 0.1, cool = 0;

  const burst = (x: number, y: number, hue: number) => {
    const kind = Math.random(), power = rnd(180, 310) * Math.min(1, Math.max(0.6, h / 900));
    const second = Math.random() < 0.5 ? (hue + 1 + Math.floor(Math.random() * (SHELLS.length - 1))) % SHELLS.length : hue;
    const willow = kind > 0.82, ring = kind < 0.2;
    const n = Math.min(Math.max(0, 1100 - sparks.length), willow ? 80 : ring ? 64 : 116);
    for (let i = 0; i < n; i++) {
      const a = ring ? (i / n) * TAU : Math.random() * TAU;
      const v = power * (ring ? rnd(0.94, 1) : willow ? rnd(0.35, 0.8) : Math.sqrt(Math.random()) * 0.98 + 0.02);
      const inner = !ring && !willow && v < power * 0.55;
      sparks.push({
        x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v - (willow ? 20 : 0), age: 0, life: willow ? rnd(2.2, 3) : rnd(1.3, 2.1),
        hue: willow ? 0 : inner ? second : hue, size: willow ? 1.4 : rnd(1.6, 2.4),
        drag: willow ? 1.6 : 1.9, grav: willow ? 95 : 58, crackle: !willow && Math.random() < 0.3,
      });
    }
    flares.push({ x, y, age: 0, img: flashes[hue] });
  };

  return {
    update(dt) {
      cool = Math.max(0, cool - dt);
      if ((next -= dt) <= 0 && rockets.length < 5) {
        next = rnd(0.2, 0.75) / busy;
        const x = rnd(0.08, 0.92) * w;
        rockets.push({ x, y: h + 8, vx: rnd(-28, 28), vy: -rnd(0.72, 1) * Math.sqrt(2 * 300 * h * 0.82), top: rnd(0.1, 0.42) * h, hue: Math.floor(Math.random() * (SHELLS.length - 1)) });
      }
      for (let i = rockets.length - 1; i >= 0; i--) {
        const r = rockets[i];
        r.vy += 300 * dt;
        r.x += r.vx * dt;
        r.y += r.vy * dt;
        if (Math.random() < 0.8 && sparks.length < 1100) sparks.push({
          x: r.x, y: r.y, vx: rnd(-14, 14), vy: rnd(10, 50), age: 0, life: rnd(0.25, 0.5), hue: -1, size: 1.1, drag: 1, grav: 40, crackle: false,
        });
        if (r.vy > -70 || r.y < r.top) { burst(r.x, r.y, r.hue); rockets.splice(i, 1); }
      }
      for (let i = sparks.length - 1; i >= 0; i--) {
        const s = sparks[i], k = Math.exp(-s.drag * dt);
        s.age += dt;
        if (s.age >= s.life) { sparks[i] = sparks[sparks.length - 1]; sparks.pop(); continue; }
        s.vx *= k;
        s.vy = s.vy * k + s.grav * dt;
        s.x += s.vx * dt;
        s.y += s.vy * dt;
      }
      for (let i = flares.length - 1; i >= 0; i--) if ((flares[i].age += dt) > 0.5) flares.splice(i, 1);
    },
    draw(ctx) {
      ctx.globalCompositeOperation = "lighter";
      for (const f of flares) dot(ctx, f.img, f.x, f.y, 90 + f.age * 320, (1 - f.age / 0.5) ** 2 * 0.6);
      ctx.lineCap = "round";
      for (const s of sparks) {
        const p = s.age / s.life;
        let a = p < 0.6 ? 1 : 1 - (p - 0.6) / 0.4;
        if (s.crackle && p > 0.45) a *= Math.random() < 0.5 ? 1 : 0.15;
        if (a <= 0.02) continue;
        if (s.hue >= 0 && p < 0.75) dot(ctx, flashes[s.hue], s.x, s.y, 7, a * 0.5);
        ctx.globalAlpha = a;
        ctx.strokeStyle = SHELLS[Math.max(0, s.hue)].css;
        ctx.lineWidth = s.size;
        ctx.beginPath();
        ctx.moveTo(s.x - s.vx * 0.09, s.y - s.vy * 0.09);
        ctx.lineTo(s.x, s.y);
        ctx.stroke();
      }
      ctx.strokeStyle = "#fff3d0";
      ctx.lineWidth = 2;
      for (const r of rockets) {
        ctx.globalAlpha = 0.9;
        ctx.beginPath();
        ctx.moveTo(r.x - r.vx * 0.03, r.y - r.vy * 0.03);
        ctx.lineTo(r.x, r.y);
        ctx.stroke();
      }
      ctx.globalCompositeOperation = "source-over";
    },
    poke(x, y) {
      // A shell bursts where you click; a short cool-down, so clicking fast cannot pile them up.
      if (cool > 0) return;
      cool = 0.35;
      burst(x, y, Math.floor(Math.random() * (SHELLS.length - 1)));
    },
  };
}

/** Runs a painter for `seconds` before it is first shown, so the scene opens mid-show. */
function warm(p: Painter, seconds: number): Painter {
  for (let t = 0; t < seconds; t += 1 / 30) p.update(1 / 30);
  return p;
}

// ---------------------------------------------------------------- Halloween bats

interface Bat extends Body { base: number; vx: number; s: number; a: number; flap: number; phase: number; bob: number }

/** A bat silhouette centred on 0,0 with half-wingspan s; f in [-1, 1] is the wing beat. */
function batPath(ctx: CanvasRenderingContext2D, s: number, f: number) {
  const tip = -0.45 * f * s;
  ctx.beginPath();
  for (const d of [-1, 1]) {
    ctx.moveTo(0, -0.1 * s);
    // the leading edge up to the wing tip...
    ctx.quadraticCurveTo(d * 0.45 * s, -0.42 * s + tip * 0.5, d * s, tip - 0.28 * s);
    // ...and back along the scalloped trailing edge, three fingers deep
    ctx.quadraticCurveTo(d * 0.86 * s, tip * 0.7 - 0.02 * s, d * 0.8 * s, tip * 0.65 + 0.14 * s);
    ctx.quadraticCurveTo(d * 0.66 * s, tip * 0.45 + 0.0 * s, d * 0.52 * s, tip * 0.4 + 0.24 * s);
    ctx.quadraticCurveTo(d * 0.38 * s, tip * 0.2 + 0.1 * s, d * 0.2 * s, tip * 0.1 + 0.26 * s);
    ctx.lineTo(0, 0.14 * s);
    ctx.closePath();
  }
  ctx.ellipse(0, 0.02 * s, 0.1 * s, 0.19 * s, 0, 0, TAU);
  ctx.moveTo(-0.08 * s, -0.12 * s); ctx.lineTo(-0.07 * s, -0.27 * s); ctx.lineTo(-0.02 * s, -0.16 * s);
  ctx.moveTo(0.08 * s, -0.12 * s); ctx.lineTo(0.07 * s, -0.27 * s); ctx.lineTo(0.02 * s, -0.16 * s);
  ctx.fill();
}

function bats(w: number, h: number, n: number, size: readonly [number, number], alpha: readonly [number, number], color: string, field = NO_FIELD): Painter {
  let t = 0;
  const make = (x?: number): Bat => {
    const dir = Math.random() < 0.5 ? -1 : 1, s = rnd(size[0], size[1]);
    return {
      x: x ?? (dir > 0 ? -40 : w + 40), y: 0, kx: 0, ky: 0, base: rnd(0.06, 0.62) * h, vx: dir * rnd(26, 58), s,
      a: rnd(alpha[0], alpha[1]), flap: rnd(7, 10), phase: Math.random() * TAU, bob: rnd(12, 30),
    };
  };
  const list = Array.from({ length: n }, () => make(Math.random() * w));
  return {
    update(dt) {
      t += dt;
      for (let i = list.length - 1; i >= 0; i--) {
        const b = list[i];
        b.x += b.vx * dt;
        b.base += Math.sin(t * 0.07 + b.phase) * 3 * dt;
        b.y = b.base + Math.sin(t * 0.8 + b.phase) * b.bob;
        // They veer away from the pointer: the push moves the flight line, not just this frame.
        const y = b.y;
        steer(b, field, dt, 240, 150);
        b.base = Math.max(-0.05 * h, Math.min(0.8 * h, b.base + b.y - y));
        if (b.x < -60 || b.x > w + 60) {
          if (i >= n) list.splice(i, 1); // one that a click sent out
          else list[i] = make();
        }
      }
    },
    draw(ctx) {
      ctx.fillStyle = color;
      for (const b of list) {
        ctx.globalAlpha = b.a;
        ctx.save();
        ctx.translate(b.x, b.y);
        ctx.rotate(Math.sign(b.vx) * 0.12 + Math.cos(t * 0.8 + b.phase) * 0.1);
        batPath(ctx, b.s, Math.sin(t * b.flap + b.phase));
        ctx.restore();
      }
    },
    poke(x, y) {
      // Two or three bats burst out of the spot and fly off; the rest swerve.
      kick(list, x, y, 220, 200);
      for (let k = 0; k < 3 && list.length < n + 6; k++) {
        const b = make(x), dir = Math.random() < 0.5 ? -1 : 1;
        Object.assign(b, { vx: dir * rnd(80, 120), base: y, kx: dir * rnd(60, 120), ky: -rnd(40, 110) });
        list.push(b);
      }
    },
  };
}

// ---------------------------------------------------------------- scenes

const BLOSSOM: RGB[] = [[255, 166, 200], [168, 240, 184], [255, 224, 236]];

/**
 * The scene of a season for a w × h viewport. With `still` (reduced motion)
 * nothing that falls or flies is made: only what can stand still. `field`
 * is the pointer: what falls drifts in its sweep and away from it, fireflies
 * come to it, bats veer; a click on the background (poke) throws sparks and
 * shoves what is near, bursts a firework, sends a meteor or a few bats.
 */
export function createScene(season: Season, w: number, h: number, still: boolean, field: Field = NO_FIELD): Scene {
  const puff = (colors: readonly RGB[], o: Partial<SparkOpts> = {}) =>
    sparks(colors, { n: 26, speed: 260, life: [0.9, 1.6], size: [3, 6], grav: 30, ...o });
  switch (season) {
    case "stars":
      return {
        back: still ? stars(w, h, 5200, 0.62, false, 1, NO_FIELD, true)
          : layers(stars(w, h, 5200, 0.62, true, 1, field, true), puff([[234, 242, 255], [188, 208, 255]], { n: 18, speed: 160, grav: 0 })),
        front: null,
      };
    case "christmas":
      return still ? { back: lights(w, h), front: null } : {
        back: layers(lights(w, h), snow(w, h, { dots: 8500, crystals: 20000, discs: 0, alpha: 1, speed: 1, tint: SNOW, sizes: [10, 10, 13, 13, 17, 23] }, field),
          puff([[255, 255, 255], [255, 210, 120], [255, 120, 120]])),
        front: snow(w, h, { dots: 0, crystals: 110000, discs: 260000, alpha: 0.5, speed: 1.35, tint: SNOW, sizes: [12, 15], disc: [22, 44], discAlpha: [0.05, 0.11] }, field),
      };
    case "winter":
      return still ? { back: stars(w, h, 30000, 0.35, false, 0.6), front: null } : {
        back: layers(stars(w, h, 30000, 0.35, false, 0.6, field), snow(w, h, { dots: 8500, crystals: 30000, discs: 0, alpha: 0.85, speed: 0.6, tint: ICE, sizes: [9, 12, 15] }, field),
          puff([[255, 255, 255], [191, 227, 255]], { n: 30, speed: 220, grav: 10 })),
        front: snow(w, h, { dots: 0, crystals: 260000, discs: 480000, alpha: 0.42, speed: 0.75, tint: ICE, sizes: [12, 14], disc: [20, 38], discAlpha: [0.05, 0.1] }, field),
      };
    case "newyear":
      return still ? { back: stars(w, h, 22000, 0.4, false), front: null } : {
        back: layers(stars(w, h, 22000, 0.4, false, 1, field), warm(fireworks(w, h), 3),
          tumble(w, h, CONFETTI(), { per: 30000, min: 8, max: 60, size: [7, 12], alpha: [0.55, 0.9], fall: [38, 80], sway: [12, 34], spin: 2.4, flip: [3, 7], wind: 8 }, field)),
        front: tumble(w, h, CONFETTI(), { per: 150000, min: 3, max: 12, size: [7, 11], alpha: [0.3, 0.5], fall: [60, 100], sway: [14, 36], spin: 2.6, flip: [3, 7], wind: 8 }, field),
      };
    case "spring":
      return still ? { back: lights(w, h, BLOSSOM, 70000, 0.8), front: null } : {
        back: layers(lights(w, h, BLOSSOM, 70000, 0.8),
          tumble(w, h, PETALS(), { per: 17000, min: 10, max: 90, size: [9, 17], alpha: [0.55, 0.95], fall: [22, 46], sway: [16, 40], spin: 1.1, flip: [1.2, 3.2], wind: 26 }, field),
          puff([[255, 242, 176], [255, 255, 255], [255, 192, 214]], { speed: 200, grav: 12 })),
        front: tumble(w, h, PETALS(), { per: 150000, min: 3, max: 10, size: [13, 20], alpha: [0.28, 0.48], fall: [34, 58], sway: [18, 42], spin: 1.2, flip: [1.2, 3], wind: 30 }, field),
      };
    case "summer":
      return still ? { back: stars(w, h, 60000, 0.25, false, 0.5), front: null } : {
        back: layers(fireflies(w, h, 15000, 60, 0.5, 0.6, field), puff([[216, 255, 122], [255, 240, 122], [255, 231, 160]], { n: 30, speed: 150, life: [1.6, 2.6], grav: -22 })),
        front: fireflies(w, h, 60000, 9, 0.26, 0.4, field),
      };
    case "autumn":
      return still ? { back: null, front: null } : {
        back: layers(tumble(w, h, LEAVES(), { per: 24000, min: 8, max: 64, size: [15, 28], alpha: [0.6, 0.95], fall: [30, 62], sway: [26, 62], spin: 1.5, flip: [1, 2.6], wind: 20 }, field),
          puff([[255, 190, 90], [245, 120, 50], [255, 230, 170]], { speed: 220 })),
        front: tumble(w, h, LEAVES(), { per: 190000, min: 3, max: 8, size: [20, 30], alpha: [0.3, 0.5], fall: [44, 72], sway: [28, 60], spin: 1.5, flip: [1, 2.4], wind: 22 }, field),
      };
    case "halloween":
      return still ? { back: stars(w, h, 26000, 0.4, false), front: null } : {
        back: layers(stars(w, h, 26000, 0.4, false, 1, field), bats(w, h, count(w, h, 190000, 3, 8), [11, 20], [0.5, 0.8], "#b9a6d8", field),
          puff([[255, 138, 31], [185, 140, 255]], { n: 22, speed: 200, grav: -10 })),
        front: bats(w, h, count(w, h, 700000, 1, 2), [16, 24], [0.2, 0.3], "#8f7bb3", field),
      };
  }
}

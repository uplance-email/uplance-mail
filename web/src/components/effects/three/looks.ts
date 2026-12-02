// The eight seasonal scenes in 3D, built from kit.ts. Sizes and speeds are
// in world units; things meant to look the same at any depth are scaled by
// the half view height there (ctx.halfH). A click or tap on the page
// background reaches click() in NDC; what it does stays small and soft (no
// flashes: halos swell over 0.14 s, twinkles stay under 3 Hz).

import {
  BufferGeometry, CylinderGeometry, DoubleSide, DynamicDrawUsage, Euler, Group, InstancedBufferAttribute, InstancedMesh,
  Line, LineBasicMaterial, Matrix4, Mesh, Quaternion, ShaderMaterial, SphereGeometry, Vector2, Vector3,
} from "three";
import type { Season } from "../season";
import { bat, foil, mapleLeaf, ovalLeaf, petal, pumpkin } from "./geom";
import { CAM_Z, halo, pick, rgb, rnd, screenQuad, sparkAt, Sparks, sphereDir, sprites, Tumble, viewPlane, type Ctx, type Look } from "./kit";
import { AURORA_FRAG, BAT_FRAG, BAT_VERT, BAUBLE_FRAG, HORIZON_FRAG, NEBULA_FRAG, PUMPKIN_FRAG, SHAFTS_FRAG, SOLID_VERT, TEX_FRAG } from "./shaders";

/** A look and its wind (world units/s): a steady base and how much the slow gusts add. */
export interface Scene3D extends Look { wind: { base: number; gust: number } }

const _o = new Vector3(), _v = new Vector3(), _p = new Vector3(), _m = new Matrix4(), _q = new Quaternion(), _e = new Euler(), _s = new Vector3();

interface Puff { n: number; depth: number; speed: number; life: [number, number]; size: number; drag: number; grav: number; twinkle?: number; stretch?: number; flat?: boolean }

/** Sparks thrown out of the point under (nx, ny) at a depth; speed, size and fall are in half view heights, so it looks alike at any depth. */
function puff(ctx: Ctx, sparks: Sparks, nx: number, ny: number, colors: number[], o: Puff) {
  const hh = ctx.halfH(o.depth);
  ctx.atZ(nx, ny, CAM_Z - o.depth, _o);
  const cs = colors.map(rgb);
  const n = Math.round(o.n * Math.min(1, 0.45 + ctx.q * 0.55));
  for (let i = 0; i < n; i++) {
    if (o.flat) { const a = (i / n) * Math.PI * 2; _v.set(Math.cos(a), Math.sin(a), 0).multiplyScalar(o.speed * hh * rnd(0.92, 1)); }
    else { sphereDir(_v).multiplyScalar(o.speed * hh * rnd(0.35, 1)); _v.z *= 0.6; }
    sparks.emit(_o, _v, rnd(o.life[0], o.life[1]), pick(cs), o.size * hh * rnd(0.6, 1.25), o.drag, o.grav * hh, o.twinkle ? o.twinkle * rnd(0.6, 1) : 0, o.stretch ?? 0.03);
  }
}

/** Where an object is on screen (NDC) and whether a point is within k of its radius r there. */
function near(ctx: Ctx, at: Vector3, r: number, nx: number, ny: number, k: number): number {
  _p.copy(at).project(ctx.camera);
  const R = (r / (Math.max(0.1, CAM_Z - at.z) * ctx.u.uTanHalf.value)) * k;
  const d = Math.hypot((nx - _p.x) * ctx.camera.aspect, ny - _p.y);
  return d < R ? 1 - d / R : 0;
}

/** Three layers of snow: far specks, crystals in focus, a few big soft flakes close to the lens. */
function snowfall(ctx: Ctx, tint: number[], speed: number, dense = 1) {
  sprites(ctx, { count: 2000 * dense, shape: "disc", motion: "fall", depth: [16, 44], size: [0.03, 0.055], colors: tint, alpha: 0.8, speed: [0.45 * speed, 0.9 * speed], hz: [0.4, 1.1], sway: 0.25, windK: 1, push: 0.35, order: 1 });
  sprites(ctx, { count: 420 * dense, shape: "crystal", motion: "fall", depth: [4.5, 15], size: [0.06, 0.12], colors: tint, alpha: 0.95, speed: [0.5 * speed, speed], hz: [0.5, 1.4], sway: 0.3, spin: 0.7, windK: 1, push: 0.6, dof: [8, 2.4], order: 2 });
  sprites(ctx, { count: 44 * dense, shape: "disc", motion: "fall", depth: [1.4, 3.2], size: [0.025, 0.045], colors: tint, alpha: 0.55, speed: [0.45 * speed, 0.85 * speed], hz: [0.3, 0.8], sway: 0.1, windK: 1, push: 0.8, dof: [8, 14], order: 3 });
}

// ---------------------------------------------------------------- Christmas

const XMAS = [0xff4d57, 0xffc94a, 0x3ddc84, 0x59a8ff, 0xfff1d6];

function christmas(ctx: Ctx): Scene3D {
  // Strings of fairy lights far behind the focus: big hexagonal bokeh, breathing slowly.
  const strands = ctx.mobile ? 1 : 2, per = ctx.mobile ? 16 : 28;
  sprites(ctx, {
    count: strands * per, fixed: true, shape: "bokeh", motion: "still", depth: [17, 17], size: [0.15, 0.19], colors: XMAS,
    alpha: 1, alphaVar: [0.75, 1], twinkle: [0.12, 0.35], dof: [7, 30], area: [-1.18, 1.18, -1, 1], order: -2,
    place: i => {
      const k = Math.floor(i / per), s = ((i % per) + 0.5 + rnd(-0.15, 0.15)) / per;
      const y = (k ? 0.5 : 0.86) - (k ? 0.18 : 0.13) * (1 - (2 * s - 1) ** 2);
      return [s, (y + 1) / 2, 17 + k * 3];
    },
  });
  sprites(ctx, { count: 30, shape: "bokeh", motion: "still", depth: [20, 34], size: [0.18, 0.34], colors: [0xffb347, 0xff5a5a, 0xffe0a0, 0x7fd4a0], alpha: 0.7, twinkle: [0.05, 0.15], dof: [7, 30], order: -3 });
  snowfall(ctx, [0xffffff, 0xf2f7ff, 0xe3efff], 1);
  const sparks = new Sparks(ctx, ctx.mobile ? 900 : 2400, 0.8);
  const balls = baubles(ctx, sparks);
  return {
    wind: { base: 0.12, gust: 0.5 },
    update: dt => balls.update(dt),
    click(nx, ny) {
      if (balls.hit(nx, ny)) return;
      puff(ctx, sparks, nx, ny, [0xffd77a, 0xfff3c4, 0xffffff, 0xff8a8a], { n: 70, depth: 7, speed: 1.1, life: [1, 1.8], size: 0.012, drag: 2.6, grav: 0.12, twinkle: 2.2 });
      puff(ctx, sparks, nx, ny, [0xffffff, 0xe6f0ff], { n: 40, depth: 5, speed: 0.8, life: [1.2, 2], size: 0.02, drag: 3.2, grav: 0.06, stretch: 0 });
    },
  };
}

interface Bauble { pivot: Group; ball: Group; u: number; d: number; r: number; L: number; th: number; om: number; ph: number; pw: number; seed: number }

/** Glass baubles hanging on threads from above the view; they swing when the pointer brushes past and ring when clicked. */
function baubles(ctx: Ctx, sparks: Sparks) {
  // [u, depth, y of the centre in half views, radius, colour, glitter band]
  const defs: [number, number, number, number, number, number][] = ctx.mobile
    ? [[-0.78, 6.5, 0.62, 0.3, 0xc81d2c, 1], [0.8, 7.5, 0.5, 0.28, 0xd8a62a, 1]]
    : [[-0.9, 6.2, 0.4, 0.44, 0xc81d2c, 1], [-0.66, 8.6, 0.6, 0.32, 0xd8a62a, 1], [0.62, 7.6, 0.52, 0.36, 0x1f8a4c, 1], [0.9, 6, 0.3, 0.46, 0x2d5fd6, 0], [0.32, 11.5, 0.7, 0.3, 0xc9d2e3, 1]];
  const sphere = ctx.own(new SphereGeometry(1, 40, 28));
  const capGeo = ctx.own(new CylinderGeometry(0.2, 0.24, 0.24, 20));
  const capMat = ctx.own(new ShaderMaterial({
    vertexShader: SOLID_VERT, fragmentShader: BAUBLE_FRAG,
    uniforms: { uTime: ctx.u.uTime, uColor: { value: rgb(0xd9b35a) }, uSeed: { value: 0.3 }, uGlow: { value: 0 }, uMetal: { value: 0 } },
  }));
  const lineMat = ctx.own(new LineBasicMaterial({ color: 0xc9b27a, transparent: true, opacity: 0.4 }));
  const list: Bauble[] = defs.map(([u, d, y, r, color, metal]) => {
    const L = ctx.halfH(d) * (1.1 - y);
    const mat = ctx.own(new ShaderMaterial({
      vertexShader: SOLID_VERT, fragmentShader: BAUBLE_FRAG,
      uniforms: { uTime: ctx.u.uTime, uColor: { value: rgb(color) }, uSeed: { value: Math.random() }, uGlow: { value: 0.22 }, uMetal: { value: metal } },
    }));
    const body = new Mesh(sphere, mat);
    body.scale.setScalar(r);
    const cap = new Mesh(capGeo, capMat);
    cap.scale.setScalar(r);
    cap.position.y = r * 0.98;
    const glow = halo(ctx, color, r * 2.8, 0.34);
    glow.mesh.position.z = -r * 0.4;
    const ball = new Group();
    ball.add(body, cap, glow.mesh);
    ball.position.y = -L;
    const thread = new Line(ctx.own(new BufferGeometry().setFromPoints([new Vector3(0, 0, 0), new Vector3(0, -L + r * 1.1, 0)])), lineMat);
    const pivot = new Group();
    pivot.add(thread, ball);
    ctx.scene.add(pivot);
    return { pivot, ball, u, d, r, L, th: rnd(-0.08, 0.08), om: 0, ph: 0, pw: 0, seed: Math.random() * 10 };
  });
  return {
    update(dt: number) {
      const t = ctx.time(), { pointer } = ctx, aspect = ctx.camera.aspect;
      for (const b of list) {
        const hh = ctx.halfH(b.d);
        b.pivot.position.set(b.u * hh * aspect, hh * 1.1, CAM_Z - b.d);
        const g = 9.8 / b.L;
        let fx = 0.05 * Math.sin(t * 0.7 + b.seed) + ctx.wind.vx * 0.03, fz = 0.03 * Math.sin(t * 0.5 + b.seed * 2);
        if (pointer.presence > 0.05) {
          const f = near(ctx, b.ball.getWorldPosition(_s), b.r, pointer.ndc.x, pointer.ndc.y, 2.6);
          if (f > 0) { fx += pointer.vel.x * aspect * 2.4 * f * pointer.presence; fz -= pointer.vel.y * 1.6 * f * pointer.presence; }
        }
        b.om += (-g * Math.sin(b.th) - 0.35 * b.om + fx) * dt;
        b.th = Math.max(-0.9, Math.min(0.9, b.th + b.om * dt));
        b.pw += (-g * Math.sin(b.ph) - 0.35 * b.pw + fz) * dt;
        b.ph = Math.max(-0.6, Math.min(0.6, b.ph + b.pw * dt));
        b.pivot.rotation.set(b.ph, 0, b.th);
        b.ball.rotation.y = t * 0.15 + b.seed;
      }
    },
    hit(nx: number, ny: number): boolean {
      for (const b of list) {
        b.ball.getWorldPosition(_s);
        if (near(ctx, _s, b.r, nx, ny, 1.25) <= 0) continue;
        b.om += (nx > _p.x ? -1 : 1) * rnd(1.4, 2);
        puff(ctx, sparks, nx, ny, [0xffd77a, 0xfff3c4, 0xffffff], { n: 50, depth: b.d - b.r, speed: 0.7, life: [0.9, 1.5], size: 0.011, drag: 2.8, grav: 0.1, twinkle: 2.4 });
        return true;
      }
      return false;
    },
  };
}

// ---------------------------------------------------------------- New Year

const SHELLS = [0xffc94a, 0xff5a6e, 0x6cd0ff, 0xc48cff, 0x78f0aa, 0xff9a3c, 0xf4f4ff];

/** 0 most of the year; on Dec 31 it rises from 6 pm to midnight; 1 for the first half hour of Jan 1. */
export function countdown(now = new Date()): number {
  const m = now.getMonth(), d = now.getDate(), h = now.getHours() + now.getMinutes() / 60;
  if (m === 11 && d === 31) return Math.min(1, Math.max(0, (h - 18) / 6));
  if (m === 0 && d === 1 && h < 0.5) return 1;
  return 0;
}

interface Rocket { o: Vector3; v: Vector3; g: number; born: number; fuse: number; acc: number; color: number; mine: boolean }

function newyear(ctx: Ctx): Scene3D {
  sprites(ctx, { count: 380, shape: "glow", motion: "still", depth: [60, 90], size: [0.07, 0.14], colors: [0xffffff, 0xfff0d0, 0xcfe0ff], alpha: 0.75, twinkle: [0.15, 0.6], area: [-1.2, 1.2, -0.3, 1.2], push: 0.2, order: -2 });
  sprites(ctx, { count: 140, shape: "glow", motion: "float", depth: [4, 18], size: [0.03, 0.06], colors: [0xffd77a, 0xfff3c4, 0xffc94a], alpha: 1, speed: [0.15, 0.5], hz: [0.08, 0.3], twinkle: [0.4, 1.4], windK: 0.6, push: 0.7, even: true });
  const glow = screenQuad(ctx, HORIZON_FRAG, { uIntensity: { value: 0.1 } });
  new Tumble(ctx, {
    geos: [foil(), foil()], count: 60, depth: [4.5, 16], size: [0.05, 0.085], fall: [0.3, 0.6], flutter: 0.25, spin: [3, 7],
    colors: [0xffd166, 0xe9ecf2, 0xff6b8b, 0x5ad1ff, 0xb48cff, 0x7cf0b0], trans: 0.25, sheen: 1.8, veins: 0, ambient: 0x4a4458, light: 0xfff6e8, push: 1.3, fade: [12, 24],
  });
  const sparks = new Sparks(ctx, ctx.mobile ? 2400 : 6500, 0.55);
  const shells = SHELLS.map(rgb), trail = rgb(0xffcf8a), halo_ = rgb(0);
  const rockets: Rocket[] = [];
  const DRAG = 0.3, scale = ctx.mobile ? 0.6 : 1;
  let next = 0.3, cd = countdown(), check = 0, lastUser = -99;

  /**
   * A fuse that makes this rocket burst at least GAP seconds from every other
   * burst already on its way, so there are never more than three a second
   * (WCAG 2.3.1); null if there is no such moment soon.
   */
  const GAP = 0.34;
  const fuseFor = (now: number): number | null => {
    for (let i = 0; i < 6; i++) {
      const f = rnd(1.3, 1.8);
      if (rockets.every(r => Math.abs(r.born + r.fuse - (now + f)) >= GAP)) return f;
    }
    return null;
  };

  const launch = (target: Vector3 | null, mine: boolean): boolean => {
    const fuse = fuseFor(ctx.time());
    if (fuse === null) return false;
    const d = target ? CAM_Z - target.z : rnd(13, 26), hh = ctx.halfH(d), hw = hh * ctx.camera.aspect;
    const tgt = target ?? new Vector3(rnd(-0.85, 0.85) * hw, rnd(0.1, 0.7) * hh, CAM_Z - d);
    const o = new Vector3(tgt.x + rnd(-0.12, 0.12) * hw, -hh * 1.2, tgt.z);
    // Aim: the launch speed that reaches the target after `fuse` seconds under drag and gravity.
    const g = 0.22 * hh, f = (1 - Math.exp(-DRAG * fuse)) / DRAG, vty = -g / DRAG;
    const v = new Vector3((tgt.x - o.x) / f, (tgt.y - o.y - vty * fuse) / f + vty, 0);
    rockets.push({ o, v, g, born: ctx.time(), fuse, acc: 0, color: Math.floor(Math.random() * shells.length), mine });
    sparks.emit(o, v, fuse, trail, 0.012 * hh, DRAG, g, 0, 0.08);
    return true;
  };

  const burst = (p: Vector3, ci: number, d: number) => {
    const hh = ctx.halfH(d), R = hh * rnd(0.32, 0.46) * (ctx.mobile ? 0.85 : 1);
    const kind = Math.random(), c1 = shells[ci], c2 = shells[(ci + 1 + Math.floor(Math.random() * (shells.length - 1))) % shells.length];
    const k = 1.7, grav = 0.11 * hh, size = 0.0075 * hh;
    const n = Math.round((kind < 0.2 ? 120 : 220) * scale * Math.min(1, 0.5 + ctx.q * 0.5));
    // The glow of the burst: a soft halo that swells and fades, never a flash.
    sparks.emit(p, _v.set(0, 0, 0), 1.1, halo_.copy(c1).multiplyScalar(0.2), hh * 0.3, 1, 0, 0, -1);
    if (kind < 0.2) {
      // A ring, tilted in 3D, with a few sparks of the second colour inside.
      const nrm = sphereDir(new Vector3());
      nrm.z = Math.abs(nrm.z) + 0.6;
      nrm.normalize();
      const a = new Vector3(1, 0, 0).cross(nrm).normalize(), b = nrm.clone().cross(a);
      for (let i = 0; i < n; i++) {
        const th = (i / n) * Math.PI * 2;
        _v.copy(a).multiplyScalar(Math.cos(th)).addScaledVector(b, Math.sin(th)).multiplyScalar(R * k * rnd(0.97, 1.02));
        sparks.emit(p, _v, rnd(1.5, 2.1), c1, size, k, grav, 0, 0.06);
      }
      for (let i = 0; i < n / 3; i++) sparks.emit(p, sphereDir(_v).multiplyScalar(R * k * rnd(0.2, 0.4)), rnd(1.2, 1.7), c2, size, k, grav, 0, 0.04);
    } else if (kind < 0.42) {
      // A willow: long golden trails that droop.
      const gold = shells[0];
      for (let i = 0; i < n * 0.8; i++) sparks.emit(p, sphereDir(_v).multiplyScalar(R * 1.1 * rnd(0.5, 1)), rnd(2.6, 3.4), gold, size * 0.9, 1.1, grav * 2.2, 0, 0.22);
    } else if (kind < 0.6) {
      // A palm: a few thick arms.
      const arms = 7 + Math.floor(Math.random() * 3), dir = new Vector3();
      for (let a = 0; a < arms; a++) {
        sphereDir(dir);
        dir.y = Math.abs(dir.y) * 0.7 + 0.15;
        dir.normalize();
        for (let j = 0; j < 22 * scale; j++) sparks.emit(p, _v.copy(dir).multiplyScalar(R * k * rnd(0.45, 1.05)), rnd(1.6, 2.2), c1, size * 1.2, k, grav * 1.4, 0, 0.15);
      }
    } else {
      // A peony or chrysanthemum with a core of the second colour; some end in a slow crackle (under 3 Hz).
      const crackle = Math.random() < 0.45, long = kind > 0.8;
      for (let i = 0; i < n; i++) {
        const inner = i < n * 0.3;
        sphereDir(_v).multiplyScalar(R * k * (inner ? rnd(0.35, 0.55) : rnd(0.85, 1.02)));
        sparks.emit(p, _v, rnd(1.5, 2.2), inner ? c2 : c1, size, k, grav, crackle && !inner ? rnd(1.8, 2.8) : 0, long ? 0.12 : 0.05);
      }
    }
  };

  return {
    wind: { base: 0.08, gust: 0.3 },
    update(dt) {
      const t = ctx.time();
      if ((check -= dt) <= 0) { check = 5; cd = countdown(); glow.uniforms.uIntensity.value = 0.1 + 0.5 * cd; }
      const pace = cd >= 1 ? 1.8 : 1 + cd * 0.6;
      if ((next -= dt) <= 0) {
        next = (rnd(0.45, 1.2) / pace) * (ctx.mobile ? 1.5 : 1);
        if (t - lastUser > 4 && rockets.length < 5) launch(null, false);
      }
      for (let i = rockets.length - 1; i >= 0; i--) {
        const r = rockets[i], age = t - r.born;
        if (age >= r.fuse) {
          burst(sparkAt(r.o, r.v, DRAG, r.g, r.fuse, new Vector3()), r.color, CAM_Z - r.o.z);
          rockets.splice(i, 1);
          continue;
        }
        const hh = ctx.halfH(CAM_Z - r.o.z);
        for (r.acc += dt * 70 * scale; r.acc >= 1; r.acc--) {
          sparkAt(r.o, r.v, DRAG, r.g, age, _o);
          sparks.emit(_o, _v.set(rnd(-0.04, 0.04) * hh, rnd(-0.12, -0.02) * hh, 0), rnd(0.35, 0.7), trail, 0.005 * hh, 2.5, 0.1 * hh, 0, 0);
        }
      }
    },
    click(nx, ny) {
      const t = ctx.time();
      if (t - lastUser < 0.35 || rockets.filter(r => r.mine).length >= 3) return;
      if (launch(ctx.atZ(nx, ny, CAM_Z - rnd(12, 20), new Vector3()), true)) lastUser = t;
    },
  };
}

// ---------------------------------------------------------------- Winter

function winter(ctx: Ctx): Scene3D {
  sprites(ctx, { count: 240, shape: "glow", motion: "still", depth: [60, 90], size: [0.06, 0.12], colors: [0xffffff, 0xd8e8ff], alpha: 0.6, twinkle: [0.1, 0.5], area: [-1.2, 1.2, 0.05, 1.2], order: -2 });
  const aurora = viewPlane(ctx, { depth: 70, rect: [-1.35, 1.35, -0.1, 1.3], frag: AURORA_FRAG, uniforms: { uIntensity: { value: 0.55 }, uBend: { value: 0 } } });
  snowfall(ctx, [0xffffff, 0xdcecff, 0xc6e0ff], 0.7, 0.85);
  const sparks = new Sparks(ctx, ctx.mobile ? 700 : 1800, 0.4);
  let bend = 0;
  return {
    wind: { base: 0.2, gust: 1.3 },
    update(dt) {
      const t = ctx.time(), p = ctx.pointer;
      bend += ((p.presence > 0.05 ? p.ndc.x : 0) - bend) * (1 - Math.exp(-dt * 0.8));
      aurora.uniforms.uBend.value = bend;
      aurora.uniforms.uIntensity.value = 0.42 + 0.1 * Math.sin(t * 0.11) + 0.06 * Math.sin(t * 0.037);
    },
    click(nx, ny) {
      puff(ctx, sparks, nx, ny, [0xffffff, 0xe8f3ff], { n: 60, depth: 6, speed: 1, life: [1.2, 2], size: 0.016, drag: 3.2, grav: 0.05, stretch: 0 });
      puff(ctx, sparks, nx, ny, [0xbfe3ff, 0xffffff], { n: 32, depth: 6, speed: 0.9, life: [1.1, 1.5], size: 0.01, drag: 3, grav: 0.02, twinkle: 2, flat: true });
    },
  };
}

// ---------------------------------------------------------------- Spring

function spring(ctx: Ctx): Scene3D {
  sprites(ctx, { count: 14, shape: "bokeh", motion: "still", depth: [22, 34], size: [0.16, 0.28], colors: [0xffa6c8, 0xa8f0b8, 0xffe0ec], alpha: 1, twinkle: [0.05, 0.15], dof: [6, 12], order: -3 });
  sprites(ctx, { count: 80, shape: "glow", motion: "float", depth: [3, 16], size: [0.015, 0.03], colors: [0xfff2b0, 0xffffff, 0xffd6e6], alpha: 0.8, speed: [0.2, 0.6], hz: [0.1, 0.3], twinkle: [0.2, 0.6], windK: 0.5, push: 0.6 });
  const petals = new Tumble(ctx, {
    geos: [petal(), petal()], count: 110, extra: 24, depth: [2.5, 16], size: [0.13, 0.2], fall: [0.25, 0.5], flutter: 0.35, spin: [0.8, 2.2],
    colors: [0xffc0d6, 0xff9fbe, 0xffe1ec, 0xffb3c9, 0xfff4f8], trans: 0.75, sheen: 0.25, veins: 0, center: 0.55, ambient: 0x4a3440, light: 0xfff4ea, windK: 0.9, push: 1.1, fade: [12, 26],
  });
  const sparks = new Sparks(ctx, ctx.mobile ? 500 : 1200, 0.3);
  return {
    wind: { base: 0.15, gust: 0.6 },
    click(nx, ny) {
      petals.burst(nx, ny, 1.4, 12);
      puff(ctx, sparks, nx, ny, [0xfff2b0, 0xffffff, 0xffc0d6], { n: 30, depth: 6, speed: 0.7, life: [1.2, 2], size: 0.01, drag: 2.2, grav: 0.03, twinkle: 1.4 });
    },
  };
}

// ---------------------------------------------------------------- Summer

function summer(ctx: Ctx): Scene3D {
  const sun = { value: new Vector2(0.9, 0.88) };
  screenQuad(ctx, SHAFTS_FRAG, { uIntensity: { value: 0.26 }, uSun: sun });
  const motes = sprites(ctx, { count: 150, shape: "glow", motion: "float", depth: [3, 14], size: [0.01, 0.022], colors: [0xfff0c8, 0xffe0a0, 0xffffff], alpha: 0.95, speed: [0.12, 0.4], hz: [0.04, 0.16], shafts: true, windK: 0.4, push: 0.5 });
  motes.mat.uniforms.uSun = sun;
  // Fireflies in the lower part of the view, drawn to the pointer.
  sprites(ctx, { count: 110, shape: "glow", motion: "float", depth: [3, 14], size: [0.045, 0.08], colors: [0xd8ff7a, 0xfff07a, 0xb8ff9a], alpha: 1, speed: [0.25, 0.7], hz: [0.12, 0.4], twinkle: [0.15, 0.45], area: [-1.25, 1.25, -1.1, 0.35], push: -0.9, windK: 0.3, even: true });
  const sparks = new Sparks(ctx, ctx.mobile ? 600 : 1400, 0.3);
  return {
    wind: { base: 0.05, gust: 0.25 },
    update() { sun.value.set(1 - 140 / Math.max(ctx.view.w, 1), 1 - 100 / Math.max(ctx.view.h, 1)); },
    click(nx, ny) {
      puff(ctx, sparks, nx, ny, [0xd8ff7a, 0xfff07a, 0xffe7a0], { n: 36, depth: 7, speed: 0.6, life: [2, 3], size: 0.011, drag: 1.4, grav: -0.04, twinkle: 1.1, stretch: 0 });
    },
  };
}

// ---------------------------------------------------------------- Autumn

function autumn(ctx: Ctx): Scene3D {
  sprites(ctx, { count: 14, shape: "bokeh", motion: "still", depth: [22, 34], size: [0.16, 0.28], colors: [0xffb060, 0xffd27a, 0xff7a3a], alpha: 1, twinkle: [0.05, 0.15], dof: [6, 12], order: -3 });
  sprites(ctx, { count: 60, shape: "glow", motion: "float", depth: [3, 14], size: [0.012, 0.022], colors: [0xffd9a0, 0xffe8c8], alpha: 0.7, speed: [0.2, 0.5], hz: [0.05, 0.2], twinkle: [0.1, 0.4], windK: 0.8, push: 0.5 });
  const leaves = new Tumble(ctx, {
    geos: [mapleLeaf(), ovalLeaf(false), ovalLeaf(true)], count: 90, extra: 24, depth: [2.5, 17], size: [0.22, 0.36], fall: [0.35, 0.7], flutter: 0.6, spin: [0.9, 2.4],
    colors: [0xd9481c, 0xf08a24, 0xf6b73c, 0xb8321a, 0x9c3a1b, 0xc7a23a, 0xe86a1f], trans: 0.9, sheen: 0.15, veins: 1, ambient: 0x2c2018, light: 0xffe4c0, windK: 1, push: 1.3, fade: [12, 28],
  });
  const sparks = new Sparks(ctx, ctx.mobile ? 500 : 1200, 0.2);
  return {
    wind: { base: 0.25, gust: 1.4 },
    click(nx, ny) {
      leaves.burst(nx, ny, 1.8, 10);
      puff(ctx, sparks, nx, ny, [0xffd9a0, 0xffb066], { n: 26, depth: 6, speed: 0.8, life: [1, 1.6], size: 0.009, drag: 2.6, grav: 0.05, stretch: 0 });
    },
  };
}

// ---------------------------------------------------------------- Halloween

function halloween(ctx: Ctx): Scene3D {
  sprites(ctx, { count: 260, shape: "glow", motion: "still", depth: [60, 90], size: [0.05, 0.1], colors: [0xe9e2ff, 0xffffff], alpha: 0.5, twinkle: [0.1, 0.4], area: [-1.2, 1.2, -0.2, 1.2], order: -2 });
  // Wisps of purple and orange mist low in the view, parted by the pointer.
  sprites(ctx, { count: 34, shape: "disc", motion: "float", depth: [6, 20], size: [0.9, 1.6], colors: [0x7d49d6, 0xff7a24, 0x5b3aa8], alpha: 0.09, speed: [0.3, 0.8], hz: [0.03, 0.08], area: [-1.3, 1.3, -1.2, -0.2], windK: 0.7, push: 0.9, order: 4 });
  sprites(ctx, { count: 70, shape: "glow", motion: "rise", depth: [3, 16], size: [0.012, 0.025], colors: [0xff8a1f, 0xffb347, 0xff5a1f], alpha: 0.9, speed: [0.15, 0.4], hz: [0.4, 1.2], sway: 0.15, twinkle: [0.3, 1], windK: 0.6, push: 0.6 });
  const sparks = new Sparks(ctx, ctx.mobile ? 800 : 2000, 0.6);
  const lanterns = pumpkins(ctx, sparks);
  const flock = bats(ctx);
  return {
    wind: { base: 0.1, gust: 0.35 },
    update(dt) { lanterns.update(dt); flock.update(dt); },
    click(nx, ny) {
      if (lanterns.hit(nx, ny)) return;
      flock.burst(nx, ny);
      puff(ctx, sparks, nx, ny, [0xff8a1f, 0xb67cff, 0xffc46b], { n: 46, depth: 8, speed: 0.9, life: [1, 1.8], size: 0.011, drag: 2.4, grav: -0.05, twinkle: 1.6 });
    },
  };
}

/** Jack-o'-lanterns floating low at the sides, bobbing; the pointer turns them, a click spins one. */
function pumpkins(ctx: Ctx, sparks: Sparks) {
  const defs: [number, number, number, number][] = ctx.mobile
    ? [[-0.66, 0.8, 9, 0.34], [0.72, -0.94, 8, 0.36]]
    : [[-0.8, -0.5, 7, 0.55], [0.82, -0.3, 8.5, 0.46], [-0.42, 0.42, 15, 0.42]];
  const geo = ctx.own(pumpkin());
  const list = defs.map(([u, y, d, r], i) => {
    const mat = ctx.own(new ShaderMaterial({ vertexShader: SOLID_VERT, fragmentShader: PUMPKIN_FRAG, uniforms: { uTime: ctx.u.uTime, uSeed: { value: i * 1.7 + 0.3 } } }));
    const mesh = new Mesh(geo, mat);
    mesh.scale.setScalar(r);
    const glow = halo(ctx, 0xff8a1f, r * 3.2, 0.3);
    glow.mesh.position.z = -r * 0.5;
    const g = new Group();
    g.add(mesh, glow.mesh);
    ctx.scene.add(g);
    return { g, mesh, u, y, d, r, seed: i * 2.3, spin: 0, yaw: 0 };
  });
  return {
    update(dt: number) {
      const t = ctx.time(), { pointer } = ctx, aspect = ctx.camera.aspect;
      for (const p of list) {
        const hh = ctx.halfH(p.d);
        p.g.position.set(p.u * hh * aspect, (p.y + 0.05 * Math.sin(t * 0.6 + p.seed)) * hh, CAM_Z - p.d);
        if (pointer.presence > 0.05) {
          const f = near(ctx, p.g.position, p.r, pointer.ndc.x, pointer.ndc.y, 2.2);
          if (f > 0) p.spin += pointer.vel.x * 6 * f * dt * pointer.presence;
        }
        p.spin *= Math.exp(-dt * 1.2);
        p.yaw += p.spin * dt;
        p.mesh.rotation.set(0.08 * Math.sin(t * 0.4 + p.seed), 0.35 * Math.sin(t * 0.25 + p.seed) + p.yaw, 0.06 * Math.sin(t * 0.5 + p.seed));
      }
    },
    hit(nx: number, ny: number): boolean {
      for (const p of list) {
        if (near(ctx, p.g.position, p.r, nx, ny, 1.2) <= 0) continue;
        p.spin += (nx > _p.x ? 1 : -1) * rnd(6, 9);
        puff(ctx, sparks, nx, ny, [0xff8a1f, 0xffc46b], { n: 40, depth: p.d - p.r, speed: 0.6, life: [1, 1.6], size: 0.01, drag: 2.2, grav: -0.08, twinkle: 1.5 });
        return true;
      }
      return false;
    },
  };
}

interface Bat { p: Vector3; v: Vector3; s: number; dir: number; ph: number; alive: boolean; extra: boolean }

/** Bats crossing the sky with beating wings; they veer away from the pointer, and a click lets a few fly out. */
function bats(ctx: Ctx) {
  const n = ctx.mobile ? 4 : 9, extra = 6, total = n + extra;
  const geo = ctx.own(bat());
  const flap = new Float32Array(total * 2);
  for (let i = 0; i < total; i++) { flap[i * 2] = Math.random() * 6.28; flap[i * 2 + 1] = rnd(9, 13); }
  geo.setAttribute("aFlap", new InstancedBufferAttribute(flap, 2));
  const mat = ctx.own(new ShaderMaterial({
    vertexShader: BAT_VERT, fragmentShader: BAT_FRAG, side: DoubleSide,
    uniforms: { uTime: ctx.u.uTime, uColor: { value: rgb(0x120a1e) }, uRim: { value: rgb(0x8a63c9) } },
  }));
  const mesh = new InstancedMesh(geo, mat, total);
  mesh.frustumCulled = false;
  mesh.instanceMatrix.setUsage(DynamicDrawUsage);
  ctx.scene.add(mesh);
  const spawn = (b: Bat, anywhere: boolean) => {
    const d = rnd(6, 16), hh = ctx.halfH(d), hw = hh * ctx.camera.aspect;
    b.dir = Math.random() < 0.5 ? 1 : -1;
    b.p.set(anywhere ? rnd(-1, 1) * hw : -b.dir * hw * 1.25, rnd(0.05, 0.85) * hh, CAM_Z - d);
    b.v.set(b.dir * rnd(0.12, 0.22) * hh, 0, 0);
  };
  const list: Bat[] = Array.from({ length: total }, (_, i) => {
    const b: Bat = { p: new Vector3(), v: new Vector3(), s: rnd(0.32, 0.5), dir: 1, ph: Math.random() * 6.28, alive: i < n, extra: i >= n };
    spawn(b, true);
    return b;
  });
  return {
    update(dt: number) {
      const t = ctx.time(), { pointer } = ctx, aspect = ctx.camera.aspect;
      list.forEach((b, i) => {
        if (!b.alive) { mesh.setMatrixAt(i, _m.makeScale(0, 0, 0)); return; }
        const hh = ctx.halfH(CAM_Z - b.p.z), hw = hh * aspect;
        b.v.y += (Math.sin(t * 0.9 + b.ph) * 0.06 * hh - b.v.y) * (1 - Math.exp(-dt * 1.5));
        b.v.x += (b.dir * 0.17 * hh - b.v.x) * (1 - Math.exp(-dt * 0.6));
        if (pointer.presence > 0.05) {
          ctx.atZ(pointer.ndc.x, pointer.ndc.y, b.p.z, _o);
          const dx = b.p.x - _o.x, dy = b.p.y - _o.y, dist = Math.hypot(dx, dy) + 1e-3, R = hh * 0.35;
          if (dist < R) { const f = (1 - dist / R) * hh * 3 * dt; b.v.x += (dx / dist) * f; b.v.y += (dy / dist) * f; }
        }
        b.p.addScaledVector(b.v, dt);
        if (Math.abs(b.p.x) > hw * 1.35 || b.p.y > hh * 1.4 || b.p.y < -hh * 1.3) {
          if (b.extra) { b.alive = false; mesh.setMatrixAt(i, _m.makeScale(0, 0, 0)); return; }
          spawn(b, false);
        }
        _e.set(-0.35 + Math.max(-0.4, Math.min(0.4, b.v.y / hh)), Math.sign(b.v.x) * 0.35, -Math.max(-0.3, Math.min(0.3, b.v.y / hh)) * Math.sign(b.v.x));
        mesh.setMatrixAt(i, _m.compose(b.p, _q.setFromEuler(_e), _s.setScalar(b.s)));
      });
      mesh.instanceMatrix.needsUpdate = true;
    },
    burst(nx: number, ny: number) {
      let left = 5;
      for (const b of list) {
        if (!b.extra || b.alive || left <= 0) continue;
        left--;
        const d = rnd(5, 9), hh = ctx.halfH(d), a = rnd(0.2, Math.PI - 0.2);
        ctx.atZ(nx, ny, CAM_Z - d, b.p);
        b.v.set(Math.cos(a), Math.sin(a), 0).multiplyScalar(hh * rnd(0.6, 1));
        b.dir = Math.cos(a) >= 0 ? 1 : -1;
        b.alive = true;
      }
    },
  };
}

// ---------------------------------------------------------------- Stars

function stars(ctx: Ctx): Scene3D {
  const sky = ctx.bake(NEBULA_FRAG, 1024, 512);
  viewPlane(ctx, { depth: 150, rect: [-1.45, 1.45, -1.35, 1.35], frag: TEX_FRAG, uniforms: { uMap: { value: sky }, uIntensity: { value: 0.6 } }, order: -6 });
  const field = sprites(ctx, {
    count: 2200, shape: "glow", motion: "still", depth: [16, 130], size: [0.05, 0.13], even: true, colors: [0x9bb4ff, 0xcad8ff, 0xffffff, 0xffffff, 0xfff1d8, 0xffc996],
    alpha: 1, alphaVar: [0.35, 1], twinkle: [0.08, 0.8], area: [-1.3, 1.3, -1.25, 1.25], push: 0.3, minPx: 0.8,
  });
  const sparks = new Sparks(ctx, ctx.mobile ? 500 : 1200, 0.9);
  const white = rgb(0xeaf2ff);
  let next = rnd(2, 5);
  const shoot = (at?: [number, number]) => {
    const d = rnd(30, 60), hh = ctx.halfH(d), hw = hh * ctx.camera.aspect, dir = Math.random() < 0.5 ? -1 : 1;
    if (at) ctx.atZ(at[0], at[1], CAM_Z - d, _o);
    else _o.set(rnd(-0.8, 0.8) * hw, rnd(0.2, 0.95) * hh, CAM_Z - d);
    const sp = hh * rnd(1.1, 1.6), a = rnd(0.25, 0.6);
    sparks.emit(_o, _v.set(dir * Math.cos(a) * sp, -Math.sin(a) * sp, 0), rnd(0.8, 1.2), white, 0.012 * hh, 0.15, 0, 0, 0.16);
  };
  return {
    wind: { base: 0, gust: 0 },
    update(dt) {
      // A slow turn of the whole field: near and far stars slide by different amounts.
      field.mesh.rotation.y = Math.sin(ctx.time() * 0.013) * 0.06;
      if ((next -= dt) <= 0) { next = rnd(5, 12); shoot(); }
    },
    click(nx, ny) {
      shoot([nx, ny]);
      puff(ctx, sparks, nx, ny, [0xeaf2ff, 0xbcd0ff], { n: 18, depth: 12, speed: 0.5, life: [0.8, 1.3], size: 0.008, drag: 2.5, grav: 0, twinkle: 2 });
    },
  };
}

export function buildLook(season: Season, ctx: Ctx): Scene3D {
  switch (season) {
    case "christmas": return christmas(ctx);
    case "newyear": return newyear(ctx);
    case "winter": return winter(ctx);
    case "spring": return spring(ctx);
    case "summer": return summer(ctx);
    case "autumn": return autumn(ctx);
    case "halloween": return halloween(ctx);
    case "stars": return stars(ctx);
  }
}

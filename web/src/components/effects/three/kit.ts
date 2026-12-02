// The building blocks of the 3D seasonal scenes. A look (looks.ts) is a few
// of these: GPU-animated sprites, a spark ring buffer, lit flat things that
// tumble (simulated on the CPU, a few hundred at most), and full-view
// planes. Each block registers its per-frame work with ctx.tick and its GPU
// resources with ctx.own, so the engine can scale, run and free them.

import {
  AddEquation, BufferAttribute, BufferGeometry, Color, DoubleSide, DynamicDrawUsage, InstancedBufferAttribute,
  CustomBlending, InstancedBufferGeometry, InstancedInterleavedBuffer, InstancedMesh, InterleavedBufferAttribute, Matrix4, Mesh,
  NormalBlending, OneFactor, PlaneGeometry, SrcAlphaFactor, ZeroFactor, Quaternion, ShaderMaterial, Vector2, Vector3, Vector4, type IUniform,
  type PerspectiveCamera, type Scene, type Texture,
} from "three";
import {
  HALO_FRAG, HALO_VERT, PLANE_VERT, SCREEN_VERT, SPARK_FRAG, SPARK_VERT, SPRITE_FRAG, SPRITE_VERT, TUMBLE_FRAG, TUMBLE_VERT,
} from "./shaders";

/** The rest camera sits at z = CAM_Z looking down -z; depths are distances from it. */
export const CAM_Z = 10;
export const FOV = 50;

export const rnd = (a: number, b: number) => a + Math.random() * (b - a);
/** A colour as the shaders want it: the sRGB components as they are (no conversion to linear). */
export const rgb = (hex: number) => new Color(((hex >> 16) & 255) / 255, ((hex >> 8) & 255) / 255, (hex & 255) / 255);
export const pick = <T,>(xs: readonly T[]): T => xs[Math.floor(Math.random() * xs.length)];

export interface Shared {
  uTime: IUniform<number>;
  uWind: IUniform<Vector2>;
  uPointer: IUniform<Vector4>;
  uAspect: IUniform<number>;
  uTanHalf: IUniform<number>;
  uViewport: IUniform<Vector2>;
  uCamZ: IUniform<number>;
}

export interface Ctx {
  scene: Scene;
  camera: PerspectiveCamera;
  u: Shared;
  /** Pointer in NDC, its velocity in NDC per second, and how present it is (0 gone .. 1 moving). */
  pointer: { ndc: Vector2; vel: Vector2; presence: number };
  /** Horizontal wind in world units per second (gusts, plus the pointer's sweep). */
  wind: { vx: number; gust: number };
  /** Instance budget: the quality tier times the screen area, 0.25 .. 1.4. */
  q: number;
  mobile: boolean;
  reduced: boolean;
  /** Seconds since the scene started (also uTime). */
  time: () => number;
  /** The view in CSS pixels. */
  view: { w: number; h: number };
  /** Half the view height at distance d from the rest camera. */
  halfH(d: number): number;
  /** Where the camera ray through an NDC point meets the plane z (world). */
  atZ(nx: number, ny: number, z: number, out: Vector3): Vector3;
  tick(fn: (dt: number) => void): void;
  /** Called when the clock is wound back (after hours of running), to forget what was timed on the old clock. */
  onReset(fn: () => void): void;
  own<T extends { dispose(): void }>(x: T): T;
  /** Renders a fragment shader once into a texture (w × h). */
  bake(frag: string, w: number, h: number): Texture;
}

export interface Look {
  update?(dt: number): void;
  /** A click or tap on the page background, in NDC. */
  click?(nx: number, ny: number): void;
}

/** Depth for a uniform density in the view volume (more far than near). */
export const volumeDepth = (near: number, far: number) => Math.cbrt(near ** 3 + Math.random() * (far ** 3 - near ** 3));

/**
 * Light adds to what is behind it and leaves the canvas alpha alone: where
 * only glow was drawn the canvas stays transparent, so the season's CSS sky
 * on the canvas element shows through brightened, never darkened.
 */
function additive(m: ShaderMaterial): ShaderMaterial {
  m.blending = CustomBlending;
  m.blendEquation = AddEquation;
  m.blendSrc = SrcAlphaFactor;
  m.blendDst = OneFactor;
  m.blendSrcAlpha = ZeroFactor;
  m.blendDstAlpha = OneFactor;
  return m;
}

function material(ctx: Ctx, o: { vert: string; frag: string; uniforms?: Record<string, IUniform>; defines?: Record<string, string | number>; blend?: "add" | "normal"; depthTest?: boolean }) {
  const m = ctx.own(new ShaderMaterial({
    vertexShader: o.vert, fragmentShader: o.frag, ...(o.defines && { defines: o.defines }),
    uniforms: { ...(ctx.u as unknown as Record<string, IUniform>), ...o.uniforms },
    transparent: true, depthWrite: false, depthTest: o.depthTest ?? true, blending: NormalBlending,
  }));
  return o.blend === "normal" ? m : additive(m);
}

function quad(geo: BufferGeometry) {
  geo.setAttribute("position", new BufferAttribute(new Float32Array([-1, -1, 0, 1, -1, 0, 1, 1, 0, -1, 1, 0]), 3));
  geo.setIndex([0, 1, 2, 0, 2, 3]);
}

// ---------------------------------------------------------------- sprites

export interface SpriteOpts {
  count: number;
  shape: "glow" | "disc" | "crystal" | "bokeh";
  /** fall/rise wrap through the view; float wanders round a home; still stays; world takes xyz from place(). */
  motion: "fall" | "rise" | "float" | "still" | "world";
  depth: [number, number];
  /** World radius. */
  size: [number, number];
  colors: number[];
  alpha: number;
  alphaVar?: [number, number];
  /** Fall speed (world/s) or wander radius (float). */
  speed?: [number, number];
  /** Sway (fall) or wander (float) frequency, rad/s. */
  hz?: [number, number];
  sway?: number;
  twinkle?: [number, number];
  spin?: number;
  /** u0 u1 v0 v1: the part of the view to fill, in units of the half view. */
  area?: [number, number, number, number];
  push?: number;
  windK?: number;
  /** Focus distance and blur (px per unit of |d - focus| / d). */
  dof?: [number, number];
  minPx?: number;
  blend?: "add" | "normal";
  shafts?: boolean;
  /** Custom placement: write u, v (0..1) and depth, or world x, y, z for "world". */
  place?: (i: number) => [number, number, number];
  /** Fixed: not scaled by the quality budget. */
  fixed?: boolean;
  /** Depths spread evenly instead of by volume (which puts most far away). */
  even?: boolean;
  order?: number;
}

export function sprites(ctx: Ctx, o: SpriteOpts) {
  const cap = o.fixed ? o.count : Math.ceil(o.count * 1.4);
  const a = new Float32Array(cap * 4), b = new Float32Array(cap * 4), c = new Float32Array(cap * 4);
  const [s0, s1] = o.size, [sp0, sp1] = o.speed ?? [0, 0], [h0, h1] = o.hz ?? [0.3, 0.9];
  const [t0, t1] = o.twinkle ?? [0, 0], [al0, al1] = o.alphaVar ?? [0.55, 1];
  for (let i = 0; i < cap; i++) {
    const p = o.place?.(i);
    a[i * 4] = p ? p[0] : Math.random();
    a[i * 4 + 1] = p ? p[1] : Math.random();
    a[i * 4 + 2] = p ? p[2] : o.even ? rnd(o.depth[0], o.depth[1]) : volumeDepth(o.depth[0], o.depth[1]);
    a[i * 4 + 3] = rnd(s0, s1) * (Math.random() < 0.08 ? 1.5 : 1);
    b[i * 4] = rnd(sp0, sp1);
    b[i * 4 + 1] = Math.random();
    b[i * 4 + 2] = t1 > 0 ? rnd(t0, t1) : 0;
    b[i * 4 + 3] = Math.floor(Math.random() * o.colors.length);
    c[i * 4] = rnd(h0, h1);
    c[i * 4 + 1] = Math.random() * Math.PI * 2;
    c[i * 4 + 2] = o.spin ? rnd(-o.spin, o.spin) : 0;
    c[i * 4 + 3] = rnd(al0, al1);
  }
  const geo = ctx.own(new InstancedBufferGeometry());
  quad(geo);
  geo.setAttribute("aA", new InstancedBufferAttribute(a, 4));
  geo.setAttribute("aB", new InstancedBufferAttribute(b, 4));
  geo.setAttribute("aC", new InstancedBufferAttribute(c, 4));
  const colors = Array.from({ length: 6 }, (_, i) => rgb(o.colors[i % o.colors.length]));
  const motion = o.motion === "rise" ? "FALL" : o.motion.toUpperCase();
  const defines: Record<string, number> = { [motion]: 1, [o.shape.toUpperCase()]: 1 };
  if (o.shafts) defines.SHAFTS = 1;
  const mat = material(ctx, {
    vert: SPRITE_VERT, frag: SPRITE_FRAG, defines, blend: o.blend,
    uniforms: {
      uAlpha: { value: o.alpha }, uPush: { value: o.push ?? 0 }, uSway: { value: o.sway ?? 0 }, uWindK: { value: o.windK ?? 0 },
      uDof: { value: o.dof?.[1] ?? 0 }, uFocus: { value: o.dof?.[0] ?? 10 }, uMinPx: { value: o.minPx ?? 0.9 },
      uDir: { value: o.motion === "rise" ? -1 : 1 }, uArea: { value: new Vector4(...(o.area ?? (o.motion === "still" ? [-1.15, 1.15, -1.1, 1.1] : [-1.3, 1.3, -1.2, 1.2]))) },
      uColors: { value: colors }, uSun: { value: new Vector2(0.86, 0.9) },
    },
  });
  const mesh = new Mesh(geo, mat);
  mesh.frustumCulled = false;
  mesh.renderOrder = o.order ?? 0;
  ctx.scene.add(mesh);
  const size = () => { geo.instanceCount = o.fixed ? cap : Math.min(cap, Math.round(o.count * ctx.q)); };
  size();
  ctx.tick(size);
  return { mesh, mat };
}

// ---------------------------------------------------------------- sparks

const STRIDE = 16;

/** A ring buffer of sparks on analytic paths (see SPARK_VERT); one draw call however many bursts are in the air. */
export class Sparks {
  private buf: InstancedInterleavedBuffer;
  private data: Float32Array;
  private head = 0;
  private lo = Infinity;
  private hi = -1;
  private wrapped = false;
  readonly cap: number;

  constructor(private ctx: Ctx, cap: number, hot = 1, order = 10) {
    this.cap = cap;
    this.data = new Float32Array(cap * STRIDE);
    for (let i = 0; i < cap; i++) { this.data[i * STRIDE + 3] = -1e6; this.data[i * STRIDE + 7] = 0; }
    this.buf = new InstancedInterleavedBuffer(this.data, STRIDE, 1);
    this.buf.setUsage(DynamicDrawUsage);
    const geo = ctx.own(new InstancedBufferGeometry());
    quad(geo);
    geo.setAttribute("aP", new InterleavedBufferAttribute(this.buf, 4, 0));
    geo.setAttribute("aV", new InterleavedBufferAttribute(this.buf, 4, 4));
    geo.setAttribute("aC", new InterleavedBufferAttribute(this.buf, 4, 8));
    geo.setAttribute("aK", new InterleavedBufferAttribute(this.buf, 4, 12));
    geo.instanceCount = cap;
    const mat = material(ctx, { vert: SPARK_VERT, frag: SPARK_FRAG, uniforms: { uHot: { value: hot } } });
    const mesh = new Mesh(geo, mat);
    mesh.frustumCulled = false;
    mesh.renderOrder = order;
    ctx.scene.add(mesh);
    ctx.tick(() => this.flush());
    ctx.onReset(() => this.clear());
  }

  /**
   * One spark. stretch: streak length in seconds of travel, or -1 for a halo.
   * delay: born that many seconds from now.
   */
  emit(p: Vector3, v: Vector3, life: number, color: Color, size: number, drag: number, grav: number, twinkle = 0, stretch = 0.05, delay = 0) {
    const i = this.head, d = this.data, o = i * STRIDE;
    d[o] = p.x; d[o + 1] = p.y; d[o + 2] = p.z; d[o + 3] = this.ctx.time() + delay;
    d[o + 4] = v.x; d[o + 5] = v.y; d[o + 6] = v.z; d[o + 7] = life;
    d[o + 8] = color.r; d[o + 9] = color.g; d[o + 10] = color.b; d[o + 11] = size;
    d[o + 12] = drag; d[o + 13] = grav; d[o + 14] = twinkle; d[o + 15] = stretch;
    if (i < this.lo) this.lo = i;
    if (i > this.hi) this.hi = i;
    this.head = (i + 1) % this.cap;
    if (this.head === 0) this.wrapped = true;
  }

  /** Forget every spark (the clock was wound back). */
  clear() {
    for (let i = 0; i < this.cap; i++) this.data[i * STRIDE + 3] = -1e6;
    this.wrapped = true;
  }

  private flush() {
    if (this.hi < 0 && !this.wrapped) return;
    this.buf.clearUpdateRanges();
    if (this.wrapped) this.buf.addUpdateRange(0, this.cap * STRIDE);
    else this.buf.addUpdateRange(this.lo * STRIDE, (this.hi - this.lo + 1) * STRIDE);
    this.buf.needsUpdate = true;
    this.lo = Infinity; this.hi = -1; this.wrapped = false;
  }
}

/** Position of a spark at age t on the same closed form as the shader (for rockets and their trails). */
export function sparkAt(o: Vector3, v: Vector3, drag: number, grav: number, t: number, out: Vector3): Vector3 {
  const k = Math.max(drag, 1e-3), e = Math.exp(-k * t), vty = -grav / k;
  out.set(o.x + v.x * (1 - e) / k, o.y + (v.y - vty) * (1 - e) / k + vty * t, o.z + v.z * (1 - e) / k);
  return out;
}

/** A random direction on the unit sphere. */
export function sphereDir(out: Vector3): Vector3 {
  const z = rnd(-1, 1), a = Math.random() * Math.PI * 2, r = Math.sqrt(1 - z * z);
  return out.set(r * Math.cos(a), r * Math.sin(a), z);
}

// ---------------------------------------------------------------- tumbling things

export interface TumbleOpts {
  geos: BufferGeometry[];
  count: number;
  /** Bodies kept back for bursts. */
  extra?: number;
  depth: [number, number];
  size: [number, number];
  fall: [number, number];
  flutter: number;
  spin: [number, number];
  colors: number[];
  trans: number;
  sheen: number;
  veins: number;
  center?: number;
  ambient?: number;
  light?: number;
  windK?: number;
  push?: number;
  /** Depths at which they start and finish sinking into the dark. */
  fade?: [number, number];
}

interface Body {
  p: Vector3; v: Vector3; q: Quaternion; w: Vector3; bw: Vector3;
  s: number; fall: number; ff: number; ph: number; mesh: number; slot: number; rank: number; extra: boolean; alive: boolean;
}

const _m = new Matrix4(), _s = new Vector3(), _a = new Vector3(), _dq = new Quaternion(), _p = new Vector3();
const ZERO = new Matrix4().makeScale(0, 0, 0);

/** Leaves, petals, confetti: real rotation, fluttering fall, pushed by the pointer and blown about by clicks. */
export class Tumble {
  private bodies: Body[] = [];
  private meshes: InstancedMesh[] = [];

  constructor(private ctx: Ctx, private o: TumbleOpts) {
    const per = Math.ceil((o.count * 1.4) / o.geos.length), extra = Math.ceil((o.extra ?? 0) / o.geos.length);
    const mat = ctx.own(new ShaderMaterial({
      vertexShader: TUMBLE_VERT, fragmentShader: TUMBLE_FRAG, side: DoubleSide,
      uniforms: {
        uLight: { value: new Vector3(0.45, 0.75, 0.5).normalize() }, uLightColor: { value: rgb(o.light ?? 0xfff1dc) },
        uAmbient: { value: rgb(o.ambient ?? 0x2a2630) }, uTrans: { value: o.trans }, uSheen: { value: o.sheen },
        uVeins: { value: o.veins }, uCenter: { value: o.center ?? 0 }, uFade: { value: new Vector2(...(o.fade ?? [14, 30])) },
      },
    }));
    o.geos.forEach((g, gi) => {
      ctx.own(g);
      const mesh = new InstancedMesh(g, mat, per + extra);
      mesh.instanceMatrix.setUsage(DynamicDrawUsage);
      mesh.frustumCulled = false;
      for (let s = 0; s < per + extra; s++) {
        mesh.setColorAt(s, rgb(pick(o.colors)).offsetHSL(rnd(-0.015, 0.015), rnd(-0.05, 0.05), rnd(-0.06, 0.04)));
        mesh.setMatrixAt(s, ZERO);
        this.bodies.push(this.make(gi, s, s >= per, s >= per ? 99 : ((s + Math.random()) / per) * 1.4));
      }
      this.meshes.push(mesh);
      ctx.scene.add(mesh);
    });
    ctx.tick(dt => this.update(dt));
  }

  private make(mesh: number, slot: number, extra: boolean, rank: number): Body {
    const { o } = this;
    const axis = new Vector3(rnd(-1, 1), rnd(-1, 1), rnd(-1, 1)).normalize();
    const b: Body = {
      p: new Vector3(), v: new Vector3(), q: new Quaternion().setFromAxisAngle(axis, Math.random() * 6.28),
      w: new Vector3(), bw: axis.clone().multiplyScalar(rnd(o.spin[0], o.spin[1]) * (Math.random() < 0.5 ? -1 : 1)),
      s: rnd(o.size[0], o.size[1]), fall: rnd(o.fall[0], o.fall[1]), ff: rnd(0.6, 1.6), ph: Math.random() * 6.28,
      mesh, slot, rank, extra, alive: !extra,
    };
    b.w.copy(b.bw);
    this.respawn(b, false);
    return b;
  }

  private respawn(b: Body, top: boolean) {
    const [n, f] = this.o.depth, d = n + (f - n) * Math.random() ** 1.4, hh = this.ctx.halfH(d), hw = hh * this.ctx.camera.aspect;
    b.p.set(rnd(-1.25, 1.25) * hw, top ? hh * rnd(1.08, 1.25) : rnd(-1.1, 1.1) * hh, CAM_Z - d);
    b.v.set(0, -b.fall, 0);
  }

  /** Throws bodies away from a point (and, with n, adds n new ones there). */
  burst(nx: number, ny: number, power: number, n = 0) {
    const { ctx } = this;
    for (const b of this.bodies) {
      if (!b.alive) continue;
      const d = CAM_Z - b.p.z, hh = ctx.halfH(d), R = hh * 0.7;
      ctx.atZ(nx, ny, b.p.z, _p);
      const dx = b.p.x - _p.x, dy = b.p.y - _p.y, dist = Math.hypot(dx, dy);
      if (dist > R) continue;
      const f = (1 - dist / R) ** 2 * power * hh * 0.5;
      b.v.x += (dx / (dist + 1e-3)) * f;
      b.v.y += (dy / (dist + 1e-3)) * f + f * 0.3;
      b.w.addScaledVector(_a.set(rnd(-1, 1), rnd(-1, 1), rnd(-1, 1)), f * 3);
    }
    let left = n;
    for (const b of this.bodies) {
      if (left <= 0) break;
      if (!b.extra || b.alive) continue;
      left--;
      const d = rnd(Math.max(this.o.depth[0], 3), Math.min(this.o.depth[1], 9)), hh = ctx.halfH(d);
      ctx.atZ(nx, ny, CAM_Z - d, b.p);
      const a = Math.random() * Math.PI * 2, sp = rnd(0.35, 0.9) * power * hh * 0.5;
      b.v.set(Math.cos(a) * sp, Math.sin(a) * sp + sp * 0.4, 0);
      b.w.copy(b.bw).multiplyScalar(4);
      b.alive = true;
    }
  }

  private update(dt: number) {
    const { ctx, o } = this, t = ctx.time(), { pointer, wind } = ctx;
    const relax = 1 - Math.exp(-dt * 1.4), spinRelax = 1 - Math.exp(-dt * 0.8), aspect = ctx.camera.aspect;
    const live = pointer.presence > 0.02, push = o.push ?? 1, windK = o.windK ?? 1;
    for (const b of this.bodies) {
      const mesh = this.meshes[b.mesh];
      const on = b.extra ? b.alive : b.rank < ctx.q;
      if (!on) { mesh.setMatrixAt(b.slot, ZERO); continue; }
      const d = CAM_Z - b.p.z, hh = ctx.halfH(d), hw = hh * aspect;
      const fl = Math.sin(t * b.ff + b.ph);
      // Flat things fall fastest edge-on: the speed follows how the body is turned.
      const edge = 0.7 + 0.45 * Math.abs(Math.sin(t * b.ff * 0.5 + b.ph * 2));
      b.v.x += (wind.vx * windK * (0.6 + 0.4 * (1 - d / 30)) + fl * o.flutter - b.v.x) * relax;
      b.v.y += (-b.fall * edge - b.v.y) * relax;
      if (live) {
        ctx.atZ(pointer.ndc.x, pointer.ndc.y, b.p.z, _p);
        const dx = b.p.x - _p.x, dy = b.p.y - _p.y, R = hh * 0.3, dist = Math.hypot(dx, dy);
        if (dist < R) {
          const f = (1 - dist / R) ** 2 * pointer.presence * push * dt * 7;
          b.v.x += (pointer.vel.x * hw * 0.8 + (dx / (dist + 1e-3)) * hh * 0.5) * f;
          b.v.y += (pointer.vel.y * hh * 0.8 + (dy / (dist + 1e-3)) * hh * 0.5) * f;
          b.w.addScaledVector(b.bw, f * 2 * (1 + pointer.vel.length()));
        }
      }
      b.w.lerp(_a.copy(b.bw).multiplyScalar(1 + wind.gust * 1.5), spinRelax);
      b.p.addScaledVector(b.v, dt);
      const ang = b.w.length() * dt;
      if (ang > 1e-5) b.q.multiply(_dq.setFromAxisAngle(_a.copy(b.w).divideScalar(b.w.length()), ang));
      // Out of the view: round again from the top (bursts' extra bodies are simply put away).
      if (b.p.y < -hh * 1.25 || b.p.y > hh * 2.2) {
        if (b.extra) { b.alive = false; mesh.setMatrixAt(b.slot, ZERO); continue; }
        this.respawn(b, true);
      }
      const W = hw * 2.6;
      if (b.p.x > W / 2) b.p.x -= W; else if (b.p.x < -W / 2) b.p.x += W;
      mesh.setMatrixAt(b.slot, _m.compose(b.p, b.q, _s.setScalar(b.s)));
    }
    for (const m of this.meshes) m.instanceMatrix.needsUpdate = true;
  }
}

// ---------------------------------------------------------------- planes

/** A plane across part of the view at a depth (world space, so it moves with the parallax). rect is u0 u1 v0 v1 in half views. */
export function viewPlane(ctx: Ctx, o: { depth: number; rect: [number, number, number, number]; frag: string; uniforms?: Record<string, IUniform>; order?: number }) {
  const geo = ctx.own(new PlaneGeometry(2, 2));
  const mat = material(ctx, {
    vert: PLANE_VERT, frag: o.frag,
    uniforms: { uDepth: { value: o.depth }, uRect: { value: new Vector4(...o.rect) }, ...o.uniforms },
  });
  const mesh = new Mesh(geo, mat);
  mesh.frustumCulled = false;
  mesh.renderOrder = o.order ?? -5;
  ctx.scene.add(mesh);
  return mat;
}

/** A quad over the whole view in clip space, behind everything else. */
export function screenQuad(ctx: Ctx, frag: string, uniforms: Record<string, IUniform>, order = -10) {
  const geo = ctx.own(new PlaneGeometry(2, 2));
  const mat = material(ctx, { vert: SCREEN_VERT, frag, uniforms });
  const mesh = new Mesh(geo, mat);
  mesh.frustumCulled = false;
  mesh.renderOrder = order;
  ctx.scene.add(mesh);
  return mat;
}

/** A soft light facing the camera; add it to the object it glows behind. */
export function halo(ctx: Ctx, color: number, size: number, alpha: number) {
  const geo = ctx.own(new PlaneGeometry(2, 2));
  const mat = additive(ctx.own(new ShaderMaterial({
    vertexShader: HALO_VERT, fragmentShader: HALO_FRAG, transparent: true, depthWrite: false,
    uniforms: { uColor: { value: rgb(color) }, uSize: { value: size }, uAlpha: { value: alpha } },
  })));
  const mesh = new Mesh(geo, mat);
  mesh.frustumCulled = false;
  mesh.renderOrder = 5;
  return { mesh, mat };
}

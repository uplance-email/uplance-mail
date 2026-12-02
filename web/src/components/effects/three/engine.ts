// The 3D seasonal backdrop: one WebGL canvas under the app (z-index -1,
// pointer-events none). Loaded with a dynamic import by BackgroundEffects
// only while a look is on, so three.js stays in its own chunk.
//
//   - Input: pointer moves and clicks are heard passively on window and never
//     prevented; a click acts only when it lands on bare page background
//     (no control, no text, no panel). On phones the tilt adds parallax.
//   - Budget: a quality tier sets the instance counts and the pixel ratio
//     (capped at 2). Frame time is measured; a slow device steps down a tier.
//   - Pauses while the tab is hidden or a page covers the backdrop
//     (the homepage has its own 3D stage). With reduced motion one still frame.
//   - dispose() frees every geometry, material, texture and the context.

import {
  Mesh, PerspectiveCamera, PlaneGeometry, Scene, ShaderMaterial, Vector2, Vector3, Vector4, WebGLRenderer, WebGLRenderTarget,
  type BufferGeometry, type Material, type Object3D, type Texture,
} from "three";
import { covered, onBackground } from "../input";
import type { Season } from "../season";
import { CAM_Z, FOV, type Ctx, type Shared } from "./kit";
import { buildLook } from "./looks";
import { SCREEN_VERT } from "./shaders";

export interface World { dispose(): void }

export interface WorldOptions {
  canvas: HTMLCanvasElement;
  season: Season;
  /** The context is gone (GPU reset): the caller falls back to the 2D scenes. */
  onLost(): void;
}

/** Quality tiers: share of the instances and the highest pixel ratio. */
const TIERS = [{ q: 1, dpr: 2 }, { q: 0.7, dpr: 1.5 }, { q: 0.45, dpr: 1 }, { q: 0.3, dpr: 0.75 }];
const WRAP = 20000;

export function createWorld({ canvas, season, onLost }: WorldOptions): World {
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const coarse = matchMedia("(pointer: coarse)").matches;
  const mobile = (coarse && Math.min(screen.width, screen.height) < 700) || innerWidth < 600;
  const nav = navigator as Navigator & { deviceMemory?: number };
  let tier = mobile ? 2 : coarse || (nav.hardwareConcurrency || 4) <= 4 || (nav.deviceMemory ?? 8) <= 4 ? 1 : 0;

  const renderer = new WebGLRenderer({
    canvas, alpha: true, antialias: !mobile && devicePixelRatio < 1.5, powerPreference: "low-power", stencil: false,
  });
  renderer.setClearColor(0x000000, 0);
  const scene = new Scene();
  const camera = new PerspectiveCamera(FOV, 1, 0.05, 400);
  camera.position.set(0, 0, CAM_Z);
  const tanHalf = Math.tan(((FOV / 2) * Math.PI) / 180);

  const u: Shared = {
    uTime: { value: 0 }, uWind: { value: new Vector2() }, uPointer: { value: new Vector4(0, 0, 0, 0.2) },
    uAspect: { value: 1 }, uTanHalf: { value: tanHalf }, uViewport: { value: new Vector2(1, 1) }, uCamZ: { value: CAM_Z },
  };
  const owned = new Set<{ dispose(): void }>();
  const ticks: ((dt: number) => void)[] = [];
  const resets: (() => void)[] = [];
  const pointer = { ndc: new Vector2(), vel: new Vector2(), presence: 0 };
  const wind = { vx: 0, gust: 0 };
  const view = { w: 1, h: 1 };
  let time = 0;
  const ray = new Vector3();

  const ctx: Ctx = {
    scene, camera, u, pointer, wind, q: 1, mobile, reduced: motion.matches, view,
    time: () => time,
    halfH: d => d * tanHalf,
    atZ(nx, ny, z, out) {
      ray.set(nx, ny, 0.5).unproject(camera).sub(camera.position);
      const k = (z - camera.position.z) / (ray.z || -1e-6);
      return out.copy(camera.position).addScaledVector(ray, k);
    },
    tick: fn => { ticks.push(fn); },
    onReset: fn => { resets.push(fn); },
    own: x => { owned.add(x); return x; },
    bake(frag, w, h) {
      const rt = ctx.own(new WebGLRenderTarget(w, h));
      const geo = new PlaneGeometry(2, 2), mat = new ShaderMaterial({ vertexShader: SCREEN_VERT, fragmentShader: frag, depthTest: false, depthWrite: false });
      const s = new Scene(), m = new Mesh(geo, mat);
      m.frustumCulled = false;
      s.add(m);
      renderer.setRenderTarget(rt);
      renderer.render(s, camera);
      renderer.setRenderTarget(null);
      geo.dispose(); mat.dispose();
      return rt.texture as Texture;
    },
  };

  // ── size and quality ──────────────────────────────────────────────────────
  const size = () => {
    view.w = canvas.clientWidth || innerWidth;
    view.h = canvas.clientHeight || innerHeight;
    const dpr = Math.min(devicePixelRatio || 1, TIERS[tier].dpr);
    renderer.setPixelRatio(dpr);
    renderer.setSize(view.w, view.h, false);
    camera.aspect = view.w / view.h;
    camera.updateProjectionMatrix();
    u.uAspect.value = camera.aspect;
    renderer.getDrawingBufferSize(u.uViewport.value);
    ctx.q = TIERS[tier].q * Math.min(1.4, Math.max(0.45, (view.w * view.h) / (1440 * 900)));
    canvas.dataset.fxTier = String(tier);
  };
  size();
  const look = buildLook(season, ctx);

  // ── input ─────────────────────────────────────────────────────────────────
  let lastMove = -1e9, lastEvt = 0, inside = false, touching = false;
  const toNdc = (x: number, y: number, out: Vector2) => out.set((x / view.w) * 2 - 1, 1 - (y / view.h) * 2);
  const inst = new Vector2(), prev = new Vector2();
  const onMove = (e: PointerEvent) => {
    if (!e.isPrimary) return;
    if (e.pointerType === "touch" && !touching) return;
    const now = performance.now();
    toNdc(e.clientX, e.clientY, inst);
    if (now - lastEvt < 120 && inside) {
      const s = 1000 / Math.max(8, now - lastEvt);
      prev.subVectors(inst, pointer.ndc).multiplyScalar(s).clampLength(0, 8);
      pointer.vel.lerp(prev, 0.4);
    }
    pointer.ndc.copy(inst);
    lastEvt = lastMove = now;
    inside = true;
  };
  const onDown = (e: PointerEvent) => { if (e.pointerType === "touch") { touching = true; onMove(e); } };
  const onUp = (e: PointerEvent) => { if (e.pointerType === "touch") { touching = false; inside = false; } };
  const onLeave = (e: PointerEvent) => { if (!e.relatedTarget) inside = false; };
  const onBlur = () => { inside = false; };
  let lastClick = 0;
  const onClick = (e: MouseEvent) => {
    if (!look.click || motion.matches || !running) return;
    const now = performance.now();
    if (now - lastClick < 160 || !onBackground(e.target)) return;
    lastClick = now;
    toNdc(e.clientX, e.clientY, inst);
    look.click(inst.x, inst.y);
  };
  // Phones: tilting the device moves the camera like the pointer does on a desktop.
  let tilt: Vector2 | null = null;
  const base = new Vector2(NaN, NaN);
  const onTilt = (e: DeviceOrientationEvent) => {
    if (e.beta == null || e.gamma == null) return;
    if (Number.isNaN(base.x)) base.set(e.gamma, e.beta);
    base.x += (e.gamma - base.x) * 0.01;
    base.y += (e.beta - base.y) * 0.01;
    (tilt ??= new Vector2()).set(Math.max(-1, Math.min(1, (e.gamma - base.x) / 20)), Math.max(-1, Math.min(1, -(e.beta - base.y) / 20)));
  };

  // ── the frame ─────────────────────────────────────────────────────────────
  const par = new Vector2(), target = new Vector2();
  const step = (dt: number) => {
    time += dt;
    if (time > WRAP) {
      time -= WRAP;
      u.uWind.value.x = 0;
      for (const f of resets) f();
    }
    u.uTime.value = time;
    const now = performance.now();
    pointer.vel.multiplyScalar(Math.exp(-dt * 5));
    const want = inside && now - lastMove < 2500 ? Math.min(1, 0.5 + pointer.vel.length() * 0.25) : 0;
    pointer.presence += (want - pointer.presence) * (1 - Math.exp(-dt * 4));
    u.uPointer.value.set(pointer.ndc.x, pointer.ndc.y, pointer.presence, 0.2);
    // Wind: the look's breeze, slow gusts, and a push the way the pointer sweeps.
    const gust = Math.max(0, Math.sin(time * 0.11) * Math.sin(time * 0.047 + 1.7));
    wind.gust = gust * Math.min(1, look.wind.gust);
    const sweep = pointer.vel.x * camera.aspect * 1.6 * pointer.presence;
    wind.vx += (look.wind.base + look.wind.gust * gust + sweep - wind.vx) * (1 - Math.exp(-dt * 1.5));
    u.uWind.value.x += wind.vx * dt;
    // Parallax: the camera leans toward the pointer (or the tilt) and looks back at the middle of the scene.
    if (tilt) target.copy(tilt);
    else if (pointer.presence > 0.05) target.copy(pointer.ndc);
    else target.set(0, 0);
    par.lerp(target, 1 - Math.exp(-dt * 2.2));
    camera.position.set(par.x * 0.55, par.y * 0.32, CAM_Z);
    camera.lookAt(0, 0, CAM_Z - 15);
    look.update?.(dt);
    for (const f of ticks) f(dt);
  };

  // Frame times over windows of 90 frames; medians, so one hitch (a GC, a tab coming back) changes nothing.
  let raf = 0, last = 0, running = false, frames = 0;
  const intervals: number[] = [], works: number[] = [];
  const median = (xs: number[]) => xs.sort((a, b) => a - b)[xs.length >> 1];
  const adapt = (interval: number, work: number) => {
    if (++frames < 45) return; // shaders compiling, first uploads
    intervals.push(interval);
    works.push(work);
    if (intervals.length < 90) return;
    const fastest = Math.min(...intervals), mi = median(intervals), mw = median(works);
    canvas.dataset.fxMs = `${mi.toFixed(1)}/${mw.toFixed(2)}`;
    // Too slow: most frames over 21 ms and not just a display that runs at 30 Hz, or our own work over 4 ms.
    if (tier < TIERS.length - 1 && (mw > 4 || mi > Math.max(21, fastest * 1.4))) { tier++; size(); }
    intervals.length = works.length = 0;
  };
  const frame = (now: number) => {
    raf = requestAnimationFrame(frame);
    const interval = now - last;
    last = now;
    const t0 = performance.now();
    step(Math.min(interval / 1000, 1 / 20));
    renderer.render(scene, camera);
    adapt(interval, performance.now() - t0);
  };
  const still = () => {
    // Reduced motion: the scene a few seconds in, drawn once (and again on resize).
    if (time === 0) for (let i = 0; i < 90; i++) step(1 / 30);
    renderer.render(scene, camera);
  };
  let drawn = false;
  const start = () => {
    if (running || document.hidden || covered()) return;
    if (motion.matches) { if (!drawn) still(); drawn = true; return; }
    running = true;
    last = performance.now();
    frames = 0;
    raf = requestAnimationFrame(frame);
  };
  const stop = () => { running = false; cancelAnimationFrame(raf); };
  const onVisibility = () => { if (document.hidden) stop(); else start(); };
  const onMotion = () => { stop(); drawn = false; start(); };
  let pending = 0;
  const onResize = () => {
    if (pending) return;
    pending = requestAnimationFrame(() => {
      pending = 0;
      // A phone's toolbar sliding in and out fires resize; the canvas box (100lvh) stays, and so does the scene.
      if ((canvas.clientWidth || innerWidth) === view.w && (canvas.clientHeight || innerHeight) === view.h) return;
      size();
      if (!running && !document.hidden && !covered()) renderer.render(scene, camera);
    });
  };
  const poll = window.setInterval(() => {
    if (covered()) stop();
    else if (!running) start();
  }, 1000);
  const onLostCtx = (e: Event) => { e.preventDefault(); stop(); onLost(); };

  const opts = { passive: true } as const;
  window.addEventListener("pointermove", onMove, opts);
  window.addEventListener("pointerdown", onDown, opts);
  window.addEventListener("pointerup", onUp, opts);
  window.addEventListener("pointercancel", onUp, opts);
  document.documentElement.addEventListener("pointerleave", onLeave, opts);
  window.addEventListener("blur", onBlur);
  window.addEventListener("click", onClick, opts);
  window.addEventListener("resize", onResize);
  if (coarse) window.addEventListener("deviceorientation", onTilt, opts);
  document.addEventListener("visibilitychange", onVisibility);
  motion.addEventListener("change", onMotion);
  canvas.addEventListener("webglcontextlost", onLostCtx);
  document.documentElement.dataset.fx3d = "";
  start();

  return {
    dispose() {
      stop();
      cancelAnimationFrame(pending);
      window.clearInterval(poll);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerdown", onDown);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      document.documentElement.removeEventListener("pointerleave", onLeave);
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("click", onClick);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("deviceorientation", onTilt);
      document.removeEventListener("visibilitychange", onVisibility);
      motion.removeEventListener("change", onMotion);
      canvas.removeEventListener("webglcontextlost", onLostCtx);
      delete document.documentElement.dataset.fx3d;
      scene.traverse((o: Object3D) => {
        const m = o as Object3D & { geometry?: BufferGeometry; material?: Material | Material[]; isInstancedMesh?: boolean; dispose?: () => void };
        m.geometry?.dispose();
        (Array.isArray(m.material) ? m.material : m.material ? [m.material] : []).forEach(x => x.dispose());
        if (m.isInstancedMesh) m.dispose?.();
      });
      owned.forEach(x => x.dispose());
      owned.clear();
      scene.clear();
      renderer.dispose();
      renderer.forceContextLoss();
    },
  };
}

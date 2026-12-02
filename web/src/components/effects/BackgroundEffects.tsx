import { useCallback, useEffect, useRef, useState } from "react";
import { liteGraphics } from "@/lib/env";
import { covered, onBackground } from "./input";
import { createScene, type Field, type Painter } from "./scenes";
import type { Season } from "./season";
import { useSeason } from "./SeasonProvider";
import type { World } from "./three/engine";

const FRAME_MS = 1000 / 30;

/**
 * The season's scene behind the app. Normally a 3D scene (three/engine.ts,
 * loaded on demand so three.js is fetched only while a look is on): deep
 * snowfall, fireworks, leaves that tumble, reacting to the pointer and to
 * clicks on the bare background. With lite graphics (lib/env.ts: Tor, no
 * WebGL 2, a weak device, ?lite=1; no WebGL context is made then) or if the
 * context is lost, the 2D canvases below take over, pointer and clicks
 * included. Nothing at all when the look is off.
 */
export function BackgroundEffects() {
  const season = useSeason();
  if (season === "off") return null;
  return <Effects key={season} season={season} />;
}

function Effects({ season }: { season: Season }) {
  const [flat, setFlat] = useState(liteGraphics);
  const fallback = useCallback(() => setFlat(true), []);
  return flat ? <EffectsCanvas season={season} /> : <Effects3D season={season} onFail={fallback} />;
}

function Effects3D({ season, onFail }: { season: Season; onFail: () => void }) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    let cancelled = false, world: World | null = null;
    import("./three/engine").then(({ createWorld }) => {
      if (cancelled || !ref.current) return;
      try {
        world = createWorld({ canvas: ref.current, season, onLost: onFail });
      } catch {
        onFail();
      }
    }).catch(() => { if (!cancelled) onFail(); });
    return () => { cancelled = true; world?.dispose(); };
  }, [season, onFail]);

  return <canvas ref={ref} className="fx-canvas fx-3d" aria-hidden="true" />;
}

/**
 * The 2D version: the season's particles on two fixed, full-viewport
 * canvases, one under the app (the scene) and one for a few faint near
 * particles (not on phones). About 30 fps, device pixel ratio capped at 2,
 * paused while the tab is hidden or a page covers the backdrop; under
 * prefers-reduced-motion only what stands still is drawn, once. The pointer
 * (moves heard passively on window, never prevented) blows through what
 * falls; a click on bare background pokes the scene (input.ts decides).
 * Nothing is ever read back from a canvas.
 */
function EffectsCanvas({ season }: { season: Season }) {
  const backRef = useRef<HTMLCanvasElement>(null);
  const frontRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const cs = [backRef.current, frontRef.current];
    const ctxs = cs.map(c => c?.getContext("2d") ?? null);
    if (!cs[0] || !cs[1] || !ctxs[0] || !ctxs[1]) return;
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    // Phones: nothing in front of the panels, which fill the screen (seasons.css hides the canvas too).
    const narrow = window.matchMedia("(max-width: 900px)");
    let w = 0, h = 0, front = true, raf = 0;
    let painters: (Painter | null)[] = [null, null];
    const field: Field = { x: 0, y: 0, presence: 0, sweep: 0 };
    // The scene is drawn at up to 2x; the front layer (a few soft, near particles) at 1x.
    const dprs = [1, 1];

    const frame = () => {
      painters.forEach((p, i) => {
        if (!p) return;
        const c = cs[i]!, ctx = ctxs[i]!;
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        ctx.clearRect(0, 0, c.width, c.height);
        ctx.setTransform(dprs[i], 0, 0, dprs[i], 0, 0);
        p.draw(ctx, dprs[i]);
        ctx.globalAlpha = 1;
      });
    };

    const size = () => {
      // The canvas box is 100lvh tall (seasons.css): a phone's toolbar coming and going doesn't change it.
      w = cs[0]!.clientWidth || window.innerWidth;
      h = cs[0]!.clientHeight || window.innerHeight;
      front = !narrow.matches;
      dprs[0] = Math.min(window.devicePixelRatio || 1, 2);
      const scene = createScene(season, w, h, motion.matches, field);
      painters = [scene.back, front ? scene.front : null];
      cs.forEach((c, i) => {
        // A layer with nothing to draw keeps a 1px buffer; the front one also leaves the page.
        c!.width = painters[i] ? Math.round(w * dprs[i]) : 1;
        c!.height = painters[i] ? Math.round(h * dprs[i]) : 1;
        c!.hidden = i === 1 && !painters[i];
      });
      if (motion.matches) for (const p of painters) p?.update(4); // a settled still, mid-twinkle
      frame();
    };

    // The pointer: where it is, how fast it sweeps sideways (smoothed into
    // field.sweep each frame), how long since it last moved.
    let vx = 0, lastMove = -1e9, lastEvt = 0, inside = false, touching = false;
    const onMove = (e: PointerEvent) => {
      if (!e.isPrimary || (e.pointerType === "touch" && !touching)) return;
      const now = performance.now();
      if (inside && now - lastEvt < 120 && now > lastEvt) vx += ((e.clientX - field.x) / ((now - lastEvt) / 1000) - vx) * 0.4;
      field.x = e.clientX;
      field.y = e.clientY;
      lastEvt = lastMove = now;
      inside = true;
    };
    const onDown = (e: PointerEvent) => { if (e.pointerType === "touch") { touching = true; onMove(e); } };
    const onUp = (e: PointerEvent) => { if (e.pointerType === "touch") { touching = false; inside = false; } };
    const onLeave = (e: PointerEvent) => { if (!e.relatedTarget) inside = false; };
    const onBlur = () => { inside = false; };
    let lastClick = 0;
    const onClick = (e: MouseEvent) => {
      if (!raf || motion.matches) return;
      const now = performance.now();
      if (now - lastClick < 160 || !onBackground(e.target)) return;
      lastClick = now;
      for (const p of painters) p?.poke?.(e.clientX, e.clientY);
    };
    const feel = (dt: number) => {
      vx = Math.max(-2400, Math.min(2400, vx)) * Math.exp(-dt * 5);
      const want = inside && performance.now() - lastMove < 2500 ? 1 : 0;
      field.presence += (want - field.presence) * (1 - Math.exp(-dt * 4));
      field.sweep += (vx * field.presence - field.sweep) * (1 - Math.exp(-dt * 1.5));
    };

    // One frame, then a pause before asking for the next: the page is only
    // woken about 30 times a second, not on every display refresh. The step
    // is the mean of the last 30 frames, not the last gap alone: with coarse
    // timers (Tor Browser rounds them to 100 ms) single gaps read 0 or 100 ms
    // and the snow would stutter.
    let timer = 0;
    const stamps: number[] = [];
    const tick = (now: number) => {
      stamps.push(now);
      if (stamps.length > 31) stamps.shift();
      const span = stamps.length > 1 ? (now - stamps[0]) / (stamps.length - 1) / 1000 : 0;
      const dt = span > 0 ? Math.min(0.1, span) : 1 / 30;
      feel(dt);
      for (const p of painters) p?.update(dt);
      frame();
      timer = window.setTimeout(() => { raf = requestAnimationFrame(tick); }, FRAME_MS - 7);
    };

    const stop = () => { window.clearTimeout(timer); cancelAnimationFrame(raf); raf = 0; };
    const start = () => {
      stop();
      if (motion.matches || document.hidden || covered() || !(painters[0] || painters[1])) return;
      stamps.length = 0;
      raf = requestAnimationFrame(tick);
    };
    // A page that covers the backdrop (the homepage) comes and goes with the route: look once a second.
    const poll = window.setInterval(() => {
      if (covered()) { if (raf) stop(); } else if (!raf) start();
    }, 1000);

    let pending = 0;
    const onResize = () => {
      if (pending) return;
      pending = requestAnimationFrame(() => {
        pending = 0;
        // Scrolling on a phone fires resize as the toolbar slides; the box didn't change, so keep the scene.
        if (cs[0]!.clientWidth === w && cs[0]!.clientHeight === h && front === !narrow.matches) return;
        size();
        start();
      });
    };
    const onMotion = () => { size(); start(); };

    size();
    start();
    const opts = { passive: true } as const;
    window.addEventListener("resize", onResize);
    window.addEventListener("pointermove", onMove, opts);
    window.addEventListener("pointerdown", onDown, opts);
    window.addEventListener("pointerup", onUp, opts);
    window.addEventListener("pointercancel", onUp, opts);
    document.documentElement.addEventListener("pointerleave", onLeave, opts);
    window.addEventListener("blur", onBlur);
    window.addEventListener("click", onClick, opts);
    document.addEventListener("visibilitychange", start);
    motion.addEventListener("change", onMotion);
    return () => {
      stop();
      window.clearInterval(poll);
      cancelAnimationFrame(pending);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerdown", onDown);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      document.documentElement.removeEventListener("pointerleave", onLeave);
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("click", onClick);
      document.removeEventListener("visibilitychange", start);
      motion.removeEventListener("change", onMotion);
    };
  }, [season]);

  return (
    <>
      {/* What the 3D sky draws with shaders, as slow CSS here (seasons.css): the nebula, the aurora. */}
      {season === "stars" && <div className="fx-lite fx-nebula" aria-hidden="true"><i /><i /></div>}
      {season === "winter" && <div className="fx-lite fx-aurora" aria-hidden="true"><i /><i /></div>}
      <canvas ref={backRef} className="fx-canvas" aria-hidden="true" />
      <canvas ref={frontRef} className="fx-canvas fx-front" aria-hidden="true" />
    </>
  );
}

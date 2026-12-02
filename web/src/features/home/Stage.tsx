import { useEffect, useRef, useState, type RefObject } from "react";
import { liteGraphics } from "@/lib/env";
import { useT } from "./i18n";
import { LiteStage, type Station } from "./LiteStage";
import type { HomeScene } from "./scene";

const LABEL_KEYS = ["scene.arrive", "scene.seal", "scene.server", "scene.vault", "scene.browser"] as const;
const STATIONS: [Station, "fallback.arrive" | "fallback.seal" | "fallback.server" | "fallback.vault" | "fallback.browser"][] = [
  ["arrive", "fallback.arrive"], ["seal", "fallback.seal"], ["server", "fallback.server"], ["vault", "fallback.vault"], ["browser", "fallback.browser"],
];

/**
 * The sticky 3D stage behind the story. three.js loads here, on this page
 * only. progress (0..4) moves the camera, fill (0..1) fills the vault. The
 * loop runs only while the tab is visible and the stage is on screen.
 * With lite graphics (lib/env.ts: Tor, no WebGL 2, a weak device, ?lite=1)
 * or if the 3D scene fails, the same story plays as SVG + CSS (LiteStage):
 * no WebGL context is created, three.js is not even fetched.
 */
export function Stage({ progress, fill }: { progress: RefObject<number>; fill: number | null }) {
  const t = useT();
  const host = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const labels = useRef<(HTMLSpanElement | null)[]>([]);
  const scene = useRef<HomeScene | null>(null);
  const [mode, setMode] = useState<"pending" | "3d" | "lite">(() => (liteGraphics() ? "lite" : "pending"));

  useEffect(() => {
    if (mode !== "pending") return;
    let cancelled = false, cleanup = () => {};
    import("./scene").then(({ createScene }) => {
      if (cancelled || !canvas.current || !host.current) return;
      const mobile = window.matchMedia("(max-width: 767px), (pointer: coarse)").matches;
      const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      let s: HomeScene;
      try {
        s = createScene({ canvas: canvas.current, labels: labels.current, mobile, reduced });
      } catch {
        setMode("lite");
        return;
      }
      scene.current = s;
      setMode("3d");
      s.setProgress(progress.current);

      let onScreen = true;
      const update = () => s.setActive(onScreen && !document.hidden);
      const io = new IntersectionObserver(([e]) => { onScreen = e.isIntersecting; update(); });
      io.observe(host.current);
      const ro = new ResizeObserver(() => s.resize());
      ro.observe(host.current);
      document.addEventListener("visibilitychange", update);
      // The page writes progress into the ref on scroll; hand it over each frame-ish.
      let raf = 0, seen = -1;
      const follow = () => {
        raf = requestAnimationFrame(follow);
        if (progress.current !== seen) { seen = progress.current; s.setProgress(seen); }
      };
      follow();
      update();
      cleanup = () => {
        cancelAnimationFrame(raf);
        io.disconnect();
        ro.disconnect();
        document.removeEventListener("visibilitychange", update);
        s.dispose();
        scene.current = null;
      };
    }).catch(() => { if (!cancelled) setMode("lite"); });
    return () => { cancelled = true; cleanup(); };
  // Only the first render's mode counts: "pending" starts the 3D scene, "lite" never does.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [progress]);

  // Lite: which step is in view (the section across the middle of the
  // viewport) goes on the stage as data-step for lite.css; off screen the
  // animation pauses. Observers only, no scroll handler or loop.
  useEffect(() => {
    const el = host.current;
    if (mode !== "lite" || !el) return;
    const steps = Array.from(el.parentElement?.querySelectorAll<HTMLElement>("[data-step]") ?? []);
    el.dataset.step = "0";
    const middle = new IntersectionObserver(entries => {
      for (const e of entries) if (e.isIntersecting) el.dataset.step = (e.target as HTMLElement).dataset.step ?? "0";
    }, { rootMargin: "-50% 0px -50% 0px" });
    steps.forEach(s => middle.observe(s));
    const seen = new IntersectionObserver(([e]) => {
      if (e.isIntersecting) delete el.dataset.paused;
      else el.dataset.paused = "";
    });
    seen.observe(el);
    return () => { middle.disconnect(); seen.disconnect(); delete el.dataset.step; delete el.dataset.paused; };
  }, [mode]);

  useEffect(() => {
    if (fill != null) scene.current?.setFill(fill);
  }, [fill, mode]);

  return (
    <div ref={host} className={`home-stage home-stage-${mode}`} aria-hidden={mode !== "lite"}>
      {mode === "lite"
        ? <LiteStage label={t("scene.fallback")} fill={fill} names={Object.fromEntries(STATIONS.map(([s, k]) => [s, t(k)])) as Record<Station, string>} />
        : <canvas ref={canvas} />}
      {mode !== "lite" && (
        <div className="home-labels">
          {LABEL_KEYS.map((k, i) => (
            <span key={k} ref={el => { labels.current[i] = el; }} className="home-label">{t(k)}</span>
          ))}
        </div>
      )}
    </div>
  );
}

// The season's decorations on the shell: snow lying on panels, a string of
// lights, icicles, cobwebs, things resting on edges, the hills at the bottom
// of the page. All of it is aria-hidden and pointer-events: none (see
// styles/seasons.css) and sits on borders and in padding, never over text or
// controls. Mounted from the shell:
//
//   <SeasonDecor slot="sidebar|main|card|button" />   inside a positioned box
//   <SeasonLayer />                                    once, at the app root

import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useT } from "@/i18n";
import { ArtDefs, Holly, Pine, Rest, seasonGreeting } from "./art";
import type { Season } from "./season";
import { useSeason } from "./SeasonProvider";
import { frostPath, iciclePath, lightString, rng, scatter, snowPath, webPath, type SnowShape } from "./shapes";

export type DecorSlot = "sidebar" | "main" | "card" | "button";

const SEED: Record<DecorSlot, number> = { sidebar: 11, main: 23, card: 47, button: 5 };
const RADIUS: Record<DecorSlot, number> = { sidebar: 14, main: 14, card: 14, button: 6 };

/** What lies along the top edge in the snowy seasons, per slot. */
const SNOW: Partial<Record<Season, Partial<Record<DecorSlot, SnowShape>>>> = {
  christmas: {
    sidebar: { rise: 12, over: 3.2, drip: 4, radius: 14 },
    main: { rise: 13, over: 3.2, drip: 4.5, radius: 14 },
    card: { rise: 17, over: 4, drip: 6, radius: 14 },
    button: { rise: 6, over: 1.8, drip: 2.4, radius: 6 },
  },
  winter: {
    sidebar: { rise: 3, over: 1.4, drip: 0, radius: 14 },
    main: { rise: 3, over: 1.4, drip: 0, radius: 14 },
    card: { rise: 4, over: 1.6, drip: 0, radius: 14 },
  },
};
const LIGHTS: Partial<Record<DecorSlot, Parameters<typeof lightString>[1]>> = {
  main: { inset: 9, top: 3, span: 200, sag: [5, 9], gap: 38 },
  card: { inset: 10, top: 4, span: 150, sag: [9, 15], gap: 34 },
};
const ICICLES: Partial<Record<DecorSlot, number>> = { sidebar: 9, main: 9, card: 17 };
/** Corner art as [corner, size]: tl, tr, bl, br. */
type Corner = readonly ["tl" | "tr" | "bl" | "br", number];
const WEBS: Partial<Record<DecorSlot, Corner[]>> = { sidebar: [["tr", 84]], main: [["tr", 60], ["bl", 78]], card: [["tl", 76], ["tr", 52]] };
const FROST: Partial<Record<DecorSlot, Corner[]>> = { sidebar: [["tr", 86]], main: [["tr", 92], ["bl", 84]], card: [["tl", 84], ["br", 76]] };
const RESTING: Partial<Record<Season, number>> = { newyear: 30, spring: 54, autumn: 70 };

/** The box's width in px, tracked with a ResizeObserver (so nothing here ever forces a layout). */
function useWidth() {
  const ref = useRef<HTMLSpanElement>(null);
  const [w, setW] = useState(0);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setW(Math.round(e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w] as const;
}

/**
 * The decorations of one panel for the season on screen: snow and lights at
 * Christmas, ice in winter, webs at Halloween, leaves, petals or confetti
 * resting on its top edge otherwise. Renders nothing when the look is off.
 * The parent must be positioned; the decorations hang over its edges.
 */
export function SeasonDecor({ slot }: { slot: DecorSlot }) {
  const season = useSeason();
  if (season === "off" || season === "stars" || (slot === "button" && season !== "christmas")) return null;
  return <Decor key={season} season={season} slot={slot} />;
}

function Decor({ season, slot }: { season: Season; slot: DecorSlot }) {
  const [ref, w] = useWidth();
  const parts = useMemo(() => (w > 40 ? build(season, slot, w) : null), [season, slot, w]);
  return <span ref={ref} className={`fx-deco fx-deco-${slot}`} aria-hidden="true">{parts}</span>;
}

function build(season: Season, slot: DecorSlot, w: number): ReactNode {
  const seed = SEED[slot], radius = RADIUS[slot];
  const snow = SNOW[season]?.[slot];
  const lights = season === "christmas" ? LIGHTS[slot] : undefined;
  const string = lights && lightString(w, lights, seed + 1);
  const icicles = season === "winter" ? ICICLES[slot] : undefined;
  const corners = season === "halloween" ? WEBS[slot] : season === "winter" ? FROST[slot] : undefined;
  const per = slot === "button" ? undefined : RESTING[season];
  return (
    <>
      {corners?.map(([at, size], i) => (
        <svg key={at} className={`fx-corner fx-corner-${at} fx-corner-${season}`} width={size} height={size} viewBox={`0 0 ${size} ${size}`} focusable="false">
          <path d={season === "halloween" ? webPath(size, seed + i) : frostPath(size, seed + i)} />
        </svg>
      ))}
      {season === "halloween" && slot === "card" && (
        <svg className="fx-spider" width="20" height="60" viewBox="-10 0 20 60" focusable="false">
          <path d="M0 0V40" className="fx-thread" />
          <g transform="translate(0 44)">
            <path d="M-2 -1L-8 -5M-2.5 1L-9 1M-2 3L-8 7M2 -1L8 -5M2.5 1L9 1M2 3L8 7" className="fx-legs" />
            <ellipse cx="0" cy="2" rx="4" ry="5" /><circle cx="0" cy="-3.5" r="2.6" />
          </g>
        </svg>
      )}
      {string && (
        <span className="fx-lights">
          <svg className="fx-wire" width={w} height="1" focusable="false"><path d={string.wire} /></svg>
          {string.bulbs.map((b, i) => (
            <i key={i} className={`fx-bulb fx-bulb-${b.color}${b.flicker ? " fx-bulb-flicker" : ""}`}
              style={{ left: b.x, top: b.y, rotate: `${b.rot}deg`, animationDelay: `${b.delay}s`, animationDuration: `${b.dur}s` }}><b /></i>
          ))}
        </span>
      )}
      {icicles && <svg className="fx-icicles" width={w} height="1" focusable="false"><path d={iciclePath(w, icicles, radius, seed + 2)} fill="url(#fx-ice)" /></svg>}
      {snow && (
        <svg className={`fx-snowcap fx-snowcap-${season}`} width={w} height="1" focusable="false">
          <path d={snowPath(w, snow, seed)} fill={`url(#fx-snowcap-${slot})`} />
          <defs>
            <linearGradient id={`fx-snowcap-${slot}`} gradientUnits="userSpaceOnUse" x1="0" y1={-snow.rise} x2="0" y2={snow.over + snow.drip}>
              <stop offset="0" stopColor="#ffffff" /><stop offset="0.5" stopColor="#f3f7fc" /><stop offset="1" stopColor="#bcd0e8" />
            </linearGradient>
          </defs>
        </svg>
      )}
      {snow && slot !== "button" && glints(w, snow.rise, seed + 4).map((g, i) => (
        <i key={`g${i}`} className="fx-glint" style={{ left: g.x, top: g.y, animationDelay: `${g.delay}s` }} />
      ))}
      {season === "christmas" && slot === "sidebar" && (
        <svg className="fx-holly" width="46" height="40" viewBox="-36 -34 72 62" focusable="false"><Holly /></svg>
      )}
      {per && (
        <svg className="fx-resting" width={w} height="1" focusable="false">
          {scatter(w, per, radius, seed + 3).map((r, i) => (
            <g key={i} transform={`translate(${r.x} ${-2.5 + r.y * 3}) rotate(${r.rot}) scale(${r.size})`}><Rest season={season} kind={r.kind} /></g>
          ))}
        </svg>
      )}
    </>
  );
}

/** A few spots on a snowcap where light catches now and then. */
function glints(w: number, rise: number, seed: number) {
  const r = rng(seed), n = Math.max(2, Math.round(w / 140));
  return Array.from({ length: n }, (_, i) => ({
    x: Math.round(((i + 0.2 + r() * 0.6) / n) * (w - 24) + 12), y: -Math.round(rise * (0.2 + r() * 0.4)), delay: -Math.round(r() * 55) / 10,
  }));
}

const SLOPES = {
  back: "M0 118C120 96 200 60 300 62S520 110 660 122S900 140 1010 110S1240 52 1330 56S1420 66 1440 72V200H0Z",
  mid: "M0 146C90 118 210 104 330 122S560 172 720 164S960 110 1110 106S1340 132 1440 118V200H0Z",
  front: "M0 132C130 112 280 160 470 166S800 138 960 150S1290 184 1440 128V200H0Z",
  sill: "M0 16V7C40 1 90 3 150 8S260 13 330 9S420 0 500 5S640 13 720 10S830 2 910 6S1040 14 1120 9S1230 1 1300 5S1400 12 1440 6V16Z",
};
/** Pines on the far hill as [left %, bottom %, height px]. */
const PINES = [[3.5, 46, 58], [8.5, 54, 76], [14.5, 65, 50], [85.5, 69, 54], [91.5, 72, 82], [96.5, 67, 60]] as const;

/**
 * What the season adds to the page itself, once, at the app root: the
 * gradients its drawings share, the snowy hills along the bottom (a low drift
 * in front of the signed-in app, rolling hills with pines behind a signed-out
 * card), summer's sun rays and lens flare, Halloween's drifting fog.
 */
export function SeasonLayer() {
  const season = useSeason();
  if (season === "off" || season === "stars") return null;
  const snowy = season === "christmas" || season === "winter";
  return (
    <>
      <ArtDefs />
      {snowy && (
        <div className="fx-ground" aria-hidden="true">
          <svg className="fx-hill fx-hill-back" viewBox="0 0 1440 200" preserveAspectRatio="none" focusable="false"><path d={SLOPES.back} /></svg>
          {PINES.map(([left, bottom, height], i) => (
            <span key={left} className={i === 2 || i === 3 ? "fx-pine fx-pine-inner" : "fx-pine"} style={{ left: `${left}%`, bottom: `calc(${bottom}% - 4px)`, height }}><Pine /></span>
          ))}
          <svg className="fx-hill fx-hill-mid" viewBox="0 0 1440 200" preserveAspectRatio="none" focusable="false"><path d={SLOPES.mid} /></svg>
          <svg className="fx-hill fx-hill-front" viewBox="0 0 1440 200" preserveAspectRatio="none" focusable="false"><path d={SLOPES.front} fill="url(#fx-snow)" /></svg>
          <svg className="fx-sill" viewBox="0 0 1440 16" preserveAspectRatio="none" focusable="false"><path d={SLOPES.sill} fill="url(#fx-snow)" /></svg>
        </div>
      )}
      {season === "summer" && (
        <>
          <div className="fx-rays" aria-hidden="true"><i /></div>
          <div className="fx-flare" aria-hidden="true"><i /><i /><i /><i /><i /></div>
        </>
      )}
      {season === "halloween" && (
        <>
          <div className="fx-fog" aria-hidden="true"><i /><i /></div>
          <div className="fx-fog fx-fog-front" aria-hidden="true"><i /></div>
        </>
      )}
    </>
  );
}

/** "Merry Christmas from Uplance Mail": a small pill for the landing and sign-in pages, in the seasons that have a greeting. */
export function SeasonGreeting({ from }: { from: string }) {
  const g = seasonGreeting(useSeason());
  const t = useT();
  if (!g) return null;
  return <p className="fx-greeting">{g.mark}<span>{t(g.text, { from })}</span></p>;
}

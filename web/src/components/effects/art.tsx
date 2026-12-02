// The drawings of the seasons, all inline SVG: what sits on the logo, the
// picture in an empty mail pane, and the small marks beside a greeting. Each
// glyph is a <g> drawn around 0,0 in a box of roughly 100 units, so the same
// one serves at 8px on the logo and at 90px as an illustration.

import type { ReactNode } from "react";
import type { Look, Season } from "./season";

/** Gradients the glyphs share. Rendered once (by SeasonLayer) so their ids are unique on the page. */
export function ArtDefs() {
  return (
    <svg width="0" height="0" style={{ position: "absolute" }} aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id="fx-red" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#ff5a63" /><stop offset="1" stopColor="#c2172a" />
        </linearGradient>
        <linearGradient id="fx-fur" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#ffffff" /><stop offset="1" stopColor="#d3e0ef" />
        </linearGradient>
        <linearGradient id="fx-snow" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#ffffff" /><stop offset="0.55" stopColor="#f1f6fc" /><stop offset="1" stopColor="#c3d5ea" />
        </linearGradient>
        <linearGradient id="fx-ice" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#e9f5ff" stopOpacity="0.95" /><stop offset="1" stopColor="#8fc6ff" stopOpacity="0.25" />
        </linearGradient>
        <linearGradient id="fx-blue" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#7cc6ff" /><stop offset="1" stopColor="#2f78d0" />
        </linearGradient>
        <linearGradient id="fx-gold" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#ffe48a" /><stop offset="1" stopColor="#f2a91c" />
        </linearGradient>
        <linearGradient id="fx-leaf" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#f9b83c" /><stop offset="1" stopColor="#d4501b" />
        </linearGradient>
        <linearGradient id="fx-leaf2" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#ee6a2c" /><stop offset="1" stopColor="#9c2419" />
        </linearGradient>
        <radialGradient id="fx-petal" cx="0.5" cy="1" r="1">
          <stop offset="0" stopColor="#ff7fab" /><stop offset="0.7" stopColor="#ffc6da" /><stop offset="1" stopColor="#fff0f5" />
        </radialGradient>
        <radialGradient id="fx-pumpkin" cx="0.4" cy="0.3" r="0.9">
          <stop offset="0" stopColor="#ffa53a" /><stop offset="1" stopColor="#e2600a" />
        </radialGradient>
        <radialGradient id="fx-halo" cx="0.5" cy="0.5" r="0.5">
          <stop offset="0" stopColor="#ffd86b" stopOpacity="0.55" /><stop offset="1" stopColor="#ffd86b" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="fx-hillfar" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0.15" stopColor="#253246" /><stop offset="0.7" stopColor="#0d131c" />
        </linearGradient>
        <linearGradient id="fx-pine" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" stopColor="#25a05a" /><stop offset="1" stopColor="#0f5c33" />
        </linearGradient>
      </defs>
    </svg>
  );
}

// ---------------------------------------------------------------- glyphs

const star = (r: number, inner = 0.45) => Array.from({ length: 10 }, (_, i) => {
  const a = (i * Math.PI) / 5 - Math.PI / 2, k = i % 2 ? r * inner : r;
  return `${(Math.cos(a) * k).toFixed(1)},${(Math.sin(a) * k).toFixed(1)}`;
}).join(" ");

/**
 * Which part of a drawing that glows to draw. Things inside an SVG can't be
 * animated without repainting it on every frame, so a glowing drawing is a
 * stack of SVGs: "base" (everything, its lights dimmed) and one or two layers
 * with only the lit bits ("a", "b"), whose opacity the compositor animates.
 * Undefined draws the whole thing, lit and still.
 */
type Part = "base" | "a" | "b" | undefined;

const ORNAMENTS = [[-8, -19, "#ff4d57"], [10, -2, "#ffd257"], [-12, 6, "#59b0ff"], [14, 21, "#ff4d57"], [-18, 24, "#ffd257"], [0, 19, "#ffffff"]] as const;

/** A decorated Christmas tree with two presents under it. */
function Tree({ part }: { part?: Part }) {
  if (part === "a" || part === "b") {
    return (
      <g>
        {ORNAMENTS.filter((_, i) => (i % 2 === 0) === (part === "a")).map(([x, y, c]) => (
          <g key={x}><circle cx={x} cy={y} r="7" fill={c} opacity="0.3" /><circle cx={x} cy={y} r="3.1" fill={c} /></g>
        ))}
        {part === "a" && <circle cx="0" cy="-45" r="16" fill="url(#fx-halo)" />}
      </g>
    );
  }
  return (
    <g>
      <ellipse cx="0" cy="43" rx="52" ry="7" fill="#dfe9f5" opacity="0.92" />
      <rect x="-5" y="28" width="10" height="14" rx="1.5" fill="#6b4226" />
      <path d="M0 -8L33 31Q0 40 -33 31Z" fill="url(#fx-pine)" />
      <path d="M0 -26L25 9Q0 17 -25 9Z" fill="url(#fx-pine)" />
      <path d="M0 -44L17 -13Q0 -6 -17 -13Z" fill="url(#fx-pine)" />
      <g fill="none" stroke="#fff" strokeWidth="3.2" strokeLinecap="round" opacity="0.95">
        <path d="M-27 31Q0 38.5 27 31" /><path d="M-20 9.5Q0 15.5 20 9.5" /><path d="M-13 -13Q0 -8 13 -13" />
      </g>
      <g fill="none" stroke="#ffd257" strokeWidth="1.5" strokeLinecap="round" opacity="0.9">
        <path d="M-17 2Q-2 4 14 -6" /><path d="M-23 24Q2 26 21 12" />
      </g>
      <g opacity={part === "base" ? 0.5 : 1}>
        {ORNAMENTS.map(([x, y, c]) => <circle key={x} cx={x} cy={y} r="3" fill={c} />)}
      </g>
      {!part && <circle cx="0" cy="-45" r="15" fill="url(#fx-halo)" />}
      <polygon points={star(9)} transform="translate(0 -45)" fill="#ffd257" />
      <g transform="translate(-42 22)">
        <rect width="22" height="19" rx="2" fill="url(#fx-red)" />
        <rect x="9" width="4" height="19" fill="#ffd257" /><rect y="7" width="22" height="3.6" fill="#ffd257" />
        <path d="M11 0C4 -8 -1 -3 11 0C23 -3 18 -8 11 0Z" fill="#ffd257" />
      </g>
      <g transform="translate(24 27)">
        <rect y="4" width="19" height="13" rx="1.5" fill="#2f9e62" />
        <rect x="-1.5" width="22" height="5.5" rx="1.5" fill="#3cbd77" />
        <rect x="7.8" width="3.4" height="17" fill="#ffffff" />
        <path d="M9.5 0C4 -7 0 -2 9.5 0C19 -2 15 -7 9.5 0Z" fill="#ff4d57" />
      </g>
    </g>
  );
}

const FACE = "M-25 -4L-9 -4L-17 -17ZM9 -4L25 -4L17 -17ZM-4 8L4 8L0 1ZM-30 12Q0 40 30 12L23 17L16 12L8 21L0 14L-8 21L-16 12L-23 17Z";

/** A jack-o'-lantern: a ribbed pumpkin with a lit grin. */
function Pumpkin({ part }: { part?: Part }) {
  if (part === "a") return <path d={FACE} fill="#fff6c4" />;
  return (
    <g>
      <ellipse cx="-22" cy="4" rx="24" ry="30" fill="#d9590a" /><ellipse cx="22" cy="4" rx="24" ry="30" fill="#d9590a" />
      <ellipse cx="-11" cy="4" rx="21" ry="33" fill="#f07412" /><ellipse cx="11" cy="4" rx="21" ry="33" fill="#f07412" />
      <ellipse cx="0" cy="4" rx="15" ry="34" fill="url(#fx-pumpkin)" />
      <path d="M-4 -29C-5 -40 0 -44 9 -46L12 -39C7 -38 5 -35 5 -29Z" fill="#4c8a3a" />
      <path d={FACE} fill={part === "base" ? "#ffc63d" : "#ffe27a"} stroke="#6a2400" strokeWidth="1.6" strokeLinejoin="round" />
    </g>
  );
}

function Snowman() {
  return (
    <g>
      <ellipse cx="0" cy="43" rx="50" ry="7" fill="#dfe9f5" opacity="0.92" />
      <g stroke="#7a5230" strokeWidth="2.6" strokeLinecap="round" fill="none">
        <path d="M-17 4L-38 -10M-31 -5L-36 2" /><path d="M17 4L38 -10M31 -5L36 2" />
      </g>
      <circle cx="0" cy="19" r="24" fill="url(#fx-snow)" /><circle cx="0" cy="-16" r="16" fill="url(#fx-snow)" />
      <path d="M-14 -5Q0 2 14 -5L15 2Q0 9 -15 2Z" fill="url(#fx-blue)" /><path d="M8 0L15 18L7 19L3 3Z" fill="#3f8ee0" />
      <g fill="#20242b"><circle cx="-6" cy="-20" r="2.1" /><circle cx="6" cy="-20" r="2.1" /><circle cx="0" cy="12" r="2.2" /><circle cx="0" cy="22" r="2.2" /><circle cx="0" cy="32" r="2.2" /></g>
      <path d="M0 -16L15 -12L0 -11Z" fill="#ff8a2a" />
      <rect x="-17" y="-34" width="34" height="5" rx="2.5" fill="#20242b" /><rect x="-11" y="-49" width="22" height="17" rx="2" fill="#20242b" />
      <rect x="-11" y="-38" width="22" height="4" fill="#59b0ff" />
    </g>
  );
}

/** A firework: a burst of rays with a few stars round it. */
function Burst({ part }: { part?: Part }) {
  const hue = ["#ffd257", "#ff5e8a", "#5fd4ff"];
  const rays = (odd: boolean | null) => Array.from({ length: 12 }, (_, i) => i).filter(i => odd === null || (i % 2 === 1) === odd).map(i => (
    <g key={i} transform={`rotate(${i * 30})`} stroke={hue[i % 3]} fill={hue[i % 3]}>
      <path d={i % 2 ? "M0 -9L0 -24" : "M0 -12L0 -34"} /><circle cx="0" cy={i % 2 ? -29 : -40} r="2.2" stroke="none" />
    </g>
  ));
  if (part === "a" || part === "b") {
    return <g strokeLinecap="round" strokeWidth="2.6">{part === "a" && <circle r="44" fill="url(#fx-halo)" stroke="none" />}{rays(part === "b")}</g>;
  }
  return (
    <g>
      {!part && <circle r="44" fill="url(#fx-halo)" />}
      <g strokeLinecap="round" strokeWidth="2.6" opacity={part === "base" ? 0.45 : 1}>{rays(null)}</g>
      <polygon points={star(6)} fill="#fff" />
      <polygon points={star(5)} transform="translate(38 -34)" fill="#ffd257" /><polygon points={star(4)} transform="translate(-40 28)" fill="#5fd4ff" />
      <polygon points={star(3.4)} transform="translate(-34 -38)" fill="#ff5e8a" /><polygon points={star(3.4)} transform="translate(40 34)" fill="#fff" />
    </g>
  );
}

/** A cherry blossom, five petals round a yellow heart. */
function Blossom({ leaf }: { leaf?: boolean }) {
  return (
    <g>
      {leaf && <path d="M0 0C14 2 26 12 30 28C14 26 2 16 0 0Z" fill="#4fb56a" transform="rotate(20)" />}
      {[0, 72, 144, 216, 288].map(a => (
        <path key={a} transform={`rotate(${a})`} d="M0 -2C-12 -8 -11 -24 -2 -27Q0 -24 2 -27C11 -24 12 -8 0 -2Z" fill="url(#fx-petal)" />
      ))}
      <circle r="5" fill="#ffd34d" />
      {[36, 108, 180, 252, 324].map(a => <circle key={a} transform={`rotate(${a})`} cx="0" cy="-8.5" r="1.4" fill="#d9548a" />)}
    </g>
  );
}

function Sun({ part }: { part?: Part }) {
  if (part === "a") return <circle r="42" fill="url(#fx-halo)" />;
  return (
    <g>
      {!part && <circle r="42" fill="url(#fx-halo)" />}
      <g stroke="#ffb21a" strokeWidth="5" strokeLinecap="round">
        {[0, 45, 90, 135, 180, 225, 270, 315].map(a => <path key={a} transform={`rotate(${a})`} d={a % 90 ? "M0 -22L0 -29" : "M0 -22L0 -33"} />)}
      </g>
      <circle r="15" fill="url(#fx-gold)" />
    </g>
  );
}

const MAPLE = "M0 -50L8 -33L17 -37L13 -13L33 -25L32 -16L48 -12L39 -2L45 7L23 17L27 30L4 24L3 46L-3 46L-4 24L-27 30L-23 17L-45 7L-39 -2L-48 -12L-32 -16L-33 -25L-13 -13L-17 -37L-8 -33Z";

function Maple({ fill = "url(#fx-leaf)" }: { fill?: string }) {
  return (
    <g>
      <path d={MAPLE} fill={fill} strokeLinejoin="round" stroke={fill} strokeWidth="3" />
      <path d="M0 -36L0 44M0 14L22 -4M0 14L-22 -4M0 -6L10 -24M0 -6L-10 -24" fill="none" stroke="#5a1e08" strokeOpacity="0.45" strokeWidth="2" strokeLinecap="round" />
    </g>
  );
}

/** A sprig of holly: two spiked leaves and three berries. */
export function Holly() {
  const leafD = "M0 -17Q2.5 -11 7.5 -9.5Q3.5 -4.5 9 0Q3.5 4.5 7.5 9.5Q2.5 11 0 17Q-2.5 11 -7.5 9.5Q-3.5 4.5 -9 0Q-3.5 -4.5 -7.5 -9.5Q-2.5 -11 0 -17Z";
  return (
    <g>
      {[-58, 58].map(a => (
        <g key={a} transform={`rotate(${a}) translate(0 -19)`}>
          <path d={leafD} fill="url(#fx-pine)" /><path d="M0 -13L0 15" stroke="#0b4a27" strokeWidth="1.2" strokeLinecap="round" />
        </g>
      ))}
      <g transform="rotate(4) translate(0 -22) scale(0.82)">
        <path d={leafD} fill="#1f8f4f" /><path d="M0 -13L0 15" stroke="#0b4a27" strokeWidth="1.2" strokeLinecap="round" />
      </g>
      {[[-4.5, 1.5], [4.5, 1], [0, -5.5]].map(([x, y]) => (
        <g key={x} transform={`translate(${x} ${y})`}><circle r="4.6" fill="url(#fx-red)" /><circle cx="-1.4" cy="-1.5" r="1.2" fill="#fff" opacity="0.75" /></g>
      ))}
    </g>
  );
}

// ---------------------------------------------------------------- on the logo

const HATS: Partial<Record<Season, ReactNode>> = {
  // A Santa hat tipped over the droplet's point.
  christmas: (
    <g transform="translate(51 26) rotate(-15) scale(1.14)">
      <path d="M-21 1C-22 -23 -8 -39 11 -37C26 -35 36 -24 40 -8C33 -17 25 -18 19 -14C21 -8 21 -3 21 1Z" fill="url(#fx-red)" />
      <path d="M11 -37C26 -35 36 -24 40 -8C33 -17 25 -18 19 -14C19 -22 16 -30 11 -37Z" fill="#8f0f1d" opacity="0.6" />
      <rect x="-23" y="4" width="46" height="8" rx="4" fill="#000" opacity="0.3" />
      <rect x="-27" y="-7" width="54" height="14" rx="7" fill="url(#fx-fur)" />
      <circle cx="41" cy="-5" r="8.5" fill="url(#fx-fur)" />
    </g>
  ),
  // A striped party hat with a star on its tip.
  newyear: (
    <g transform="translate(50 27) rotate(-13)">
      <path d="M-19 0L0 -46L19 0Z" fill="url(#fx-gold)" />
      <path d="M-13.2 -14L-9.5 -23L15.4 -8.6L17.8 -3ZM-5.6 -32.5L-2 -41.2L7.6 -27.6L11.4 -18.4Z" fill="#ff4f86" />
      <rect x="-23" y="3" width="46" height="7" rx="3.5" fill="#000" opacity="0.28" />
      <ellipse cx="0" cy="0" rx="21" ry="5.5" fill="#fff3c2" />
      <polygon points={star(10)} transform="translate(0 -48)" fill="#fff" />
    </g>
  ),
  // A knitted bobble hat.
  winter: (
    <g transform="translate(50 27) rotate(-10)">
      <circle cx="0" cy="-30" r="8.5" fill="url(#fx-fur)" />
      <path d="M-21 0C-21 -30 21 -30 21 0Z" fill="url(#fx-blue)" />
      <path d="M-17 -12L-11 -18L-5.5 -12L0 -18L5.5 -12L11 -18L17 -12" fill="none" stroke="#e9f5ff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      <rect x="-23" y="3" width="46" height="7" rx="3.5" fill="#000" opacity="0.28" />
      <rect x="-25" y="-6" width="50" height="12" rx="6" fill="url(#fx-fur)" />
    </g>
  ),
  spring: <g transform="translate(80 20) scale(0.92) rotate(14)"><Blossom leaf /></g>,
  summer: <g transform="translate(82 14) scale(0.8)"><Sun /></g>,
  autumn: <g transform="translate(80 20) scale(0.6) rotate(28)"><Maple /></g>,
  halloween: <g transform="translate(79 77) scale(0.58)"><Pumpkin /></g>,
};

/** What the season puts on the brand's droplet. Sits over the 100 × 100 logo, in its coordinates. */
export function LogoAccessory({ season }: { season: Look }) {
  const hat = season === "off" ? null : HATS[season];
  if (!hat) return null;
  return <svg className="fx-logo-acc" viewBox="-30 -45 160 160" aria-hidden="true" focusable="false">{hat}</svg>;
}

// ---------------------------------------------------------------- illustrations and marks

/** The picture of each season, and the lit layers it has on top (see Part). */
const ART: Partial<Record<Season, { draw: (part: Part) => ReactNode; glow?: ("a" | "b")[] }>> = {
  christmas: { draw: part => <Tree part={part} />, glow: ["a", "b"] },
  halloween: {
    draw: part => <g transform="translate(0 4) scale(1.1)">{part === "base" && <ellipse cx="0" cy="36" rx="44" ry="6" fill="#ff8a1f" opacity="0.16" />}<Pumpkin part={part} /></g>,
    glow: ["a"],
  },
  winter: { draw: () => <Snowman /> },
  newyear: { draw: part => <Burst part={part} />, glow: ["a", "b"] },
  spring: {
    draw: () => (
      <g>
        <path d="M-50 44C-30 30 -8 22 10 -2C18 -14 30 -26 46 -34" fill="none" stroke="#7a4a35" strokeWidth="4" strokeLinecap="round" />
        <path d="M-14 22C-2 22 8 26 16 36" fill="none" stroke="#7a4a35" strokeWidth="3" strokeLinecap="round" />
        <g transform="translate(8 -2) scale(0.85)"><Blossom leaf /></g><g transform="translate(-26 30) scale(0.6) rotate(40)"><Blossom /></g>
        <g transform="translate(40 -32) scale(0.55) rotate(-20)"><Blossom /></g><g transform="translate(18 36) scale(0.45) rotate(10)"><Blossom leaf /></g>
      </g>
    ),
  },
  summer: { draw: part => <g transform="scale(1.25)"><Sun part={part} /></g>, glow: ["a"] },
  autumn: {
    draw: () => (
      <g>
        <g transform="translate(18 10) scale(0.62) rotate(24)"><Maple fill="url(#fx-leaf2)" /></g>
        <g transform="translate(-14 -4) scale(0.8) rotate(-18)"><Maple /></g>
      </g>
    ),
  },
};

/** The season's picture for an empty pane, or null when it has none. */
export function seasonArt(season: Look): ReactNode {
  const art = season === "off" ? null : ART[season];
  if (!art) return null;
  const layer = (part: Part, className?: string) => (
    <svg key={part ?? "all"} className={className} viewBox="-60 -58 120 112" focusable="false">{art.draw(part)}</svg>
  );
  return (
    <span className="fx-art" aria-hidden="true">
      {layer(art.glow ? "base" : undefined)}
      {art.glow?.map(part => layer(part, `fx-art-glow fx-art-glow-${part}`))}
    </span>
  );
}

const MARKS: Partial<Record<Season, { text: GreetingKey; mark: ReactNode }>> = {
  christmas: { text: "season.christmas", mark: <g transform="translate(0 16) scale(1.5)"><Holly /></g> },
  newyear: { text: "season.newyear", mark: <g transform="scale(0.95)"><Burst /></g> },
  halloween: { text: "season.halloween", mark: <g transform="scale(0.95)"><Pumpkin /></g> },
};

/** The season's greeting ("Merry Christmas") and its small mark, when it has one. */
/** The greeting's message key in @/i18n (common.ts): "... from {from}". */
export type GreetingKey = "season.christmas" | "season.newyear" | "season.halloween";

export function seasonGreeting(season: Look): { text: GreetingKey; mark: ReactNode } | null {
  const g = season === "off" ? null : MARKS[season];
  return g ? { text: g.text, mark: <svg className="fx-mark" viewBox="-50 -50 100 100" aria-hidden="true" focusable="false">{g.mark}</svg> } : null;
}

// ---------------------------------------------------------------- pieces used by the panel decorations

/** One small thing resting on an edge: a leaf, a petal or a piece of confetti, about 12 units across. */
export function Rest({ season, kind }: { season: Season; kind: number }) {
  if (season === "autumn") return <g transform="scale(0.2)"><Maple fill={kind % 3 ? "url(#fx-leaf)" : "url(#fx-leaf2)"} /></g>;
  if (season === "spring") return <path d="M0 6C-7 2 -6 -6 -1 -6Q0 -4 1 -6C6 -6 7 2 0 6Z" fill="url(#fx-petal)" />;
  const c = ["#ffd257", "#ff5e8a", "#5fd4ff", "#ffffff", "#a98bff", "#6ee7a8"][kind % 6];
  return kind % 4 === 0 ? <circle r="2.6" fill={c} /> : <rect x="-2.2" y="-4" width="4.4" height="8" rx="0.8" fill={c} />;
}

/** A snowy pine for the hills at the bottom of the page. */
export function Pine() {
  return (
    <svg viewBox="-30 -62 60 70" aria-hidden="true" focusable="false">
      <rect x="-3" y="0" width="6" height="8" fill="#3a2516" />
      <path d="M0 -30L26 2Q0 9 -26 2Z" fill="#103826" /><path d="M0 -46L19 -16Q0 -10 -19 -16Z" fill="#12402b" /><path d="M0 -60L13 -34Q0 -29 -13 -34Z" fill="#154a31" />
      <g fill="#e6eef8" opacity="0.92">
        <path d="M0 -60L7 -46Q2 -49 -2 -45Q-5 -48 -6.5 -47Z" /><path d="M0 -46L11 -29Q5 -32 0 -28Q-5 -32 -10 -30Z" opacity="0.85" /><path d="M0 -30L15 -11Q8 -15 1 -10Q-7 -15 -14 -12Z" opacity="0.75" />
      </g>
    </svg>
  );
}

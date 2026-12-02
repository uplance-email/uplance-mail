import { useMemo, type CSSProperties, type ReactNode } from "react";
import "./lite.css";

// The homepage's stage without WebGL (Tor Browser, weak devices, ?lite=1):
// the same story as the 3D scene (scene.ts), drawn as hairline SVG and moved
// by CSS keyframes only. Mail arrives from the left, is sealed at the ring,
// passes the RAM-only server, sinks into the encrypted storage, and now and
// then a sealed block leaves for the laptop, whose screen unlocks.
//
// Cheap to run: the drawings are painted once; what moves (pulses, sealed
// blocks, the glyph ring, RAM, the lock rings, the screen) are small
// elements animating transform and opacity, which the compositor handles.
// No JS loop, no canvas, nothing read back. Two compositions: a row for wide
// boxes and a two-row "snake" for tall ones; lite.css shows one of them.
// Every position is in the composition's own units; --u (set on the box)
// is the size of one unit, so the motion scales with the drawing.

type P = readonly [number, number];
/** A quadratic Bézier: start, control, end. */
type Q = readonly [P, P, P];
export type Station = "arrive" | "seal" | "server" | "vault" | "browser";

interface Layout {
  kind: "row" | "snake";
  w: number;
  h: number;
  seal: P;
  server: P;
  vault: P;
  laptop: P;
  /** Where mail comes in from, and the point on the ring where it goes in. */
  origins: P[];
  sealIn: P;
  /** Sealed block: ring → server, server → storage, storage → laptop. */
  a: Q;
  b: Q;
  c: Q;
  labels: Record<Station, P>;
}

const LAYOUTS: Layout[] = [
  {
    kind: "row", w: 1000, h: 300,
    seal: [262, 140], server: [490, 140], vault: [714, 146], laptop: [902, 140],
    origins: [[26, 64], [12, 140], [46, 214], [112, 30], [126, 246]],
    sealIn: [218, 140],
    a: [[284, 140], [380, 84], [460, 142]],
    b: [[514, 132], [616, 56], [714, 104]],
    c: [[714, 96], [812, 18], [900, 126]],
    labels: { arrive: [66, 258], seal: [262, 258], server: [490, 258], vault: [714, 258], browser: [902, 258] },
  },
  {
    kind: "snake", w: 600, h: 560,
    seal: [272, 150], server: [478, 150], vault: [480, 412], laptop: [190, 412],
    origins: [[26, 70], [12, 148], [42, 226], [104, 36], [120, 256]],
    sealIn: [228, 150],
    a: [[294, 150], [384, 98], [450, 152]],
    b: [[490, 206], [572, 300], [484, 370]],
    c: [[466, 366], [330, 270], [200, 398]],
    labels: { arrive: [66, 270], seal: [272, 270], server: [478, 270], vault: [480, 526], browser: [190, 526] },
  },
];

/** One message's way through, in seconds within the 6 s cycle (lite.css: --cycle). */
const CYCLE = 6;
/** Every element's clock is shifted so the first frame (and the reduced-motion still) shows the flow under way. */
const T0 = 1;
const CHAINS = 5;
const GAP = CYCLE / CHAINS; // 1.2 s between messages
const TRAVEL = 1.8; // seconds a token travels (30 % of the cycle, ls-go in lite.css)
const delay = (at: number, period = CYCLE) => `${(at - T0 - period * Math.ceil((T0 + 2 * CYCLE) / period)).toFixed(2)}s`;

const pct = (v: number, of: number) => `${((v / of) * 100).toFixed(3)}%`;
const bez = ([a, b, c]: Q, t: number): P => {
  const u = 1 - t;
  return [u * u * a[0] + 2 * u * t * b[0] + t * t * c[0], u * u * a[1] + 2 * u * t * b[1] + t * t * c[1]];
};
const qd = (q: Q) => `M${q[0][0]} ${q[0][1]}Q${q[1][0]} ${q[1][1]} ${q[2][0]} ${q[2][1]}`;
const smoother = (t: number) => t * t * t * (t * (t * 6 - 15) + 10);

/**
 * The inline style of a token that travels along q: placed at its start,
 * with eight waypoints (--x1..--y8, offsets in units) at equal times. The
 * waypoints are spaced by arc length, eased, so the speed is even along
 * the curve and gentle at both ends.
 */
function travel(L: Layout, q: Q, at: number, eased = true): CSSProperties {
  const steps = 64, pts: P[] = [], acc = [0];
  for (let i = 0; i <= steps; i++) {
    pts.push(bez(q, i / steps));
    if (i) acc.push(acc[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]));
  }
  const total = acc[steps];
  const style: Record<string, string> = { left: pct(q[0][0], L.w), top: pct(q[0][1], L.h), animationDelay: delay(at) };
  let j = 1;
  for (let k = 1; k <= 8; k++) {
    const s = (eased ? smoother(k / 8) : k / 8) * total;
    while (j < steps && acc[j] < s) j++;
    const f = acc[j] === acc[j - 1] ? 0 : (s - acc[j - 1]) / (acc[j] - acc[j - 1]);
    const x = pts[j - 1][0] + (pts[j][0] - pts[j - 1][0]) * f, y = pts[j - 1][1] + (pts[j][1] - pts[j - 1][1]) * f;
    style[`--x${k}`] = (x - q[0][0]).toFixed(1);
    style[`--y${k}`] = (y - q[0][1]).toFixed(1);
  }
  return style as CSSProperties;
}

/** Absolute placement of an overlay element centred on p, w × h units. */
function at(L: Layout, p: P, w?: number, h = w): CSSProperties {
  const s: Record<string, string> = { left: pct(p[0], L.w), top: pct(p[1], L.h) };
  if (w != null) { s["--w"] = String(w); s["--h"] = String(h); }
  return s as CSSProperties;
}

const HEX = "0123456789abcdef";
/** Hex text for the sealed screen and the glyph ring; seeded, so it is the same on every render. */
function hexes(seed: number, n: number, len: number): string[] {
  let a = seed >>> 0;
  const next = () => { // mulberry32
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return Array.from({ length: n }, () => Array.from({ length: len }, () => HEX[Math.floor(next() * 16)]).join(""));
}

/** The arc between two stations, a hairline. */
function Wire({ q }: { q: Q }) {
  return <path className="ls-wire" d={qd(q)} />;
}

function Layer({ L, children }: { L: Layout; children: ReactNode }) {
  return <svg className="ls-layer" viewBox={`0 0 ${L.w} ${L.h}`} aria-hidden="true" focusable="false">{children}</svg>;
}

/** A soft pool of light on the floor under a station. */
function Floor({ L, p, rx }: { L: Layout; p: P; rx: number }) {
  return <ellipse cx={p[0]} cy={p[1]} rx={rx} ry={rx * 0.14} fill={`url(#ls-floor-${L.kind})`} />;
}

function Arrive({ L }: { L: Layout }) {
  const [sx, sy] = L.sealIn;
  const curves = L.origins.map(([ox, oy]): Q => [[ox, oy], [(ox + sx) / 2 - 8, Math.min(oy, sy) - 26 + (oy - sy) * 0.25], [sx, sy]]);
  return (
    <>
      <Layer L={L}>
        {curves.map((q, i) => <path key={i} className="ls-wire ls-wire-in" d={qd(q)} />)}
        {L.origins.map(([x, y], i) => <circle key={i} cx={x} cy={y} r="2.2" className="ls-node" />)}
      </Layer>
      {L.origins.map((p, i) => <i key={i} className="ls-glow ls-origin" style={{ ...at(L, p), animationDelay: `${(-i * 0.7).toFixed(1)}s` }} />)}
      {/* One message every 1.2 s, each from another origin. */}
      {Array.from({ length: CHAINS }, (_, i) => (
        <i key={i} className="ls-tok ls-pulse" style={travel(L, curves[(i * 2 + 1) % curves.length], i * GAP, false)} />
      ))}
    </>
  );
}

function Seal({ L }: { L: Layout }) {
  const [cx, cy] = L.seal;
  const glyphs = useMemo(() => hexes(L.w + 7, 16, 2), [L.w]);
  return (
    <>
      <Layer L={L}>
        <Floor L={L} p={[cx, cy + 92]} rx={74} />
        <circle cx={cx} cy={cy} r="60" className="ls-ring-outer" />
        <circle cx={cx} cy={cy} r="40" className="ls-ring-inner" />
        <circle cx={cx} cy={cy} r="46" className="ls-ring" />
        {/* Your public key, in the ring. */}
        <g className="ls-key" transform={`translate(${cx} ${cy})`}>
          <circle cx="-8" cy="0" r="5.5" />
          <path d="M-2.5 0H13M8.5 0v4.5M12.5 0v3.5" />
        </g>
        <Wire q={L.a} />
      </Layer>
      <svg className="ls-glyphs" viewBox="-88 -88 176 176" style={at(L, L.seal, 176)} aria-hidden="true" focusable="false">
        {glyphs.map((g, i) => (
          <text key={i} transform={`rotate(${(i * 360) / glyphs.length}) translate(0 -73)`}>{g}</text>
        ))}
      </svg>
      <i className="ls-membrane" style={at(L, L.seal, 80)} />
      <i className="ls-flash" style={{ ...at(L, L.seal, 92), animationDelay: delay(TRAVEL, GAP) }} />
      {Array.from({ length: CHAINS }, (_, i) => (
        <i key={i} className="ls-tok ls-block" style={travel(L, L.a, i * GAP + TRAVEL)}><b /></i>
      ))}
    </>
  );
}

function Server({ L }: { L: Layout }) {
  const [cx, cy] = L.server;
  const x = cx - 48, y = cy - 52, w = 88, h = 112, dx = 18, dy = -14;
  return (
    <>
      <i className="ls-core" style={{ ...at(L, [cx + 6, cy + 4], 190), animationDelay: delay(2 * TRAVEL, GAP) }} />
      <Layer L={L}>
        <Floor L={L} p={[cx + 9, cy + 92]} rx={78} />
        <path className="ls-box-side" d={`M${x + w} ${y}l${dx} ${dy}v${h}l${-dx} ${-dy}z`} />
        <path className="ls-box-top" d={`M${x} ${y}l${dx} ${dy}h${w}l${-dx} ${-dy}z`} />
        <rect className="ls-box" x={x} y={y} width={w} height={h} fill={`url(#ls-front-${L.kind})`} />
        {[0, 1, 2].map(i => <rect key={i} className="ls-bay" x={x + 10} y={y + 11 + i * 12} width={w - 32} height="6" rx="1" />)}
        <rect className="ls-window" x={x + 8} y={y + 52} width={w - 16} height="50" rx="2" />
        <Wire q={L.b} />
      </Layer>
      {Array.from({ length: 6 }, (_, i) => (
        <i key={i} className="ls-ram" style={{ ...at(L, [x + 16 + i * 11.2, y + 77], 5, 40), animationDelay: `${(-i * 0.32).toFixed(2)}s` }} />
      ))}
      <i className="ls-led" style={at(L, [x + w - 12, y + 14], 5)} />
      {Array.from({ length: CHAINS }, (_, i) => (
        <i key={i} className="ls-tok ls-block" style={travel(L, L.b, i * GAP + 2 * TRAVEL + 0.3)}><b /></i>
      ))}
    </>
  );
}

function Vault({ L, fill }: { L: Layout; fill: number }) {
  const [cx, cy] = L.vault;
  const rx = 58, ry = 13, t = 7, gap = 18, n = 5;
  const tops = Array.from({ length: n }, (_, i) => cy + 36 - i * gap);
  const bottom = tops[0] + t, top = tops[n - 1];
  const fy = bottom - Math.max(0.04, Math.min(1, fill)) * (bottom - top);
  return (
    <>
      <Layer L={L}>
        <Floor L={L} p={[cx, cy + 86]} rx={80} />
        {tops.map(ty => (
          <g key={ty}>
            <path className="ls-platter-side" d={`M${cx - rx} ${ty}v${t}a${rx} ${ry} 0 0 0 ${2 * rx} 0v${-t}`} />
            <ellipse className="ls-platter" cx={cx} cy={ty} rx={rx} ry={ry} />
          </g>
        ))}
        {/* How full the storage is (the live numbers), seen through the glass. */}
        <path className="ls-fill" d={`M${cx - 44} ${fy}V${bottom}a44 ${ry * 0.76} 0 0 0 88 0V${fy}`} />
        <ellipse className="ls-fill-top" cx={cx} cy={fy} rx="44" ry={ry * 0.76} />
      </Layer>
      <i className="ls-intake" style={{ ...at(L, [cx, top], 120, 28), animationDelay: delay(3 * TRAVEL + 0.3, GAP) }} />
      {[top - 11, bottom + 11].map((y, i) => (
        <span key={y} className={`ls-lock${i ? " ls-lock-b" : ""}`} style={at(L, [cx, y], 148)}><b /><b /><b /><b /></span>
      ))}
    </>
  );
}

function Laptop({ L }: { L: Layout }) {
  const [cx, cy] = L.laptop;
  const rows = useMemo(() => hexes(L.w + 3, 6, 16), [L.w]);
  const sx = cx - 62, sy = cy - 47, sw = 124, sh = 74;
  return (
    <>
      <Layer L={L}>
        <Floor L={L} p={[cx, cy + 92]} rx={96} />
        <path className="ls-lid" d={`M${cx - 72} ${cy + 34}L${cx - 68} ${cy - 54}H${cx + 68}L${cx + 72} ${cy + 34}z`} />
        <g className="ls-hex">
          {rows.map((r, i) => <text key={i} x={sx + 5} y={sy + 12 + i * 12}>{r.replace(/(.{4})/g, "$1 ").trim()}</text>)}
        </g>
        <rect className="ls-badge" x={cx - 21} y={cy - 28} width="42" height="36" rx="6" />
        <g className="ls-padlock" transform={`translate(${cx} ${cy - 10})`}>
          <path d="M-5.5 -2v-4.5a5.5 5.5 0 0 1 11 0V-2" />
          <rect x="-8.5" y="-2" width="17" height="13" rx="1.5" />
          <path className="ls-keyhole" d="M0 2.5v3.5" />
        </g>
        <path className="ls-deck" d={`M${cx - 72} ${cy + 34}H${cx + 72}L${cx + 86} ${cy + 46}H${cx - 86}z`} />
        <rect className="ls-lip" x={cx - 86} y={cy + 46} width="172" height="4" rx="2" />
        <Wire q={L.c} />
      </Layer>
      {/* The screen, unlocked: a mail, read in this browser. */}
      <svg className="ls-open" viewBox={`0 0 ${sw} ${sh}`} preserveAspectRatio="none" aria-hidden="true" focusable="false"
        style={{ left: pct(sx, L.w), top: pct(sy, L.h), width: pct(sw, L.w), height: pct(sh, L.h), animationDelay: delay(0.1 + TRAVEL) }}>
        <rect width={sw} height={sh} fill="#060606" />
        <rect width="30" height={sh} fill="#0f0f0f" />
        {[0, 1, 2, 3, 4].map(i => <rect key={i} x="6" y={8 + i * 8} width={18 - (i % 3) * 4} height="2.6" rx="1" fill="#ffffff" opacity={i ? 0.16 : 0.5} />)}
        <circle cx="42" cy="12" r="5" fill="#ededed" />
        <rect x="51" y="8.5" width="40" height="3.6" rx="1" fill="#ededed" />
        <rect x="51" y="14.5" width="26" height="2.4" rx="1" fill="#ffffff" opacity="0.45" />
        {[84, 76, 88, 60, 0, 80, 52].map((lw, i) => lw ? <rect key={i} x="37" y={27 + i * 6} width={lw * 0.88} height="2.2" rx="1" fill="#ffffff" opacity="0.3" /> : null)}
        <path d="M108 64h9" stroke="#46e0a0" strokeWidth="1.4" strokeLinecap="round" />
      </svg>
      <i className="ls-tok ls-block ls-block-c" style={travel(L, L.c, 0.1)}><b /></i>
    </>
  );
}

function Composition({ L, fill, names }: { L: Layout; fill: number; names: Record<Station, string> }) {
  return (
    <div className={`ls ls-${L.kind}`} style={{ "--u": `calc(100cqw / ${L.w})`, "--r": `${L.w} / ${L.h}` } as CSSProperties}>
      <svg className="ls-defs" aria-hidden="true" focusable="false">
        <defs>
          <radialGradient id={`ls-floor-${L.kind}`}>
            <stop offset="0" stopColor="#fff" stopOpacity="0.09" />
            <stop offset="1" stopColor="#fff" stopOpacity="0" />
          </radialGradient>
          <linearGradient id={`ls-front-${L.kind}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#101010" />
            <stop offset="1" stopColor="#040404" />
          </linearGradient>
        </defs>
      </svg>
      <div className="ls-st" data-st="arrive"><Arrive L={L} /></div>
      <div className="ls-st" data-st="seal"><Seal L={L} /></div>
      <div className="ls-st" data-st="server"><Server L={L} /></div>
      <div className="ls-st" data-st="vault"><Vault L={L} fill={fill} /></div>
      <div className="ls-st" data-st="browser"><Laptop L={L} /></div>
      {(Object.keys(L.labels) as Station[]).map(k => (
        <span key={k} className="ls-label" data-st={k} style={at(L, L.labels[k])}>{names[k]}</span>
      ))}
    </div>
  );
}

/**
 * The lite stage: both compositions (lite.css shows the one that fits),
 * one accessible description for the whole picture. The parent sets
 * data-step (0 overview, 1..4 a step) and data-paused on .home-stage.
 */
export function LiteStage({ label, names, fill }: { label: string; names: Record<Station, string>; fill: number | null }) {
  const f = fill ?? 0.12;
  return (
    <div className="ls-area" role="img" aria-label={label}>
      {LAYOUTS.map(L => <Composition key={L.kind} L={L} fill={f} names={names} />)}
    </div>
  );
}

// The homepage's 3D scene: the real path of a message, left to right.
//
//   arrive (-12) → seal ring (-6) → RAM-only server (0) → LUKS2 vault (5) → your browser (11)
//
// White pulses come in from the internet along curves, turn into sealed
// blocks at the ring, pass the server and sink into the vault; now and then
// a block leaves the vault for the laptop, whose screen unlocks into a mail.
// The page drives the camera with setProgress (0 = overview, 1..4 = the four
// steps) and the vault's fill with setFill (the live storage numbers).
//
// Loaded only by the homepage (dynamic import), so three.js is its own chunk.
// Everything is generated (no image files: CSP img-src 'self' data: blob:).

import {
  AdditiveBlending, AmbientLight, BoxGeometry, BufferAttribute, BufferGeometry, CanvasTexture, CircleGeometry,
  CylinderGeometry, DirectionalLight, DoubleSide, EdgesGeometry, FogExp2, GridHelper, Group, Line, LineBasicMaterial,
  LineSegments, Material, MathUtils, Mesh, MeshBasicMaterial, MeshStandardMaterial, Object3D, PerspectiveCamera,
  PlaneGeometry, PointLight, Points, PointsMaterial, QuadraticBezierCurve3, Scene, SRGBColorSpace, Sprite,
  SpriteMaterial, Texture, TorusGeometry, Vector3, WebGLRenderer, type Curve,
} from "three";

export type SceneOptions = {
  canvas: HTMLCanvasElement;
  /** One element per station label, in LABELS order; positioned by the scene. */
  labels: (HTMLElement | null)[];
  mobile: boolean;
  reduced: boolean;
};

export type HomeScene = {
  /** 0 = overview, 1 arrive, 2 seal, 3 store, 4 unlock; fractions in between. */
  setProgress(p: number): void;
  /** The vault's fill level, 0..1. */
  setFill(f: number): void;
  /** Run the render loop (tab visible and canvas on screen) or pause it. */
  setActive(on: boolean): void;
  resize(): void;
  dispose(): void;
};

const SEAL = new Vector3(-6, 0, 0);
const SERVER = new Vector3(0, 0, 0);
const VAULT = new Vector3(5.2, -0.35, 0);
const LAPTOP = new Vector3(11, -0.6, 0);

/** Label anchors: arrive, seal, server, vault, browser; and the step each belongs to. */
export const LABELS = [
  { at: new Vector3(-11.5, 2.4, 0), step: 1, below: false },
  { at: new Vector3(-6, 2.1, 0), step: 2, below: false },
  { at: new Vector3(0, 2.05, 0), step: 3, below: false },
  { at: new Vector3(5.2, -1.95, 0), step: 3, below: true },
  { at: new Vector3(11, 1.75, 0), step: 4, below: false },
] as const;

/** Camera position and target per step (0 = overview), and the half width (world units) that must fit on a narrow screen. */
const POSES: [Vector3, Vector3, number][] = [
  [new Vector3(0, 4.2, 23), new Vector3(0, 0, 0), 7.5],
  [new Vector3(-12, 3.2, 12), new Vector3(-10, 0.8, 0), 4.2],
  [new Vector3(-9.8, 1.7, 5.4), new Vector3(-6, 0.1, 0), 2.5],
  [new Vector3(2.6, 2.6, 10), new Vector3(2.6, -0.1, 0), 4.4],
  [new Vector3(10.6, 1.6, 6.8), new Vector3(11, 0.1, 0), 2.1],
];

const HEX = "0123456789abcdef";
const hex = (n: number) => Array.from({ length: n }, () => HEX[(Math.random() * 16) | 0]).join("");

function glowTexture(): Texture {
  const c = document.createElement("canvas");
  c.width = c.height = 64;
  const g = c.getContext("2d")!;
  const grad = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  grad.addColorStop(0, "rgba(255,255,255,1)");
  grad.addColorStop(0.18, "rgba(255,255,255,0.85)");
  grad.addColorStop(0.45, "rgba(255,255,255,0.18)");
  grad.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = grad;
  g.fillRect(0, 0, 64, 64);
  const t = new CanvasTexture(c);
  t.colorSpace = SRGBColorSpace;
  return t;
}

function glyphTexture(text: string): Texture {
  const c = document.createElement("canvas");
  c.width = 128; c.height = 64;
  const g = c.getContext("2d")!;
  g.font = '500 34px "JetBrains Mono", ui-monospace, monospace';
  g.textAlign = "center"; g.textBaseline = "middle";
  g.fillStyle = "#ffffff";
  g.fillText(text, 64, 34);
  const t = new CanvasTexture(c);
  t.colorSpace = SRGBColorSpace;
  return t;
}

/** The laptop screen: sealed (hex rows and a lock) or opened (a readable mail). */
function screenTexture(open: boolean): Texture {
  const c = document.createElement("canvas");
  c.width = 640; c.height = 400;
  const g = c.getContext("2d")!;
  g.fillStyle = "#050505";
  g.fillRect(0, 0, 640, 400);
  g.strokeStyle = "#262626"; g.lineWidth = 2;
  g.strokeRect(1, 1, 638, 398);
  if (!open) {
    g.font = '400 20px "JetBrains Mono", ui-monospace, monospace';
    g.fillStyle = "rgba(255,255,255,0.22)";
    for (let y = 0; y < 11; y++) g.fillText(`${hex(8)} ${hex(8)} ${hex(8)} ${hex(8)}`, 40, 48 + y * 32);
    // A lock in the middle.
    g.fillStyle = "#050505"; g.fillRect(250, 130, 140, 140);
    g.strokeStyle = "#ededed"; g.lineWidth = 6;
    g.beginPath(); g.arc(320, 182, 26, Math.PI, 0); g.stroke();
    g.fillStyle = "#ededed"; g.fillRect(282, 182, 76, 60);
    g.fillStyle = "#050505"; g.fillRect(316, 202, 8, 22);
  } else {
    // A mail client: a sidebar, then from, subject and lines of text.
    g.fillStyle = "#0e0e0e"; g.fillRect(0, 0, 150, 400);
    g.fillStyle = "rgba(255,255,255,0.16)";
    for (let i = 0; i < 6; i++) g.fillRect(22, 40 + i * 34, 90 - (i % 3) * 16, 10);
    g.fillStyle = "#ededed"; g.beginPath(); g.arc(196, 56, 18, 0, Math.PI * 2); g.fill();
    g.font = '600 22px Inter, ui-sans-serif, system-ui, sans-serif';
    g.fillText("Hello again", 228, 52);
    g.font = '400 16px Inter, ui-sans-serif, system-ui, sans-serif';
    g.fillStyle = "rgba(255,255,255,0.5)"; g.fillText("decrypted in this browser", 228, 76);
    g.fillStyle = "rgba(255,255,255,0.35)";
    const widths = [380, 410, 340, 400, 250, 0, 390, 300];
    widths.forEach((w, i) => { if (w) g.fillRect(180, 124 + i * 28, w, 10); });
  }
  const t = new CanvasTexture(c);
  t.colorSpace = SRGBColorSpace;
  t.anisotropy = 4;
  return t;
}

type Block = { obj: Group; curve: Curve<Vector3> | null; t: number; dur: number; next: (() => void) | null };

export function createScene(o: SceneOptions): HomeScene {
  const { canvas, mobile, reduced } = o;
  const renderer = new WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: "high-performance" });
  renderer.setClearColor(0x000000, 0);
  renderer.outputColorSpace = SRGBColorSpace;

  const scene = new Scene();
  const fog = new FogExp2(0x000000, 0.022);
  scene.fog = fog;
  const camera = new PerspectiveCamera(42, 1, 0.1, 200);

  scene.add(new AmbientLight(0xffffff, 0.35));
  const key = new DirectionalLight(0xffffff, 1.4);
  key.position.set(-4, 8, 10);
  scene.add(key);
  const core = new PointLight(0xffffff, 6, 6, 2);
  core.position.copy(SERVER);
  scene.add(core);

  const glow = glowTexture();
  const edge = (opacity: number) => new LineBasicMaterial({ color: 0xffffff, transparent: true, opacity });
  const glass = () => new MeshStandardMaterial({ color: 0x060606, metalness: 0.7, roughness: 0.22, transparent: true, opacity: 0.62 });
  const withEdges = (geo: BufferGeometry, mat: Material, edgeOpacity: number, threshold = 1) => {
    const g = new Group();
    g.add(new Mesh(geo, mat));
    g.add(new LineSegments(new EdgesGeometry(geo, threshold), edge(edgeOpacity)));
    return g;
  };

  // ── Floor grid and stars ────────────────────────────────────────────────
  const grid = new GridHelper(120, 120, 0x2a2a2a, 0x161616);
  grid.position.y = -2.6;
  (grid.material as Material).transparent = true;
  (grid.material as Material).opacity = 0.55;
  scene.add(grid);

  const starCount = mobile ? 450 : 1100;
  const starPos = new Float32Array(starCount * 3);
  for (let i = 0; i < starCount; i++) {
    const r = 45 + Math.random() * 40, th = Math.random() * Math.PI * 2, ph = Math.acos(Math.random() * 1.6 - 0.6);
    starPos.set([r * Math.sin(ph) * Math.cos(th), r * Math.cos(ph), r * Math.sin(ph) * Math.sin(th) - 10], i * 3);
  }
  const starGeo = new BufferGeometry();
  starGeo.setAttribute("position", new BufferAttribute(starPos, 3));
  const stars = new Points(starGeo, new PointsMaterial({ color: 0xffffff, size: 1.3, sizeAttenuation: false, transparent: true, opacity: 0.45, fog: false }));
  scene.add(stars);

  // ── 1. Arrive: origins out in the dark, curves into the ring ───────────
  const curves: QuadraticBezierCurve3[] = [];
  const origins = mobile ? 5 : 7;
  for (let i = 0; i < origins; i++) {
    const from = new Vector3(-17 + Math.random() * 5, -1.5 + Math.random() * 5.5, -5 + Math.random() * 8);
    const mid = new Vector3((from.x + SEAL.x) / 2 - 1, from.y + 1.5 + Math.random(), from.z * 0.4);
    const to = SEAL.clone().add(new Vector3(-0.05, (Math.random() - 0.5) * 0.6, (Math.random() - 0.5) * 0.6));
    const c = new QuadraticBezierCurve3(from, mid, to);
    curves.push(c);
    const line = new Line(new BufferGeometry().setFromPoints(c.getPoints(48)), edge(0.1));
    scene.add(line);
    const node = new Sprite(new SpriteMaterial({ map: glow, color: 0xffffff, transparent: true, opacity: 0.5, blending: AdditiveBlending, depthWrite: false }));
    node.position.copy(from);
    node.scale.setScalar(0.35);
    scene.add(node);
  }
  const pulseCount = mobile ? 10 : 20;
  const pulses = Array.from({ length: pulseCount }, (_, i) => ({ c: i % origins, t: Math.random(), speed: 0.16 + Math.random() * 0.12 }));
  const pulsePos = new Float32Array(pulseCount * 3);
  const pulseGeo = new BufferGeometry();
  pulseGeo.setAttribute("position", new BufferAttribute(pulsePos, 3));
  const pulsePts = new Points(pulseGeo, new PointsMaterial({ map: glow, color: 0xffffff, size: 0.42, transparent: true, opacity: 0.95, blending: AdditiveBlending, depthWrite: false }));
  scene.add(pulsePts);

  // ── 2. The seal ring, glyphs around it ──────────────────────────────────
  const seal = new Group();
  seal.position.copy(SEAL);
  seal.rotation.y = Math.PI / 2;
  const ringMat = new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.85 });
  seal.add(new Mesh(new TorusGeometry(1.35, 0.018, 8, 120), ringMat));
  seal.add(new Mesh(new TorusGeometry(1.62, 0.006, 6, 120), new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.3 })));
  const membrane = new Mesh(new CircleGeometry(1.33, 64), new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.035, side: DoubleSide, depthWrite: false }));
  seal.add(membrane);
  const glyphs = new Group();
  const glyphCount = mobile ? 10 : 16;
  for (let i = 0; i < glyphCount; i++) {
    const a = (i / glyphCount) * Math.PI * 2;
    const s = new Sprite(new SpriteMaterial({ map: glyphTexture(hex(2)), transparent: true, opacity: 0.26, depthWrite: false }));
    s.position.set(Math.cos(a) * 2.0, Math.sin(a) * 2.0, 0);
    s.scale.set(0.34, 0.17, 1);
    glyphs.add(s);
  }
  seal.add(glyphs);
  scene.add(seal);

  // ── 3. The server: black glass, RAM modules glowing inside ──────────────
  const server = withEdges(new BoxGeometry(2.6, 3.1, 1.9), glass(), 0.5);
  server.position.copy(SERVER);
  const ram: MeshBasicMaterial[] = [];
  for (let i = 0; i < 6; i++) {
    const m = new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.3 });
    ram.push(m);
    const stick = new Group();
    stick.add(new Mesh(new BoxGeometry(0.06, 0.95, 1.25), m));
    stick.add(new LineSegments(new EdgesGeometry(new BoxGeometry(0.07, 0.96, 1.26)), edge(0.55)));
    stick.position.set(-0.8 + i * 0.32, -0.55, 0);
    server.add(stick);
  }
  for (let i = 0; i < 3; i++) { // drive-bay hairlines on the front
    const bay = new LineSegments(new EdgesGeometry(new BoxGeometry(2.1, 0.22, 0.01)), edge(0.25));
    bay.position.set(0, 0.95 - i * 0.34, 0.96);
    server.add(bay);
  }
  const led = new Sprite(new SpriteMaterial({ map: glow, color: 0x46e0a0, transparent: true, opacity: 0.9, blending: AdditiveBlending, depthWrite: false }));
  led.position.set(0.95, 1.3, 0.97); led.scale.setScalar(0.22);
  server.add(led);
  scene.add(server);

  // ── 4. The vault: platters, lock rings, the fill ───────────────────────
  const vault = new Group();
  vault.position.copy(VAULT);
  const platters = 5, gap = 0.34, stackH = platters * gap;
  for (let i = 0; i < platters; i++) {
    const p = withEdges(new CylinderGeometry(1.1, 1.1, 0.12, 64), glass(), 0.45, 30);
    p.position.y = -stackH / 2 + i * gap + gap / 2;
    vault.add(p);
  }
  const fillMat = new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.1, depthWrite: false, blending: AdditiveBlending });
  const fill = new Mesh(new CylinderGeometry(0.92, 0.92, 1, 48, 1, true), fillMat);
  const fillTop = new Mesh(new CircleGeometry(0.92, 48), new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.28, side: DoubleSide, depthWrite: false }));
  fillTop.rotation.x = -Math.PI / 2;
  vault.add(fill, fillTop);
  const locks: Group[] = [];
  for (const y of [-stackH / 2 - 0.12, stackH / 2 + 0.12]) {
    const r = new Group();
    r.add(new Mesh(new TorusGeometry(1.36, 0.014, 8, 120), new MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.75 })));
    for (let k = 0; k < 4; k++) { // the lock's teeth
      const tooth = new LineSegments(new EdgesGeometry(new BoxGeometry(0.14, 0.1, 0.22)), edge(0.8));
      const a = (k / 4) * Math.PI * 2;
      tooth.position.set(Math.cos(a) * 1.36, Math.sin(a) * 1.36, 0);
      tooth.rotation.z = a;
      r.add(tooth);
    }
    r.rotation.x = Math.PI / 2;
    r.position.y = y;
    vault.add(r);
    locks.push(r);
  }
  scene.add(vault);
  let fillLevel = 0.12, fillShown = 0.12;
  const placeFill = () => {
    const h = Math.max(0.02, fillShown * stackH);
    fill.scale.y = h;
    fill.position.y = -stackH / 2 + h / 2;
    fillTop.position.y = -stackH / 2 + h;
  };
  placeFill();

  // ── 5. The browser: a laptop whose screen unlocks ──────────────────────
  const laptop = new Group();
  laptop.position.copy(LAPTOP);
  const base = withEdges(new BoxGeometry(3.0, 0.08, 2.0), glass(), 0.5);
  laptop.add(base);
  const lid = new Group();
  lid.position.set(0, 0.04, -1.0);
  lid.rotation.x = -0.22;
  const bezel = withEdges(new BoxGeometry(3.0, 1.95, 0.06), glass(), 0.5);
  bezel.position.y = 0.975;
  lid.add(bezel);
  const sealedTex = screenTexture(false), openTex = screenTexture(true);
  const sealedMat = new MeshBasicMaterial({ map: sealedTex, transparent: true, opacity: 1 });
  const openMat = new MeshBasicMaterial({ map: openTex, transparent: true, opacity: 0 });
  for (const m of [sealedMat, openMat]) {
    const s = new Mesh(new PlaneGeometry(2.8, 1.75), m);
    s.position.set(0, 0.975, 0.035 + (m === openMat ? 0.002 : 0));
    lid.add(s);
  }
  laptop.add(lid);
  laptop.rotation.y = -0.18;
  scene.add(laptop);
  let unlock = 0, unlockHold = 0; // 0..1 shown, seconds left open

  // ── Sealed blocks: a pool moved along paths ─────────────────────────────
  const blockGeo = new BoxGeometry(0.26, 0.26, 0.26);
  const blockEdges = new EdgesGeometry(blockGeo);
  const blockMat = new MeshStandardMaterial({ color: 0x0a0a0a, metalness: 0.5, roughness: 0.3, emissive: 0x222222 });
  const blockEdge = edge(0.9);
  const blocks: Block[] = Array.from({ length: mobile ? 14 : 24 }, () => {
    const g = new Group();
    g.add(new Mesh(blockGeo, blockMat));
    g.add(new LineSegments(blockEdges, blockEdge));
    const halo = new Sprite(new SpriteMaterial({ map: glow, color: 0xffffff, transparent: true, opacity: 0.25, blending: AdditiveBlending, depthWrite: false }));
    halo.scale.setScalar(0.9);
    g.add(halo);
    g.visible = false;
    scene.add(g);
    return { obj: g, curve: null, t: 0, dur: 1, next: null };
  });
  const launch = (curve: Curve<Vector3>, dur: number, next: (() => void) | null, t = 0) => {
    const b = blocks.find(x => !x.curve);
    if (!b) return;
    Object.assign(b, { curve, dur, next, t });
    b.obj.visible = true;
    b.obj.position.copy(curve.getPoint(t));
  };
  const toServer = new QuadraticBezierCurve3(SEAL.clone().add(new Vector3(0.3, 0, 0)), new Vector3(-3, 0.9, 0), SERVER.clone().add(new Vector3(-0.6, 0.1, 0)));
  const toVault = new QuadraticBezierCurve3(SERVER.clone().add(new Vector3(0.6, -0.4, 0)), new Vector3(3.6, 1.6, 0), VAULT.clone().add(new Vector3(0, 0.4, 0)));
  const toLaptop = new QuadraticBezierCurve3(VAULT.clone().add(new Vector3(0.3, 0.9, 0)), new Vector3(8.2, 3.4, 0.4), LAPTOP.clone().add(new Vector3(0, 1.1, -0.6)));
  for (const c of [toServer, toVault, toLaptop]) scene.add(new Line(new BufferGeometry().setFromPoints(c.getPoints(40)), edge(0.12)));
  const sealed = () => launch(toServer, 1.6, () => launch(toVault, 1.3, null));
  const opened = () => { unlockHold = 2.4; };
  let readTimer = 1.5;

  // ── Labels, camera, loop ────────────────────────────────────────────────
  let w = 1, h = 1, target = 0, progress = 0, time = 0, raf = 0, active = false, last = 0;
  const camPos = new Vector3(), camTarget = new Vector3(), off = new Vector3(), proj = new Vector3();
  let narrowTan = 0; // tan(horizontal half-FOV) when the screen is narrower than tall, else 0
  let wide = false; // wide and tall enough for the centred hero: its words sit under the scene, the step cards on the left
  let wideT = -1;
  const labelW: number[] = [];
  let labelTick = 0;

  const pose = (p: number) => {
    const i = Math.min(POSES.length - 2, Math.floor(p));
    const f = MathUtils.smoothstep(p - i, 0, 1);
    camPos.lerpVectors(POSES[i][0], POSES[i + 1][0], f);
    camTarget.lerpVectors(POSES[i][1], POSES[i + 1][1], f);
    off.subVectors(camPos, camTarget);
    // Narrow screens: step back until the station's width fits across.
    if (narrowTan > 0) {
      const need = MathUtils.lerp(POSES[i][2], POSES[i + 1][2], f) / narrowTan;
      const d = off.length();
      if (need > d) off.multiplyScalar(need / d);
    }
    if (wide) {
      // The overview (p = 0) sits above the centred words; from the first step on it moves right of the cards.
      const t = MathUtils.clamp(p, 0, 1);
      if (Math.abs(t - wideT) > 0.002) {
        wideT = t;
        camera.setViewOffset(w, h, -w * 0.2 * t, h * 0.2 * (1 - t), w, h);
        camera.updateProjectionMatrix();
      }
    }
    fog.density = Math.min(0.022, 0.4 / off.length());
    const overview = Math.max(0, 1 - p);
    const angle = reduced ? 0 : Math.sin(time * 0.07) * (0.1 + overview * 0.18);
    off.applyAxisAngle(new Vector3(0, 1, 0), angle);
    camera.position.copy(camTarget).add(off);
    camera.position.y += reduced ? 0 : Math.sin(time * 0.11) * 0.15;
    camera.lookAt(camTarget);
  };

  const placeLabels = () => {
    camera.updateMatrixWorld();
    if (labelTick++ % 30 === 0) o.labels.forEach((el, i) => { labelW[i] = el?.offsetWidth ?? 0; });
    LABELS.forEach((l, i) => {
      const el = o.labels[i];
      if (!el) return;
      const near = Math.max(0, 1 - Math.abs(progress - l.step) * 1.7);
      proj.copy(l.at).project(camera);
      const half = (labelW[i] || 0) / 2 + 8;
      const raw = ((proj.x + 1) / 2) * w, y = ((1 - proj.y) / 2) * h;
      const x = half * 2 < w ? MathUtils.clamp(raw, half, w - half) : w / 2; // kept fully on screen
      const onScreen = proj.z < 1 && raw > -w * 0.15 && raw < w * 1.15 && y > 0 && y < h;
      el.style.opacity = onScreen ? near.toFixed(3) : "0";
      el.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px) translate(-50%, ${l.below ? "0" : "-100%"})`;
    });
  };

  const step = (dt: number) => {
    time += dt;
    // Pulses travel in; reaching the ring, each becomes a sealed block.
    pulses.forEach((p, i) => {
      p.t += dt * p.speed;
      if (p.t >= 1) { p.t -= 1; p.c = (Math.random() * origins) | 0; if (!reduced) sealed(); }
      const v = curves[p.c].getPoint(p.t);
      pulsePos.set([v.x, v.y, v.z], i * 3);
    });
    pulseGeo.attributes.position.needsUpdate = true;
    for (const b of blocks) {
      if (!b.curve) continue;
      b.t += dt / b.dur;
      if (b.t >= 1) {
        const next = b.next;
        b.curve = null; b.next = null; b.obj.visible = false;
        next?.();
        continue;
      }
      b.obj.position.copy(b.curve.getPoint(MathUtils.smootherstep(b.t, 0, 1)));
      b.obj.rotation.set(b.t * 3, b.t * 4, 0);
    }
    readTimer -= dt;
    if (readTimer <= 0) { readTimer = 4.5; launch(toLaptop, 2.0, opened); }
    unlockHold -= dt;
    unlock = MathUtils.damp(unlock, unlockHold > 0 ? 1 : 0, 3, dt);
    openMat.opacity = unlock;
    sealedMat.opacity = 1 - unlock * 0.9;

    glyphs.rotation.z += dt * 0.12;
    membrane.material.opacity = 0.03 + Math.sin(time * 2) * 0.015;
    ram.forEach((m, i) => { m.opacity = 0.22 + 0.22 * (0.5 + 0.5 * Math.sin(time * 2.2 - i * 0.7)); });
    core.intensity = 5 + Math.sin(time * 1.6) * 1.2;
    locks[0].rotation.z += dt * 0.25;
    locks[1].rotation.z -= dt * 0.18;
    fillShown = MathUtils.damp(fillShown, fillLevel, 2, dt);
    placeFill();
    stars.rotation.y += dt * 0.004;

    progress = reduced ? target : MathUtils.damp(progress, target, 3.2, dt);
    pose(progress);
  };

  const render = () => {
    renderer.render(scene, camera);
    placeLabels();
  };

  const frame = (now: number) => {
    raf = requestAnimationFrame(frame);
    const dt = Math.min(0.05, last ? (now - last) / 1000 : 0.016);
    last = now;
    step(dt);
    render();
  };

  // Reduced motion: one calm frame per section, with the flow frozen part way.
  const still = () => {
    unlockHold = target >= 3.5 ? 1 : 0;
    unlock = unlockHold;
    step(0);
    render();
  };

  const resize = () => {
    w = canvas.clientWidth || 1; h = canvas.clientHeight || 1;
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, mobile ? 1.5 : 2));
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    // Narrow screens step back (pose); the focus moves up (phones and the wide
    // overview, the text sits below) or right (desktop steps, the cards are on the left).
    narrowTan = camera.aspect < 1.3 ? Math.tan(MathUtils.degToRad(camera.fov / 2)) * camera.aspect : 0;
    labelTick = 0;
    wide = camera.aspect >= 1 && w >= 960 && h >= 700;
    wideT = -1; // pose() sets the offset
    if (camera.aspect < 1) camera.setViewOffset(w, h, 0, h * 0.2, w, h);
    else if (wide) camera.setViewOffset(w, h, 0, h * 0.2, w, h);
    else if (w >= 960) camera.setViewOffset(w, h, -w * 0.2, 0, w, h);
    else camera.clearViewOffset();
    camera.updateProjectionMatrix();
    if (reduced || !active) { pose(progress); render(); }
  };

  if (reduced) {
    // Spread the flow out once so the still frames are not empty.
    pulses.forEach((p, i) => { p.t = (i + 0.5) / pulses.length; });
    launch(toServer, 1, null, 0.55);
    launch(toVault, 1, null, 0.5);
    launch(toLaptop, 1, null, 0.6);
  }
  resize();

  return {
    setProgress(p) {
      const next = MathUtils.clamp(p, 0, POSES.length - 1);
      if (reduced) {
        const snapped = Math.round(next);
        if (snapped !== target) { target = snapped; still(); }
      } else target = next;
    },
    setFill(f) {
      fillLevel = MathUtils.clamp(f, 0.03, 1);
      if (reduced) { fillShown = fillLevel; placeFill(); render(); }
    },
    setActive(on) {
      if (reduced || on === active) return;
      active = on;
      if (on) { last = 0; raf = requestAnimationFrame(frame); } else cancelAnimationFrame(raf);
    },
    resize,
    dispose() {
      cancelAnimationFrame(raf);
      active = false;
      const textures = new Set<Texture>();
      scene.traverse((obj: Object3D) => {
        const m = obj as Partial<Mesh>;
        m.geometry?.dispose();
        const mats = m.material ? (Array.isArray(m.material) ? m.material : [m.material]) : [];
        for (const mat of mats) {
          const map = (mat as MeshBasicMaterial).map;
          if (map) textures.add(map);
          mat.dispose();
        }
      });
      textures.forEach(t => t.dispose());
      glow.dispose();
      renderer.dispose();
      renderer.forceContextLoss();
    },
  };
}

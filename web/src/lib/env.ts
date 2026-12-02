// How much graphics this browser gets: the full 3D (WebGL 2, three.js) or
// the lite version (the homepage's stage as SVG + CSS animation, the season
// looks on their 2D canvases). One answer for the whole page, worked out
// once (the URL override can still flip it while the page is loaded).
//
// Lite when, in this order:
//   - this is the desktop app (VITE_DESKTOP=1 build, no three.js at all),
//   - ?lite=1 is in the URL (tests and previews; it sticks while the page
//     stays loaded, like ?look=, until ?lite=auto or a reload),
//   - the page is served as a Tor onion service (*.onion): Tor Browser has
//     no WebGL 2, and asking for a context is itself a fingerprinting
//     surface there, so on .onion no WebGL context is created at all, not
//     even to test for one; ?lite=0 does not change that,
//   - the browser asks to save data (Save-Data, prefers-reduced-data),
//   - the device is weak: at most 2 CPU threads or at most 2 GB of memory
//     (half of what already moves the 3D engine down a quality tier,
//     components/effects/three/engine.ts),
//   - WebGL 2 is missing (three.js needs it). That test runs once, and its
//     context is let go at once.
// ?lite=0 skips the save-data and weak-device rules (to look at the 3D on a
// small machine); it cannot conjure WebGL 2.

export type LiteReason = "forced" | "onion" | "save-data" | "weak" | "no-webgl2" | "desktop";

let override: boolean | null = null;

/** Reads ?lite= from the URL into the sticky override: 1/true/on, 0/false/off, auto. */
function readOverride(search: string): boolean | null {
  const v = new URLSearchParams(search).get("lite")?.toLowerCase();
  if (v === "1" || v === "true" || v === "on" || v === "") override = true;
  else if (v === "0" || v === "false" || v === "off") override = false;
  else if (v === "auto") override = null;
  return override;
}

/** The page was opened through Tor, as an onion service. */
export function isOnion(): boolean {
  try {
    return /\.onion\.?$/i.test(window.location.hostname);
  } catch {
    return false;
  }
}

function savesData(): boolean {
  const nav = navigator as Navigator & { connection?: { saveData?: boolean } };
  if (nav.connection?.saveData) return true;
  try {
    return window.matchMedia("(prefers-reduced-data: reduce)").matches;
  } catch {
    return false;
  }
}

function weakDevice(): boolean {
  const nav = navigator as Navigator & { deviceMemory?: number };
  const cores = nav.hardwareConcurrency || 4;
  return cores <= 2 || (nav.deviceMemory ?? 8) <= 2;
}

let webgl2: boolean | null = null;

/**
 * WebGL 2 is there. The test context is released at once and the answer
 * kept. Never called on .onion (liteReason returns before it).
 */
export function hasWebGL2(): boolean {
  if (webgl2 !== null) return webgl2;
  try {
    const gl = document.createElement("canvas").getContext("webgl2");
    webgl2 = !!gl;
    gl?.getExtension("WEBGL_lose_context")?.loseContext();
  } catch {
    webgl2 = false;
  }
  return webgl2;
}

/** Why the graphics are lite, or null for the full 3D. */
export function liteReason(search = typeof window === "undefined" ? "" : window.location.search): LiteReason | null {
  // The desktop app (VITE_DESKTOP build) never loads three.js: it is kept small.
  if (import.meta.env.VITE_DESKTOP === "1") return "desktop";
  const forced = readOverride(search);
  if (forced === true) return "forced";
  if (isOnion()) return "onion";
  if (forced !== false) {
    if (savesData()) return "save-data";
    if (weakDevice()) return "weak";
  }
  return hasWebGL2() ? null : "no-webgl2";
}

/** True: no WebGL; the homepage stage and the season looks use their SVG, CSS and 2D canvas versions. */
export function liteGraphics(): boolean {
  return liteReason() !== null;
}

let wasm: boolean | null = null;

/**
 * WebAssembly runs here. The encryption in the browser needs it: Argon2id
 * (hash-wasm) on sign-in, sign-up, reset and unlock, davcore.wasm for
 * contacts and calendars. Tor Browser's higher security levels turn it off
 * (or may). Compiles and instantiates the smallest valid module (the 8-byte
 * header) once and keeps the answer; the CSP's 'wasm-unsafe-eval' allows it.
 */
export function wasmAvailable(): boolean {
  if (wasm !== null) return wasm;
  try {
    const W = (globalThis as { WebAssembly?: typeof WebAssembly }).WebAssembly;
    if (!W || typeof W.instantiate !== "function" || typeof W.compile !== "function") return (wasm = false);
    const mod = new W.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
    wasm = new W.Instance(mod) instanceof W.Instance;
  } catch {
    wasm = false;
  }
  return wasm;
}

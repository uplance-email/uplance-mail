// Procedural shapes for the 3D scenes: leaves (the maple of art.tsx, a
// beech and an oak), a cherry petal, a strip of foil, a bat, a pumpkin.
// Flat shapes get a little curvature so the light rolls over them as they
// turn. Each is about one unit across.

import {
  BufferAttribute, BufferGeometry, CylinderGeometry, Float32BufferAttribute, PlaneGeometry, Shape, ShapeGeometry, SphereGeometry, Vector2,
} from "three";

/** The maple leaf of art.tsx (an SVG path of straight lines, 100 units tall, y down). */
const MAPLE = "M0 -50L8 -33L17 -37L13 -13L33 -25L32 -16L48 -12L39 -2L45 7L23 17L27 30L4 24L3 46L-3 46L-4 24L-27 30L-23 17L-45 7L-39 -2L-48 -12L-32 -16L-33 -25L-13 -13L-17 -37L-8 -33Z";

function polyShape(pts: [number, number][]): Shape {
  return new Shape(pts.map(([x, y]) => new Vector2(x, y)));
}

/**
 * Finishes a flat shape: centred, scaled to `size` tall, uv over its box
 * (v = 0 at the stem), bent by z = bend(x, y), normals recomputed.
 */
function finish(g: BufferGeometry, size: number, bend: (x: number, y: number) => number): BufferGeometry {
  g.computeBoundingBox();
  const bb = g.boundingBox!, w = bb.max.x - bb.min.x, h = bb.max.y - bb.min.y, k = size / h;
  const pos = g.getAttribute("position") as BufferAttribute;
  const uv = new Float32Array(pos.count * 2);
  for (let i = 0; i < pos.count; i++) {
    const x0 = pos.getX(i), y0 = pos.getY(i);
    uv[i * 2] = (x0 - bb.min.x) / w;
    uv[i * 2 + 1] = (y0 - bb.min.y) / h;
    const x = (x0 - (bb.min.x + bb.max.x) / 2) * k, y = (y0 - (bb.min.y + bb.max.y) / 2) * k;
    pos.setXYZ(i, x, y, bend(x, y));
  }
  g.setAttribute("uv", new BufferAttribute(uv, 2));
  g.computeVertexNormals();
  return g;
}

export function mapleLeaf(): BufferGeometry {
  const nums = MAPLE.match(/-?\d+(\.\d+)?/g)!.map(Number);
  const pts: [number, number][] = [];
  for (let i = 0; i < nums.length; i += 2) pts.push([nums[i], -nums[i + 1]]);
  return finish(new ShapeGeometry(polyShape(pts)), 1, (x, y) => 0.22 * x * x - 0.06 * y);
}

/** A pointed oval with a serrated edge (beech), or with rounded lobes (oak). */
export function ovalLeaf(lobed: boolean): BufferGeometry {
  const pts: [number, number][] = [[0.025, -1.0], [0.025, -1.35], [-0.025, -1.35], [-0.025, -1.0]];
  const n = 72;
  for (let i = n - 1; i >= 1; i--) {
    const t = (i / n) * Math.PI * 2;
    const y = -Math.cos(t);
    const taper = 0.62 + 0.38 * Math.cos(t);
    const edge = lobed ? 1 + 0.2 * Math.sin(t * 9) ** 2 - 0.1 : 1 + 0.045 * Math.sin(t * 22);
    pts.push([Math.sin(t) * (lobed ? 0.46 : 0.4) * taper * edge, y]);
  }
  return finish(new ShapeGeometry(polyShape(pts)), 1, (x, y) => 0.3 * x * x + 0.05 * y * y);
}

/** A cherry petal: a rounded fan with a notch at the tip, cupped. */
export function petal(): BufferGeometry {
  const s = new Shape();
  s.moveTo(0, 0);
  s.bezierCurveTo(0.36, 0.08, 0.6, 0.55, 0.32, 0.98);
  s.quadraticCurveTo(0.16, 1.04, 0, 0.84);
  s.quadraticCurveTo(-0.16, 1.04, -0.32, 0.98);
  s.bezierCurveTo(-0.6, 0.55, -0.36, 0.08, 0, 0);
  return finish(new ShapeGeometry(s, 10), 1, (x, y) => 0.55 * x * x - 0.1 * y * y);
}

/** A strip of foil, curled a little. */
export function foil(): BufferGeometry {
  return finish(new PlaneGeometry(0.45, 1, 1, 6), 1, (_x, y) => 0.18 * y * y);
}

/** A bat seen from below: two scalloped wings, a body with ears, two eyes (aEmit = 1). */
export function bat(): BufferGeometry {
  const wing: [number, number][] = [
    [0.05, 0.12], [0.25, 0.3], [0.5, 0.37], [0.78, 0.33], [1.0, 0.2], [0.88, -0.01], [0.76, 0.06], [0.64, -0.12],
    [0.5, -0.02], [0.38, -0.2], [0.24, -0.08], [0.1, -0.18], [0.05, -0.08],
  ];
  const body: [number, number][] = [
    [0, -0.25], [0.07, -0.15], [0.085, 0], [0.07, 0.13], [0.06, 0.2], [0.08, 0.34], [0.03, 0.24], [0, 0.25],
    [-0.03, 0.24], [-0.08, 0.34], [-0.06, 0.2], [-0.07, 0.13], [-0.085, 0], [-0.07, -0.15],
  ];
  const parts = [
    new ShapeGeometry(polyShape(wing)),
    new ShapeGeometry(polyShape(wing.map(([x, y]) => [-x, y] as [number, number]).reverse())),
    new ShapeGeometry(polyShape(body)),
  ].map(g => g.toNonIndexed());
  const pos: number[] = [], emit: number[] = [];
  for (const g of parts) {
    const p = g.getAttribute("position").array;
    for (let i = 0; i < p.length; i++) pos.push(p[i]);
    for (let i = 0; i < p.length / 3; i++) emit.push(0);
    g.dispose();
  }
  for (const ex of [-0.032, 0.032]) {
    const y = 0.17, r = 0.02;
    pos.push(ex - r, y, 0.002, ex, y - r * 0.8, 0.002, ex + r, y, 0.002, ex - r, y, 0.002, ex + r, y, 0.002, ex, y + r * 0.7, 0.002);
    for (let i = 0; i < 6; i++) emit.push(1);
  }
  const g = new BufferGeometry();
  g.setAttribute("position", new Float32BufferAttribute(pos, 3));
  g.setAttribute("aEmit", new Float32BufferAttribute(emit, 1));
  return g;
}

/** A ribbed pumpkin (y squashed, grooves between eight ribs) with a stem; the stem is everything above y 0.6. */
export function pumpkin(): BufferGeometry {
  const body = new SphereGeometry(1, 40, 24);
  const p = body.getAttribute("position") as BufferAttribute;
  for (let i = 0; i < p.count; i++) {
    const x = p.getX(i), y = p.getY(i), z = p.getZ(i);
    const phi = Math.atan2(z, x);
    const rib = 1 - 0.09 * (1 - Math.abs(Math.sin(phi * 4)) ** 0.4);
    const dimple = 1 - 0.18 * Math.max(0, Math.abs(y) - 0.8) / 0.2;
    p.setXYZ(i, x * rib, y * 0.72 * dimple, z * rib);
  }
  body.computeVertexNormals();
  const stem = new CylinderGeometry(0.07, 0.11, 0.36, 8, 1);
  stem.rotateZ(0.18);
  stem.translate(0.02, 0.7, 0);
  const parts = [body.toNonIndexed(), stem.toNonIndexed()];
  body.dispose(); stem.dispose();
  const pos: number[] = [], nor: number[] = [];
  for (const g of parts) {
    const pa = g.getAttribute("position").array, na = g.getAttribute("normal").array;
    for (let i = 0; i < pa.length; i++) { pos.push(pa[i]); nor.push(na[i]); }
    g.dispose();
  }
  const g = new BufferGeometry();
  g.setAttribute("position", new Float32BufferAttribute(pos, 3));
  g.setAttribute("normal", new Float32BufferAttribute(nor, 3));
  return g;
}

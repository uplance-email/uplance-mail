// GLSL of the 3D seasonal scenes (three.js ShaderMaterial, WebGL2). Every
// look is built from a handful of programs: GPU-animated sprites (snow,
// stars, fireflies, bokeh), a ring buffer of sparks that fly on analytic
// paths with drag and gravity (fireworks, bursts), lit flat things that
// tumble (leaves, petals, confetti), and a few full-view planes (aurora,
// sun shafts, horizon glow). Nothing is sampled from an image.

/** Cheap hash and value noise (1D and 2D). */
export const NOISE = /* glsl */ `
float hash11(float p) { p = fract(p * 0.1031); p *= p + 33.33; p *= p + p; return fract(p); }
float hash21(vec2 p) { vec3 p3 = fract(vec3(p.xyx) * 0.1031); p3 += dot(p3, p3.yzx + 33.33); return fract((p3.x + p3.y) * p3.z); }
float noise1(float x) { float i = floor(x), f = fract(x); return mix(hash11(i), hash11(i + 1.0), f * f * (3.0 - 2.0 * f)); }
float noise2(vec2 p) {
  vec2 i = floor(p), f = fract(p), u = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash21(i), hash21(i + vec2(1.0, 0.0)), u.x), mix(hash21(i + vec2(0.0, 1.0)), hash21(i + vec2(1.0, 1.0)), u.x), u.y);
}
`;

/** Shared by every sprite and spark program (the engine keeps them current). */
const VIEW = /* glsl */ `
uniform float uTime;
uniform vec2 uWind;
uniform vec4 uPointer;
uniform float uAspect;
uniform float uTanHalf;
uniform vec2 uViewport;
uniform float uCamZ;
`;

/** Light falling from a sun in the top right corner, as a function of a point in NDC. */
const SHAFT = /* glsl */ `
uniform vec2 uSun;
float shaft(vec2 ndc) {
  vec2 d = (ndc - uSun) * vec2(uAspect, 1.0);
  // Turned by 135 degrees, so atan's seam points up and right, off the screen.
  d = vec2(-0.7071 * d.x - 0.7071 * d.y, 0.7071 * d.x - 0.7071 * d.y);
  float a = atan(d.y, d.x), r = length(d);
  float s = 0.62 * noise1(a * 7.0 + uTime * 0.04) + 0.38 * noise1(a * 17.0 - uTime * 0.06);
  return s * s * exp(-r * 0.8) * smoothstep(0.04, 0.4, r);
}
`;

// ---------------------------------------------------------------- sprites

/**
 * One instance per particle. aA = (u, v, depth, size) where u, v place it in
 * [0, 1] across the view at that depth (or world x, y, z with WORLD), aB =
 * (speed, phase, twinkle Hz, colour index), aC = (sway Hz, angle, spin, alpha).
 * FALL drops it through the view and wraps (RISE with uDir = -1), FLOAT lets
 * it wander round its home, STILL keeps it in place. The pointer pushes it
 * aside in screen space (uPush < 0 pulls), out-of-focus ones grow and fade.
 */
export const SPRITE_VERT = /* glsl */ `
${VIEW}
${NOISE}
uniform float uAlpha;
uniform float uPush;
uniform float uSway;
uniform float uWindK;
uniform float uDof;
uniform float uFocus;
uniform float uMinPx;
uniform float uDir;
uniform vec4 uArea;
uniform vec3 uColors[6];
#ifdef SHAFTS
${SHAFT}
#endif
attribute vec4 aA;
attribute vec4 aB;
attribute vec4 aC;
varying vec2 vUv;
varying vec3 vColor;
varying float vAlpha;
varying float vBlur;
varying float vPx;

vec3 place() {
  float d = aA.z, hh = d * uTanHalf, hw = hh * uAspect, t = uTime;
#if defined(WORLD)
  return aA.xyz;
#elif defined(FALL)
  float H = hh * 2.5, W = hw * 2.6;
  float y = uDir * (hh * 1.25 - mod(aA.y * H + t * aB.x, H));
  float sway = sin(t * aC.x + aB.y * 6.2831) * uSway * (0.55 + 0.45 * sin(aB.y * 13.0));
  float x = (uArea.x + aA.x * (uArea.y - uArea.x)) * hw + uWind.x * uWindK + sway;
  x = mod(x + W * 0.5, W) - W * 0.5;
  return vec3(x, y, uCamZ - d);
#elif defined(FLOAT)
  vec2 o = vec2(sin(t * aC.x + aB.y * 6.2831) + 0.5 * sin(t * aC.x * 2.31 + aB.y * 11.0),
                cos(t * aC.x * 0.83 + aB.y * 7.0) + 0.5 * sin(t * aC.x * 1.87 + aB.y * 3.0)) * aB.x;
  float W = hw * 2.6;
  float x = mix(uArea.x, uArea.y, aA.x) * hw + o.x + uWind.x * uWindK;
  x = mod(x + W * 0.5, W) - W * 0.5;
  return vec3(x, mix(uArea.z, uArea.w, aA.y) * hh + o.y, uCamZ - d);
#else
  return vec3(mix(uArea.x, uArea.y, aA.x) * hw, mix(uArea.z, uArea.w, aA.y) * hh, uCamZ - d);
#endif
}

void main() {
  vec4 mv = modelViewMatrix * vec4(place(), 1.0);
  vec4 clip = projectionMatrix * mv;
  float depth = max(-mv.z, 0.05);
  float px = aA.w / (depth * uTanHalf) * uViewport.y * 0.5;
  float alpha = uAlpha * aC.w;
  float coc = uDof * abs(depth - uFocus) / depth * uViewport.y / 900.0;
  float r = px + coc;
  vBlur = coc / max(r, 1e-3);
  alpha *= pow(px / max(r, 1e-3), 1.25);
  if (r < uMinPx) { float k = r / uMinPx; alpha *= k * k; r = uMinPx; }
  if (aB.z > 0.0) alpha *= 0.62 + 0.38 * sin(uTime * aB.z * 6.2831 + aB.y * 40.0);
  vec2 ndc = clip.xy / clip.w;
#ifdef SHAFTS
  alpha *= 0.12 + 2.4 * shaft(ndc);
#endif
  vec2 dp = (ndc - uPointer.xy) * vec2(uAspect, 1.0);
  float dl = length(dp) + 1e-4;
  float f = uPointer.z * uPush * exp(-dl * dl / (uPointer.w * uPointer.w));
  ndc += (dp / dl) * f * uPointer.w * vec2(1.0 / uAspect, 1.0);
  float rot = aC.y + uTime * aC.z, c = cos(rot), s = sin(rot);
  vec2 q = position.xy;
  ndc += vec2(q.x * c - q.y * s, q.x * s + q.y * c) * r * 2.0 / uViewport;
  gl_Position = vec4(ndc * clip.w, clip.z, clip.w);
  if (clip.w <= 0.0) gl_Position = vec4(2.0, 2.0, 2.0, 1.0);
  vUv = q;
  vColor = uColors[int(aB.w)];
  vAlpha = alpha;
  vPx = r;
}
`;

export const SPRITE_FRAG = /* glsl */ `
varying vec2 vUv;
varying vec3 vColor;
varying float vAlpha;
varying float vBlur;
varying float vPx;

// A six-armed ice crystal with two pairs of side branches per arm.
float crystal(vec2 p, float aa) {
  float r = length(p);
  float ang = atan(p.y, p.x);
  ang = mod(ang + 0.5236, 1.0472) - 0.5236;
  vec2 q = vec2(cos(ang), abs(sin(ang))) * r;
  float w = 0.055 + aa;
  float arm = (1.0 - smoothstep(w - aa, w + aa, q.y)) * (1.0 - smoothstep(0.84, 0.95, q.x));
  vec2 b1 = q - vec2(0.42, 0.0);
  float t1 = dot(b1, vec2(0.5, 0.866)), d1 = abs(dot(b1, vec2(-0.866, 0.5)));
  float br1 = (1.0 - smoothstep(w * 0.8 - aa, w * 0.8 + aa, d1)) * step(0.0, t1) * (1.0 - smoothstep(0.2, 0.28, t1));
  vec2 b2 = q - vec2(0.66, 0.0);
  float t2 = dot(b2, vec2(0.5, 0.866)), d2 = abs(dot(b2, vec2(-0.866, 0.5)));
  float br2 = (1.0 - smoothstep(w * 0.8 - aa, w * 0.8 + aa, d2)) * step(0.0, t2) * (1.0 - smoothstep(0.1, 0.17, t2));
  float hub = 1.0 - smoothstep(0.14 - aa, 0.14 + aa, r);
  return max(max(arm, hub), max(br1, br2));
}

void main() {
  float r2 = dot(vUv, vUv);
  if (r2 > 1.0) discard;
  float r = sqrt(r2), a;
#if defined(GLOW)
  a = exp(-r2 * 7.0) + 0.22 * (1.0 - r) * exp(-r2 * 1.5);
#elif defined(BOKEH)
  // A lens disc: a softened hexagon (aperture blades), evenly lit with a brighter rim.
  vec2 q = abs(vUv);
  float h = mix(max(q.x * 0.866 + q.y * 0.5, q.y) / 0.92, r, 0.55);
  a = (1.0 - smoothstep(0.78, 1.0, h)) * (0.55 + 0.45 * smoothstep(0.5, 0.9, h)) + 0.25 * exp(-r2 * 3.0);
#elif defined(CRYSTAL)
  float soft = 1.0 - r;
  float sharp = vPx < 5.0 ? soft * soft : max(crystal(vUv, 1.2 / vPx), soft * soft * 0.3);
  a = mix(sharp, soft * 0.6, smoothstep(0.25, 0.75, vBlur));
#else
  a = 1.0 - smoothstep(mix(0.45, 0.0, vBlur), 1.0, r);
#endif
  gl_FragColor = vec4(vColor, a * vAlpha);
}
`;

// ---------------------------------------------------------------- sparks

/**
 * A ring buffer of sparks, 16 floats each: origin + birth, velocity + life,
 * colour + size, drag, gravity, twinkle Hz, and the streak length in seconds
 * (or -1 for a soft halo that swells and fades). Position and velocity
 * follow the closed form of linear drag under gravity, so the CPU only
 * writes a spark once, when it is born. A streak is a capsule from where the
 * spark is to where it was `stretch` seconds ago.
 */
export const SPARK_VERT = /* glsl */ `
${VIEW}
uniform float uHot;
attribute vec4 aP;
attribute vec4 aV;
attribute vec4 aC;
attribute vec4 aK;
varying vec2 vQ;
varying float vLen;
varying float vR;
varying vec3 vColor;
varying float vAlpha;
varying float vHalo;

void main() {
  float age = uTime - aP.w, life = aV.w;
  if (age < 0.0 || age > life) { gl_Position = vec4(2.0, 2.0, 2.0, 1.0); return; }
  float k = max(aK.x, 1e-3), e = exp(-k * age);
  vec3 g = vec3(0.0, -aK.y, 0.0);
  vec3 vt = g / k;
  vec3 pos = aP.xyz + (aV.xyz - vt) * (1.0 - e) / k + vt * age;
  vec3 vel = (aV.xyz - vt) * e + vt;
  float u = age / life;
  vec4 c0 = projectionMatrix * viewMatrix * vec4(pos, 1.0);
  if (c0.w <= 0.0) { gl_Position = vec4(2.0, 2.0, 2.0, 1.0); return; }
  vec2 half_ = uViewport * 0.5;
  vec2 p0 = c0.xy / c0.w * half_;
  float rpx = max(aC.w / (c0.w * uTanHalf) * half_.y, 1.0);
  float alpha;
  vec2 axis = vec2(1.0, 0.0);
  float len = 0.0;
  if (aK.w < 0.0) {
    vHalo = 1.0;
    alpha = smoothstep(0.0, 0.14, age) * (1.0 - u) * (1.0 - u);
    rpx *= 0.7 + 0.3 * smoothstep(0.0, 0.3, age);
  } else {
    vHalo = 0.0;
    vec4 c1 = projectionMatrix * viewMatrix * vec4(pos - vel * aK.w, 1.0);
    vec2 p1 = c1.xy / max(c1.w, 1e-3) * half_;
    vec2 dd = p0 - p1;
    len = length(dd);
    if (len > 1e-3) axis = dd / len;
    p0 = (p0 + p1) * 0.5;
    alpha = 1.0 - smoothstep(0.55, 1.0, u);
    if (aK.z > 0.0) alpha *= 0.55 + 0.45 * sin(age * aK.z * 6.2831 + aP.x * 31.0);
  }
  vec2 nrm = vec2(-axis.y, axis.x);
  float hl = len * 0.5 + rpx;
  vec2 corner = p0 + axis * position.x * hl + nrm * position.y * rpx;
  gl_Position = vec4(corner / half_ * c0.w, c0.z, c0.w);
  vQ = vec2(position.x * hl, position.y * rpx);
  vLen = len * 0.5;
  vR = rpx;
  // White-hot for the first moments after birth, then the spark's own colour.
  vec3 hot = mix(vec3(1.0, 0.97, 0.9), aC.rgb, smoothstep(0.0, 0.22, age));
  vColor = mix(aC.rgb, hot, uHot) * mix(1.0, 0.75, smoothstep(0.6, 1.0, u));
  vAlpha = alpha;
}
`;

export const SPARK_FRAG = /* glsl */ `
varying vec2 vQ;
varying float vLen;
varying float vR;
varying vec3 vColor;
varying float vAlpha;
varying float vHalo;
void main() {
  float a;
  if (vHalo > 0.5) {
    float r2 = dot(vQ, vQ) / (vR * vR);
    if (r2 > 1.0) discard;
    a = exp(-r2 * 3.5) * (1.0 - r2);
  } else {
    float dx = max(abs(vQ.x) - vLen, 0.0);
    float d = length(vec2(dx, vQ.y)) / vR;
    if (d > 1.0) discard;
    float head = vLen > 0.5 ? clamp(0.55 + 0.45 * vQ.x / vLen, 0.2, 1.0) : 1.0;
    a = exp(-d * d * 3.2) * head;
  }
  gl_FragColor = vec4(vColor, a * vAlpha);
}
`;

// ---------------------------------------------------------------- lit things that tumble

/**
 * Leaves, petals and confetti: instanced flat meshes, lit from both sides
 * (light through a leaf glows warm), veins from the uv, a sheen for foil.
 * Far ones sink into the dark.
 */
export const TUMBLE_VERT = /* glsl */ `
varying vec3 vN;
varying vec3 vView;
varying vec3 vColor;
varying vec2 vUv;
varying float vDepth;
void main() {
  mat4 m = modelMatrix * instanceMatrix;
  vec4 wp = m * vec4(position, 1.0);
  vN = normalize(mat3(viewMatrix) * mat3(m) * normal);
  vec4 mv = viewMatrix * wp;
  vView = -mv.xyz;
  vDepth = -mv.z;
#ifdef USE_INSTANCING_COLOR
  vColor = instanceColor;
#else
  vColor = vec3(1.0);
#endif
  vUv = uv;
  gl_Position = projectionMatrix * mv;
}
`;

export const TUMBLE_FRAG = /* glsl */ `
uniform vec3 uLight;
uniform vec3 uLightColor;
uniform vec3 uAmbient;
uniform float uTrans;
uniform float uSheen;
uniform float uVeins;
uniform float uCenter;
uniform vec2 uFade;
varying vec3 vN;
varying vec3 vView;
varying vec3 vColor;
varying vec2 vUv;
varying float vDepth;
void main() {
  vec3 n = normalize(vN);
  if (!gl_FrontFacing) n = -n;
  vec3 v = normalize(vView);
  float ndl = dot(n, uLight);
  vec3 base = vColor;
  // Veins: a midrib and side veins running out to the edge.
  float mx = abs(vUv.x - 0.5);
  float rib = 1.0 - smoothstep(0.0, 0.02, mx);
  float side = 1.0 - smoothstep(0.0, 0.06, abs(fract((vUv.y - mx * 0.9) * 6.0) - 0.5) * 2.0 - 0.94);
  base *= 1.0 - uVeins * (0.35 * rib + 0.18 * side * step(0.03, mx));
  // A pale heart (petals) or a darker stem end (leaves).
  base = mix(base, vec3(1.0, 0.96, 0.97), uCenter * (1.0 - smoothstep(0.0, 0.55, vUv.y)));
  base *= mix(1.0, 0.7 + 0.3 * smoothstep(0.0, 0.4, vUv.y), uVeins);
  float diff = max(ndl, 0.0);
  float trans = max(-ndl, 0.0) * uTrans;
  vec3 h = normalize(uLight + v);
  float spec = pow(max(dot(n, h), 0.0), 28.0) * uSheen;
  vec3 col = base * (uAmbient + uLightColor * diff) + base * uLightColor * trans * vec3(1.0, 0.78, 0.5) + uLightColor * spec;
  col *= mix(1.0, 0.45, smoothstep(uFade.x, uFade.y, vDepth));
  gl_FragColor = vec4(col, 1.0);
}
`;

// ---------------------------------------------------------------- shaded solids (baubles, pumpkins)

export const SOLID_VERT = /* glsl */ `
varying vec3 vN;
varying vec3 vView;
varying vec3 vLocal;
void main() {
  vLocal = position;
  vN = normalize(normalMatrix * normal);
  vec4 mv = modelViewMatrix * vec4(position, 1.0);
  vView = -mv.xyz;
  gl_Position = projectionMatrix * mv;
}
`;

/** A glass bauble: deep colour, a window and string lights mirrored in it, a rim, a slow inner glow. */
export const BAUBLE_FRAG = /* glsl */ `
${NOISE}
uniform float uTime;
uniform vec3 uColor;
uniform float uSeed;
uniform float uGlow;
uniform float uMetal;
varying vec3 vN;
varying vec3 vView;
varying vec3 vLocal;
void main() {
  vec3 n = normalize(vN), v = normalize(vView);
  float nv = max(dot(n, v), 0.0);
  float fres = pow(1.0 - nv, 2.4);
  vec3 L = normalize(vec3(-0.45, 0.65, 0.6));
  vec3 base = uColor * (0.16 + 0.55 * max(dot(n, L), 0.0));
  vec3 r = reflect(-v, n);
  float win = smoothstep(0.9, 0.965, dot(r, normalize(vec3(-0.45, 0.6, 0.66))));
  float win2 = smoothstep(0.95, 0.99, dot(r, normalize(vec3(0.5, 0.35, 0.8)))) * 0.5;
  float az = atan(r.x, r.z);
  float band = exp(-pow((r.y - 0.2) * 5.0, 2.0));
  float dots = pow(noise1(az * 11.0 + uSeed * 17.0), 10.0) * band;
  vec3 lights = mix(vec3(1.0, 0.35, 0.3), vec3(1.0, 0.85, 0.35), noise1(az * 4.0 + uSeed * 3.0));
  float lat = vLocal.y;
  float glitter = step(abs(lat - 0.08 * sin(atan(vLocal.x, vLocal.z) * 3.0 + uSeed * 5.0)), 0.16) * uMetal;
  float sparkle = glitter * step(0.82, hash21(floor(vLocal.xz * 36.0 + uSeed))) * pow(max(dot(r, L), 0.0), 3.0);
  vec3 col = base + (vec3(1.0, 0.95, 0.85) * (win + win2) * 1.4 + lights * dots * 1.1) * (0.35 + 0.65 * fres);
  col += uColor * fres * 0.8;
  col += vec3(1.0, 0.86, 0.55) * sparkle * 1.2;
  col += uColor * uGlow * (0.55 + 0.25 * sin(uTime * 0.9 + uSeed * 6.0)) * (0.4 + 0.6 * nv);
  gl_FragColor = vec4(col, 1.0);
}
`;

/** A jack-o'-lantern: ribbed orange skin in moonlight, a carved face lit by a slow candle. */
export const PUMPKIN_FRAG = /* glsl */ `
${NOISE}
uniform float uTime;
uniform float uSeed;
varying vec3 vN;
varying vec3 vView;
varying vec3 vLocal;
float tri(vec2 q, float w, float h) { return step(0.0, q.y) * step(q.y, h - abs(q.x) * (h / w)); }
void main() {
  vec3 n = normalize(vN), v = normalize(vView);
  vec3 p = vLocal;
  float stem = step(0.6, p.y);
  vec3 L = normalize(vec3(0.6, 0.75, 0.45));
  float diff = max(dot(n, L), 0.0);
  float rim = pow(1.0 - max(dot(n, v), 0.0), 3.0);
  vec3 skin = mix(vec3(0.86, 0.36, 0.05), vec3(0.25, 0.32, 0.1), stem) * (0.1 + 0.6 * diff) + vec3(0.55, 0.3, 1.0) * rim * 0.45;
  float face = 0.0;
  if (p.z > 0.25 && stem < 0.5) {
    vec2 f = vec2(atan(p.x, p.z), p.y);
    face = max(face, tri(f - vec2(-0.36, 0.1), 0.18, 0.2));
    face = max(face, tri(f - vec2(0.36, 0.1), 0.18, 0.2));
    face = max(face, tri(f - vec2(0.0, -0.05), 0.08, 0.1));
    float m = f.y + 0.3 - 0.35 * f.x * f.x;
    float teeth = 0.05 * step(0.5, fract(f.x * 4.5 + 0.25));
    face = max(face, step(-0.09 + teeth, m) * step(m, 0.08 - teeth * 0.6) * step(abs(f.x), 0.6));
  }
  float flick = 0.78 + 0.22 * noise1(uTime * 1.8 + uSeed * 9.0);
  vec3 inner = vec3(1.0, 0.68, 0.2) * 1.5 * flick;
  vec3 col = mix(skin, inner, face);
  col += vec3(1.0, 0.45, 0.08) * 0.12 * flick * max(n.z, 0.0);
  gl_FragColor = vec4(col, 1.0);
}
`;

// ---------------------------------------------------------------- bats

/** Bats: flat silhouettes whose wings beat (x shrinks, tips rise and come forward), eyes glow. */
export const BAT_VERT = /* glsl */ `
uniform float uTime;
attribute float aEmit;
attribute vec2 aFlap;
varying float vEmit;
varying float vShade;
void main() {
  vec3 p = position;
  float ax = abs(p.x), s = 0.07;
  float ang = sin(uTime * aFlap.y + aFlap.x) * 0.95 + 0.1;
  if (ax > s) {
    float l = ax - s;
    p.x = sign(p.x) * (s + l * cos(ang));
    p.y += l * sin(ang) * 0.55;
    p.z += l * sin(ang) * 0.8;
  }
  vEmit = aEmit;
  vShade = 0.5 + 0.5 * cos(ang);
  gl_Position = projectionMatrix * viewMatrix * modelMatrix * instanceMatrix * vec4(p, 1.0);
}
`;

export const BAT_FRAG = /* glsl */ `
uniform vec3 uColor;
uniform vec3 uRim;
varying float vEmit;
varying float vShade;
void main() {
  vec3 col = mix(uColor + uRim * vShade * 0.35, vec3(1.0, 0.55, 0.12) * 1.4, vEmit);
  gl_FragColor = vec4(col, 1.0);
}
`;

// ---------------------------------------------------------------- full-view planes

/** A quad placed by the vertex shader across the view at a depth (world space, so it shares the parallax). */
export const PLANE_VERT = /* glsl */ `
uniform float uAspect;
uniform float uTanHalf;
uniform float uCamZ;
uniform float uDepth;
uniform vec4 uRect;
varying vec2 vUv;
void main() {
  float hh = uDepth * uTanHalf, hw = hh * uAspect;
  vec2 uv = position.xy * 0.5 + 0.5;
  vec3 p = vec3(mix(uRect.x, uRect.y, uv.x) * hw, mix(uRect.z, uRect.w, uv.y) * hh, uCamZ - uDepth);
  vUv = uv;
  gl_Position = projectionMatrix * viewMatrix * vec4(p, 1.0);
}
`;

/** Northern lights: three curtains of rays, green at the hem, violet above. */
export const AURORA_FRAG = /* glsl */ `
${NOISE}
uniform float uTime;
uniform float uIntensity;
uniform float uBend;
varying vec2 vUv;
void main() {
  float x = vUv.x * 3.2 + uBend * 0.4, t = uTime * 0.035;
  vec3 col = vec3(0.0);
  for (int i = 0; i < 3; i++) {
    float fi = float(i);
    float hem = 0.34 + 0.15 * fi + 0.15 * sin(x * 0.85 + t * 2.0 + fi * 2.1) + 0.06 * sin(x * 2.6 - t * 2.2 + fi) + 0.04 * (noise1(x * 4.0 + t * 4.0 + fi * 9.0) - 0.5);
    float dy = vUv.y - hem;
    float curtain = smoothstep(-0.09, 0.02, dy) * exp(-max(dy, 0.0) * (3.2 + fi * 1.6));
    float rays = 0.45 + 0.55 * noise1(x * 22.0 + fi * 13.0 + t * 7.0) * (0.6 + 0.4 * noise1(x * 61.0 - t * 11.0 + fi));
    float fold = 0.15 + 0.85 * smoothstep(0.25, 0.85, noise1(x * 1.3 + t * 6.0 + fi * 4.0));
    vec3 c = mix(vec3(0.18, 1.0, 0.6), vec3(0.62, 0.32, 1.0), smoothstep(0.02, 0.32, dy));
    c = mix(c, vec3(1.0, 0.35, 0.55), smoothstep(0.0, 0.03, -dy + 0.03) * 0.25);
    col += c * curtain * rays * fold * (1.0 - fi * 0.28);
  }
  col *= smoothstep(0.0, 0.18, vUv.x) * smoothstep(1.0, 0.82, vUv.x) * smoothstep(1.0, 0.72, vUv.y);
  gl_FragColor = vec4(col * uIntensity, 1.0);
}
`;

/** Clip-space quad (no parallax): sun shafts or a glow along the bottom. */
export const SCREEN_VERT = /* glsl */ `
varying vec2 vNdc;
void main() {
  vNdc = position.xy;
  gl_Position = vec4(position.xy, 0.9999, 1.0);
}
`;

export const SHAFTS_FRAG = /* glsl */ `
${NOISE}
uniform float uTime;
uniform float uAspect;
uniform float uIntensity;
${SHAFT}
varying vec2 vNdc;
void main() {
  gl_FragColor = vec4(vec3(1.0, 0.78, 0.42) * shaft(vNdc) * uIntensity, 1.0);
}
`;

/** A warm band along the bottom (the New Year countdown) that breathes slowly. */
export const HORIZON_FRAG = /* glsl */ `
uniform float uTime;
uniform float uIntensity;
varying vec2 vNdc;
void main() {
  float y = vNdc.y * 0.5 + 0.5;
  float x = vNdc.x;
  float band = exp(-y * 5.5);
  vec3 col = mix(vec3(1.0, 0.72, 0.28), vec3(0.55, 0.35, 1.0), smoothstep(0.1, 0.9, abs(x)));
  float breathe = 0.85 + 0.15 * sin(uTime * 0.6);
  gl_FragColor = vec4(col * band * uIntensity * breathe, 1.0);
}
`;

/** The Milky Way, drawn once into a texture: a diagonal band of dust and glow. */
export const NEBULA_FRAG = /* glsl */ `
${NOISE}
varying vec2 vNdc;
float fbm(vec2 p) { float s = 0.0, a = 0.5; for (int i = 0; i < 5; i++) { s += a * noise2(p); p = p * 2.03 + 17.1; a *= 0.5; } return s; }
void main() {
  vec2 p = vNdc * vec2(2.0, 1.0);
  float d = p.y + p.x * 0.42 - 0.1;
  float band = exp(-d * d * 5.0);
  float n = fbm(p * 1.6 + 3.0);
  float dust = smoothstep(0.42, 0.75, fbm(p * 3.4 + 9.0));
  vec3 col = mix(vec3(0.2, 0.28, 0.7), vec3(0.75, 0.42, 0.85), n) * band * (0.5 + n);
  col += vec3(1.0, 0.85, 0.7) * exp(-d * d * 9.0) * 0.35 * n;
  col *= 1.0 - dust * 0.75 * band;
  gl_FragColor = vec4(col * 0.42, 1.0);
}
`;

export const TEX_FRAG = /* glsl */ `
uniform sampler2D uMap;
uniform float uIntensity;
varying vec2 vUv;
void main() {
  gl_FragColor = vec4(texture2D(uMap, vUv).rgb * uIntensity, 1.0);
}
`;

/** A soft light that always faces the camera (behind a bauble or a pumpkin). */
export const HALO_VERT = /* glsl */ `
uniform float uSize;
varying vec2 vUv;
void main() {
  vec4 mv = modelViewMatrix * vec4(0.0, 0.0, 0.0, 1.0);
  mv.xy += position.xy * uSize;
  vUv = position.xy;
  gl_Position = projectionMatrix * mv;
}
`;

export const HALO_FRAG = /* glsl */ `
uniform vec3 uColor;
uniform float uAlpha;
varying vec2 vUv;
void main() {
  float r2 = dot(vUv, vUv);
  if (r2 > 1.0) discard;
  gl_FragColor = vec4(uColor, exp(-r2 * 4.0) * (1.0 - r2) * uAlpha);
}
`;

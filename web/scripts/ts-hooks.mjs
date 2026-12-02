// Module hooks for the checks that load app modules written for Vite: the
// "@/" alias, imports without an extension, .tsx (through TypeScript) and
// CSS imports (empty). Registered with node:module registerHooks() before such a
// module is imported (crypto-check.mjs).

import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";

const SRC = new URL("../src/", import.meta.url);
const ts = createRequire(import.meta.url)("typescript");

function firstExisting(base) {
  for (const ext of ["", ".ts", ".tsx", "/index.ts", "/index.tsx"]) {
    const u = new URL(base + ext);
    if (/\.tsx?$/.test(u.pathname) && existsSync(u)) return u.href;
  }
  return null;
}

export function resolve(spec, ctx, next) {
  if (spec.endsWith(".css")) return { url: "data:text/javascript,export default {}", shortCircuit: true };
  if (spec.startsWith("@/")) {
    const hit = firstExisting(new URL(spec.slice(2), SRC).href);
    if (hit) return next(hit, ctx);
  }
  if ((spec.startsWith("./") || spec.startsWith("../")) && !/\.[a-z]+$/i.test(spec) && ctx.parentURL) {
    const hit = firstExisting(new URL(spec, ctx.parentURL).href);
    if (hit) return next(hit, ctx);
  }
  return next(spec, ctx);
}

export function load(url, ctx, next) {
  if (url.endsWith(".tsx")) {
    const src = readFileSync(new URL(url), "utf8");
    const out = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX } });
    return { format: "module", source: out.outputText, shortCircuit: true };
  }
  return next(url, ctx);
}


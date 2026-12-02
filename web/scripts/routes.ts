// Writes spa-routes.json into the build: the path pattern of every client
// route, so the Go server can answer a URL no route matches with 404 (still
// serving the app shell, whose "*" route renders the not-found page) instead
// of 200, which search engines would index as a real page
// (internal/httpapi/spa.go reads it).
//
// The patterns are read from the route tables themselves, nothing is listed
// twice: src/App.tsx and every routes.tsx it imports, transitively (the
// features' route modules, which import their sub-features'). In those files
// every `path:` must be a string literal; anything else fails the build, so
// the manifest cannot drift from what the router matches. Nested `children`
// are joined to their parent's path, as react-router does. The root "*"
// route is the not-found page itself and is left out. Runs in `vite build`
// only; the dev server has no file.

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import type { Plugin } from "vite";

/** The file the Go server reads, at the root of the build. */
export const ROUTES_FILE = "spa-routes.json";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(web, "src");

/** Resolves an import specifier of a module in `from` to a routes.tsx file, or null. */
function routesModule(spec: string, from: string): string | null {
  let base: string;
  if (spec.startsWith("@/")) base = join(src, spec.slice(2));
  else if (spec.startsWith(".")) base = resolve(dirname(from), spec);
  else return null;
  if (!/(^|[\\/])routes$/.test(base)) return null;
  for (const ext of [".tsx", ".ts"]) if (existsSync(base + ext)) return base + ext;
  return null;
}

function joinPath(parent: string, child: string): string {
  if (child.startsWith("/")) return child;
  return (parent.replace(/\/+$/, "") + "/" + child).replace(/\/+/g, "/");
}

/** The route patterns in `file` and the routes modules it imports. */
function collect(file: string, seen: Set<string>, out: Set<string>): void {
  if (seen.has(file)) return;
  seen.add(file);
  const text = readFileSync(file, "utf8");
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const where = (n: ts.Node) => `${relative(web, file)}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;

  const prop = (obj: ts.ObjectLiteralExpression, name: string) =>
    obj.properties.find((p): p is ts.PropertyAssignment =>
      ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) && p.name.text === name);

  const visit = (n: ts.Node, prefix: string): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      const dep = routesModule(n.moduleSpecifier.text, file);
      if (dep) collect(dep, seen, out);
      return;
    }
    if (ts.isObjectLiteralExpression(n)) {
      const p = prop(n, "path");
      if (p) {
        if (!ts.isStringLiteral(p.initializer) && !ts.isNoSubstitutionTemplateLiteral(p.initializer)) {
          throw new Error(`routes manifest: ${where(p)}: a route's path must be a string literal`);
        }
        const full = joinPath(prefix, p.initializer.text);
        // The root catch-all is the not-found page, not a page of its own.
        if (full !== "*" && full !== "/*") out.add(full);
        const children = prop(n, "children");
        if (children) visit(children.initializer, full);
        for (const q of n.properties) if (q !== p && q !== children) visit(q, prefix);
        return;
      }
    }
    ts.forEachChild(n, c => visit(c, prefix));
  };
  visit(sf, "/");
}

/** The client's route patterns, sorted. */
export function routePatterns(): string[] {
  const out = new Set<string>();
  collect(join(src, "App.tsx"), new Set(), out);
  if (out.size === 0) throw new Error("routes manifest: no routes found in src/App.tsx");
  return [...out].sort();
}

/** The Vite plugin that emits ROUTES_FILE into the build. */
export function routesManifest(): Plugin {
  return {
    name: "routes-manifest",
    apply: "build",
    generateBundle() {
      this.emitFile({ type: "asset", fileName: ROUTES_FILE, source: JSON.stringify({ routes: routePatterns() }, null, 1) + "\n" });
    },
  };
}

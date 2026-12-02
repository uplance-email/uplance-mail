// Writes licenses/web.json into the build: every npm package whose code ends
// up in the shipped bundle (main app and workers), with name, version,
// licence id, link and the package's own licence and notice files, plus the
// non-npm assets we ship (fonts, icons). The /licenses page reads it next to
// GET /api/legal/licenses (the Go side, internal/legal/genlicenses).
//
// It looks at what the bundler actually rendered (chunk.modules with a
// renderedLength), not at package.json, so a dependency that is tree-shaken
// away or only used by tooling does not appear, and one pulled in
// transitively does. Runs in `vite build` only; the dev server has no file.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import type { Plugin } from "vite";

/** One entry; the same shape as internal/legal/licenses_go.json. */
export type Component = {
  name: string;
  version: string;
  license: string;
  url: string;
  usedBy: string[];
  kind: "npm" | "asset";
  text: string;
};

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const nodeModules = join(web, "node_modules");

// Vite's and Rolldown's small runtime helpers (module preload, chunk
// loading) are virtual modules, so their ids carry no node_modules path.
const VIRTUAL: [RegExp, string][] = [
  [/^\0?vite\//, "vite"],
  [/^\0?rolldown\/runtime/, "rolldown"],
];

// Build tools: only their own licence counts. Their bundled-dependency and
// third-party files cover code inside the tool, not code it emits.
const TOOLS = new Set(["vite", "rolldown"]);

/** Shipped files that are not npm packages. Paths are relative to web/. */
const ASSETS: { name: string; version: string; license: string; url: string; file: string }[] = [
  { name: "Inter (font)", version: "Fontsource 5.3.0", license: "OFL-1.1", url: "https://github.com/rsms/inter", file: "public/fonts/LICENSE.txt" },
  { name: "JetBrains Mono (font)", version: "Fontsource 5.3.0", license: "OFL-1.1", url: "https://github.com/JetBrains/JetBrainsMono", file: "public/fonts/LICENSE.txt" },
  // src/components/ui/icon-sprite.ts: icons drawn after Lucide.
  { name: "Lucide (icons)", version: "", license: "ISC", url: "https://lucide.dev", file: "scripts/licenses/lucide-LICENSE.txt" },
];

/** The package directory a bundled module id belongs to, or null for our own code. */
function packageDir(id: string): string | null {
  for (const [re, name] of VIRTUAL) if (re.test(id)) return join(nodeModules, name);
  const clean = id.replace(/^\0/, "").replace(/[?#].*$/, "");
  const parts = clean.split(/[\\/]/);
  const i = parts.lastIndexOf("node_modules");
  if (i < 0 || i + 1 >= parts.length) return null;
  const n = parts[i + 1].startsWith("@") ? 2 : 1;
  return parts.slice(0, i + 1 + n).join(sep);
}

function repoURL(pkg: { homepage?: string; repository?: string | { url?: string } }): string {
  if (pkg.homepage) return pkg.homepage.replace(/#readme$/, "");
  let u = typeof pkg.repository === "string" ? pkg.repository : pkg.repository?.url ?? "";
  if (/^[\w.-]+\/[\w.-]+$/.test(u)) u = `https://github.com/${u}`;
  u = u.replace(/^github:/, "https://github.com/").replace(/^git\+/, "").replace(/^git:\/\//, "https://").replace(/\.git$/, "");
  return u.startsWith("https://") ? u : "";
}

function licenceId(l: unknown): string {
  if (typeof l === "string") return l;
  if (l && typeof l === "object" && "type" in l) return String((l as { type: unknown }).type);
  return "see text";
}

/** The package's licence and notice files, joined like the Go generator does. */
function licenceText(dir: string, tool: boolean): string {
  const names = readdirSync(dir)
    .filter(n => (tool ? /^(licen[cs]e)(\.|$)/i : /^(licen[cs]e|copying|notice|unlicense)/i).test(n))
    .sort();
  return names.map(n => {
    let t = readFileSync(join(dir, n), "utf8").replace(/\r\n/g, "\n");
    if (tool) t = t.split(/^#+ .*bundled dependencies/im)[0];
    t = t.trim();
    return names.length > 1 ? `==> ${n} <==\n\n${t}` : t;
  }).join("\n\n");
}

/** Records the package directories of the rendered modules into seen. */
function collect(seen: Set<string>): Plugin {
  return {
    name: "licenses-collect",
    apply: "build",
    generateBundle(_opts, bundle) {
      for (const out of Object.values(bundle)) {
        if (out.type !== "chunk") continue;
        for (const [id, m] of Object.entries(out.modules)) {
          if (m.renderedLength === 0) continue;
          const dir = packageDir(id);
          if (dir) seen.add(dir);
        }
      }
    },
  };
}

/**
 * The plugin pair: `main` goes into plugins, `worker` into worker.plugins,
 * so modules that only the workers bundle (openpgp, hash-wasm) count too.
 * Worker bundles are finished before the main bundle is generated.
 */
export function licenses(): { main: Plugin[]; worker: () => Plugin[] } {
  const seen = new Set<string>();
  const emit: Plugin = {
    name: "licenses-emit",
    apply: "build",
    generateBundle() {
      const byName = new Map<string, Component>();
      for (const dir of seen) {
        const pj = join(dir, "package.json");
        if (!existsSync(pj)) continue;
        const pkg = JSON.parse(readFileSync(pj, "utf8"));
        const key = `${pkg.name}@${pkg.version}`;
        if (byName.has(key)) continue;
        const text = licenceText(dir, TOOLS.has(pkg.name));
        if (!text) this.warn(`licenses: ${key} has no licence file`);
        byName.set(key, {
          name: pkg.name, version: pkg.version, license: licenceId(pkg.license), url: repoURL(pkg),
          usedBy: ["browser"], kind: "npm", text: text || `License: ${licenceId(pkg.license)}`,
        });
      }
      const components = [...byName.values()].sort((a, b) => a.name.localeCompare(b.name));
      for (const a of ASSETS) {
        components.push({
          name: a.name, version: a.version, license: a.license, url: a.url, usedBy: ["browser"], kind: "asset",
          text: readFileSync(join(web, a.file), "utf8").replace(/\r\n/g, "\n").trim(),
        });
      }
      this.emitFile({ type: "asset", fileName: "licenses/web.json", source: JSON.stringify({ components }) });
    },
  };
  return { main: [collect(seen), emit], worker: () => [collect(seen)] };
}

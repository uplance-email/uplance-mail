import { fileURLToPath, URL } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";
import { licenses } from "./scripts/licenses.ts";
import { routesManifest } from "./scripts/routes.ts";
import { BRAND, DESCRIPTION } from "./src/lib/brand.ts";

/** Fills %BRAND% and %DESCRIPTION% in index.html from src/lib. */
function brandHtml(): Plugin {
  const vars: Record<string, string> = { BRAND, DESCRIPTION };
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
  return {
    name: "brand-html",
    transformIndexHtml: html => html.replace(/%(BRAND|DESCRIPTION)%/g, (_, k: string) => esc(vars[k])),
  };
}

// Third-party licences of what the bundle really contains (licenses/web.json,
// the /licenses page); the worker bundles report into the same list.
const lic = licenses();

// The SPA is served by the Go server from web/dist at "/". In development
// Vite serves it and passes /api through to the Go server's dev HTTP port.
export default defineConfig({
  // routesManifest: spa-routes.json, the route patterns the Go server
  // answers 404 outside of (scripts/routes.ts).
  plugins: [react(), brandHtml(), routesManifest(), ...lic.main],
  worker: { plugins: lic.worker },
  base: "/",
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": { target: "http://127.0.0.1:8025", changeOrigin: false },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rolldownOptions: {
      output: {
        // Route groups split themselves (dynamic imports, src/app/lazy.tsx).
        // React and the router change only with an npm update, so they get a
        // chunk of their own that browsers keep across our deploys.
        codeSplitting: {
          groups: [{ name: "vendor", test: /[\\/]node_modules[\\/](react|react-dom|scheduler|react-router|cookie|set-cookie-parser)[\\/]/ }],
        },
      },
    },
  },
});

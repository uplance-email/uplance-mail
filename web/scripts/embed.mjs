// Copies the Vite build (web/dist) to internal/webui/dist, the directory the
// Go binary embeds. Runs automatically after `npm run build` (postbuild).
// The .gitkeep placeholder is kept so `go build` works on a fresh checkout.
import { cp, mkdir, readdir, rm, stat } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(web, "dist");
const dst = join(web, "..", "internal", "webui", "dist");

try {
  await stat(join(src, "index.html"));
} catch {
  console.error("embed: web/dist/index.html not found; run `vite build` first");
  process.exit(1);
}
await mkdir(dst, { recursive: true });
for (const name of await readdir(dst)) {
  if (name !== ".gitkeep") await rm(join(dst, name), { recursive: true, force: true });
}
await cp(src, dst, { recursive: true });
console.log("embed: copied web/dist -> internal/webui/dist");

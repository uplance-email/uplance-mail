// Loads davcore's WebAssembly build in Node and compares its answers with
// the Go golden files (internal/dav/davcore/testdata/golden): the browser
// must read, edit and expand contacts and calendars exactly as the server
// does. Run after build-wasm.mjs:
//
//   node scripts/dav-check.mjs [path/to/davcore.wasm [path/to/wasm_exec.js]]
//
// Without arguments it takes the build in public/assets. It exits 1 on the
// first difference it reports (all are listed).
import { readFile, readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInThisContext } from "node:vm";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const goldenDir = join(web, "..", "internal", "dav", "davcore", "testdata", "golden");
const assets = join(web, "public", "assets");

async function newest(re) {
  const names = (await readdir(assets).catch(() => [])).filter(n => re.test(n));
  if (names.length !== 1) {
    console.error(`dav-check: expected one ${re} in public/assets, found ${names.length}; run node scripts/build-wasm.mjs`);
    process.exit(1);
  }
  return join(assets, names[0]);
}

const wasmPath = process.argv[2] ?? (await newest(/^davcore-[0-9a-f]+\.wasm$/));
const execPath = process.argv[3] ?? join(web, "src", "wasm", "wasm_exec.gen.js");

// wasm_exec.js is a classic script that defines globalThis.Go.
runInThisContext(await readFile(execPath, "utf8"), { filename: execPath });
const go = new globalThis.Go();
const wasm = await readFile(wasmPath);
const { instance } = await WebAssembly.instantiate(wasm, go.importObject);
go.run(instance); // returns once main has set globalThis.davcore and blocks
const api = globalThis.davcore;
if (!api || typeof api.call !== "function") {
  console.error("dav-check: the module did not set globalThis.davcore");
  process.exit(1);
}

// Key order is Go's in both answers, so a round trip through JSON compares
// them without caring about whitespace.
const canon = s => JSON.stringify(JSON.parse(s));

let failed = 0;
const files = (await readdir(goldenDir)).filter(n => n.endsWith(".json")).sort();
for (const name of files) {
  const g = JSON.parse(await readFile(join(goldenDir, name), "utf8"));
  const input = JSON.stringify(g.input);
  const byName = typeof api[g.fn] === "function" ? api[g.fn](input) : api.call(g.fn, input);
  const viaCall = api.call(g.fn, input);
  const want = JSON.stringify(g.output);
  for (const [how, got] of [["davcore." + g.fn, byName], ["davcore.call", viaCall]]) {
    if (canon(got) !== want) {
      failed++;
      console.error(`dav-check: ${name} (${how}) differs\n  got  ${canon(got).slice(0, 2000)}\n  want ${want.slice(0, 2000)}`);
    }
  }
}
if (failed) {
  console.error(`dav-check: ${failed} difference(s) in ${files.length} golden files`);
  process.exit(1);
}
console.log(`dav-check: ${files.length} golden files match (${(wasm.length / 1048576).toFixed(2)} MiB wasm, api ${api.version})`);
process.exit(0); // the Go program never exits on its own

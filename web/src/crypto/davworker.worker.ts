// Sealed contacts and calendars off the main thread (docs/E2EE.md, stage D;
// client: davworker.ts). Holds the tab's decrypted keys (sent by the page,
// kept only in this worker's memory), decrypts and encrypts the sealed
// objects, and runs davcore (internal/dav/davcore built to WebAssembly) for
// everything that reads or writes vCard and iCalendar text. The module is
// loaded on the first davcore call only: summaries decrypt without it.
import * as openpgp from "openpgp";
import { davcoreWasmSha256, davcoreWasmUrl } from "../wasm/davcore.gen";
// Go's wasm_exec.js (defines globalThis.Go), bundled into this worker by Vite:
// nothing runs here that is not part of the checked-in build.
import "../wasm/wasm_exec.gen.js";

type In =
  | { type: "keys"; keys: Uint8Array[] }
  | { type: "decrypt"; job: number; items: Uint8Array[]; max: number }
  | { type: "encrypt"; job: number; texts: string[] }
  | { type: "call"; job: number; fn: string; input: string };

type DavcoreApi = { call: (fn: string, input: string) => string };

/** Progress is reported after this many objects (and at the end). */
const PROGRESS_EVERY = 25;

let keys: openpgp.PrivateKey[] = [];
let ready: Promise<void> = Promise.resolve();
let core: Promise<DavcoreApi> | null = null;
const post = (msg: unknown, transfer: Transferable[] = []) => (self as unknown as Worker).postMessage(msg, transfer);
const utf8 = new TextDecoder("utf-8");

function hex(b: ArrayBuffer): string {
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
}

/**
 * Loads davcore once: the module, checked against the hash the build wrote
 * down before it is compiled (wasm_exec.js is bundled, see the import).
 */
function loadCore(): Promise<DavcoreApi> {
  core ??= (async () => {
    const GoCtor = (globalThis as unknown as { Go?: new () => { importObject: WebAssembly.Imports; run(i: WebAssembly.Instance): Promise<void> } }).Go;
    if (!GoCtor) throw new Error("davcore: wasm_exec.js did not load");
    const res = await fetch(davcoreWasmUrl, { credentials: "same-origin" });
    if (!res.ok) throw new Error(`davcore: ${res.status} loading the module`);
    const bytes = await res.arrayBuffer();
    if (hex(await crypto.subtle.digest("SHA-256", bytes)) !== davcoreWasmSha256) throw new Error("davcore: the module does not match this build");
    const go = new GoCtor();
    const { instance } = await WebAssembly.instantiate(bytes, go.importObject);
    void go.run(instance); // sets globalThis.davcore, then blocks in Go forever
    const api = (globalThis as unknown as { davcore?: DavcoreApi }).davcore;
    if (!api || typeof api.call !== "function") throw new Error("davcore: the module did not start");
    return api;
  })();
  core.catch(() => { core = null; }); // a failed load (offline) may be tried again
  return core;
}

async function decryptOne(data: Uint8Array, max: number): Promise<string | null> {
  try {
    const message = await openpgp.readMessage({ binaryMessage: data });
    const { data: out } = await openpgp.decrypt({ message, decryptionKeys: keys, format: "binary", config: { maxDecompressedMessageSize: max } });
    const b = out as Uint8Array;
    return b.length > max ? null : utf8.decode(b);
  } catch {
    return null; // not for the tab's keys (an older generation), or damaged
  }
}

/** To the newest key only, as the server seals: v4 PKESK + SEIPDv1, uncompressed. */
async function encryptOne(text: string): Promise<Uint8Array> {
  const [newest] = keys;
  if (!newest) throw new Error("locked");
  const message = await openpgp.createMessage({ binary: new TextEncoder().encode(text) });
  return (await openpgp.encrypt({
    message, encryptionKeys: newest.toPublic(), format: "binary",
    config: { preferredCompressionAlgorithm: openpgp.enums.compression.uncompressed, aeadProtect: false },
  })) as Uint8Array;
}

self.onmessage = (e: MessageEvent<In>) => {
  const msg = e.data;
  switch (msg.type) {
    case "keys":
      ready = ready.then(async () => {
        const next: openpgp.PrivateKey[] = [];
        for (const k of msg.keys) {
          try {
            next.push(await openpgp.readPrivateKey({ binaryKey: k }));
          } catch {
            // a key that does not parse decrypts nothing
          }
        }
        keys = next;
      });
      return;
    case "decrypt":
      ready = ready.then(async () => {
        const texts: (string | null)[] = [];
        for (let i = 0; i < msg.items.length; i++) {
          texts.push(await decryptOne(msg.items[i], msg.max));
          if ((i + 1) % PROGRESS_EVERY === 0 && i + 1 < msg.items.length) post({ job: msg.job, progress: i + 1 });
        }
        post({ job: msg.job, texts });
      });
      return;
    case "encrypt":
      ready = ready.then(async () => {
        try {
          const data: Uint8Array[] = [];
          for (const t of msg.texts) data.push(await encryptOne(t));
          post({ job: msg.job, data }, data.map(d => d.buffer as ArrayBuffer));
        } catch (err) {
          post({ job: msg.job, error: err instanceof Error ? err.message : String(err) });
        }
      });
      return;
    case "call":
      // davcore runs beside the crypto queue: a long decryption does not
      // hold up an edit (both are on this one thread, so turns alternate).
      void loadCore()
        .then(api => {
          try {
            post({ job: msg.job, out: api.call(msg.fn, msg.input) });
          } catch (err) {
            // The Go runtime died (out of memory, a trap): every later call
            // would throw too. Start a fresh one on the next call; this job
            // gets its error instead of waiting for ever.
            core = null;
            throw err;
          }
        })
        .catch(err => post({ job: msg.job, error: err instanceof Error ? err.message : String(err) }));
      return;
  }
};

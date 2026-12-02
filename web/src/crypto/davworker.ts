// The page's side of davworker.worker.ts: sealed contacts and calendars are
// decrypted, encrypted and read or written with davcore in a Web Worker
// (docs/E2EE.md, stage D). The worker gets the tab's decrypted keys whenever
// the keyring changes and is stopped when it is cleared; davcore (5.7 MiB of
// WebAssembly) loads on its first call, so only the Contacts and Calendar
// pages pay for it.

import { getKeyring, onKeyringChange } from "./keys";
import { LockedError } from "./pgp";
import type { DavCrypto, DavcoreAnswer } from "./davsync";

type Pending = {
  resolve: (v: Answer) => void;
  onProgress?: (done: number) => void;
};
type Answer = { job: number; texts?: (string | null)[]; data?: Uint8Array[]; out?: string; error?: string; progress?: number };

let worker: Worker | null = null;
let nextJob = 1;
const pending = new Map<number, Pending>();

onKeyringChange(() => {
  if (!worker) return;
  if (getKeyring()) sendKeys(worker);
  else stop();
});

function stop() {
  worker?.terminate();
  worker = null;
  for (const p of pending.values()) p.resolve({ job: 0, error: "stopped" });
  pending.clear();
}

function sendKeys(w: Worker) {
  w.postMessage({ type: "keys", keys: (getKeyring()?.keys ?? []).map(k => k.write()) });
}

function getWorker(): Worker {
  if (worker) return worker;
  if (typeof Worker === "undefined") throw new Error("Web Workers are not available");
  const w = new Worker(new URL("./davworker.worker.ts", import.meta.url), { type: "module" });
  w.onmessage = (e: MessageEvent<Answer>) => {
    const p = pending.get(e.data.job);
    if (!p) return;
    if (e.data.progress !== undefined && !e.data.texts) {
      p.onProgress?.(e.data.progress);
      return;
    }
    pending.delete(e.data.job);
    p.resolve(e.data);
  };
  w.onerror = () => stop();
  sendKeys(w);
  worker = w;
  return w;
}

function run(msg: Record<string, unknown>, transfer: Transferable[] = [], onProgress?: (n: number) => void): Promise<Answer> {
  const w = getWorker();
  const job = nextJob++;
  const p = new Promise<Answer>(resolve => pending.set(job, { resolve, onProgress }));
  w.postMessage({ ...msg, job }, transfer);
  return p;
}

function needKeys() {
  if (!getKeyring()?.keys.length) throw new LockedError();
}

/** The worker-backed DavCrypto of the browser. */
export const workerCrypto: DavCrypto = {
  async decrypt(items, max, onProgress) {
    if (!items.length) return [];
    needKeys();
    const r = await run({ type: "decrypt", items, max }, [], onProgress);
    if (r.error === "stopped") throw new LockedError();
    if (!r.texts) throw new Error(r.error ?? "decrypt failed");
    return r.texts;
  },
  async encrypt(texts) {
    if (!texts.length) return [];
    needKeys();
    const r = await run({ type: "encrypt", texts });
    if (r.error === "locked" || r.error === "stopped") throw new LockedError();
    if (!r.data) throw new Error(r.error ?? "encrypt failed");
    return r.data;
  },
  async call(fn, input) {
    const r = await run({ type: "call", fn, input: JSON.stringify(input) });
    if (r.error === "stopped") throw new LockedError();
    if (r.out === undefined) throw new Error(r.error ?? "davcore failed");
    return JSON.parse(r.out) as DavcoreAnswer;
  },
};

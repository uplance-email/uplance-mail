// Decrypts many sealed metas at once in a Web Worker (mailworker.worker.ts),
// so long lists stay responsive. The worker gets the tab's decrypted keys
// whenever the keyring changes and is stopped when it is cleared. Falls back
// to the main thread where workers are not available.

import { getKeyring, onKeyringChange } from "./keys";
import { decryptWith, fromBase64, parseMeta, type SealedMeta } from "./pgp";
import type { OpenRefusal } from "./pgpmime";
import { addPairedUserID } from "./uids";

/** null: this meta could not be decrypted with the tab's keys. */
export type MetaResult = Map<number, SealedMeta | null>;

let worker: Worker | null = null;
let broken = false;
let nextJob = 1;
const jobs = new Map<number, (r: MetaResult) => void>();
/** One answer of the worker; error: true, or why an end-to-end message was refused. */
type WorkerResult = { id: number; subject?: string; preview?: string; error?: boolean | OpenRefusal };
const e2eeJobs = new Map<number, (r: WorkerResult | undefined) => void>();
/** What addPairedUserID answered in the worker, or why it failed (gone: the keyring went away). */
type UIDResult = { uids?: { key: Uint8Array; added: string[] } | null; uidsError?: string };
const uidJobs = new Map<number, (r: UIDResult) => void>();

onKeyringChange(() => {
  if (!worker) return;
  if (getKeyring()) sendKeys(worker);
  else stop();
});

function stop() {
  worker?.terminate();
  worker = null;
  for (const resolve of jobs.values()) resolve(new Map());
  jobs.clear();
  for (const resolve of e2eeJobs.values()) resolve(undefined);
  e2eeJobs.clear();
  for (const resolve of uidJobs.values()) resolve({ uidsError: "gone" });
  uidJobs.clear();
}

function sendKeys(w: Worker) {
  const keys = (getKeyring()?.keys ?? []).map(k => k.write());
  w.postMessage({ type: "keys", keys });
}

function getWorker(): Worker | null {
  if (worker || broken) return worker;
  if (typeof Worker === "undefined") {
    broken = true;
    return null;
  }
  try {
    const w = new Worker(new URL("./mailworker.worker.ts", import.meta.url), { type: "module" });
    w.onmessage = (e: MessageEvent<{ job: number; results: WorkerResult[] } & UIDResult>) => {
      const uid = uidJobs.get(e.data.job);
      if (uid) {
        uidJobs.delete(e.data.job);
        uid(e.data);
        return;
      }
      const e2ee = e2eeJobs.get(e.data.job);
      if (e2ee) {
        e2eeJobs.delete(e.data.job);
        e2ee(e.data.results[0]);
        return;
      }
      const resolve = jobs.get(e.data.job);
      if (!resolve) return;
      jobs.delete(e.data.job);
      const out: MetaResult = new Map();
      for (const r of e.data.results) out.set(r.id, r.error ? null : { subject: r.subject ?? "", preview: r.preview ?? "" });
      resolve(out);
    };
    w.onerror = () => {
      broken = true;
      stop();
    };
    sendKeys(w);
    worker = w;
  } catch {
    broken = true;
  }
  return worker;
}

/**
 * The protected subject and a preview of an end-to-end message (its stored
 * bytes; sealed: wrapped in the stage A seal), opened in the worker; or why
 * it was not opened (keys: not with the tab's keys; insecure, tooLarge:
 * refused). undefined: the keyring went away, or there is no worker. Only
 * for the list and the search index: signatures are not checked here (the
 * reader does that).
 */
export async function decryptE2EEMeta(id: number, data: Uint8Array, sealed: boolean): Promise<SealedMeta | OpenRefusal | undefined> {
  if (!getKeyring()?.keys.length) return undefined;
  const w = getWorker();
  if (!w) return undefined;
  const job = nextJob++;
  const p = new Promise<WorkerResult | undefined>(resolve => e2eeJobs.set(job, resolve));
  w.postMessage({ type: "e2ee", job, id, data, sealed }, [data.buffer as ArrayBuffer]);
  const r = await p;
  if (!r) return undefined;
  if (r.error) return r.error === true ? "keys" : r.error;
  return { subject: r.subject ?? "", preview: r.preview ?? "" };
}

/** Decrypts the metas (base64 encMeta by message id). Needs an unlocked keyring; else the result is empty. */
export async function decryptMetas(items: { id: number; encMeta: string }[]): Promise<MetaResult> {
  const keys = getKeyring()?.keys;
  if (!keys?.length || !items.length) return new Map();
  const w = getWorker();
  if (w) {
    const job = nextJob++;
    const p = new Promise<MetaResult>(resolve => jobs.set(job, resolve));
    w.postMessage({ type: "metas", job, items: items.map(it => ({ id: it.id, data: fromBase64(it.encMeta) })) });
    return p;
  }
  const out: MetaResult = new Map();
  for (const it of items) {
    try {
      out.set(it.id, parseMeta(await decryptWith(keys, fromBase64(it.encMeta))));
    } catch {
      out.set(it.id, null);
    }
  }
  return out;
}

/**
 * Adds the paired address's user ID to the account's key (uids.ts
 * addPairedUserID: the address is derived from the key, hint only says
 * whether the server has it active), signed with the tab's unlocked key of
 * that fingerprint, in the worker (on the main thread where there is none).
 * null: nothing to add. Throws when the key is not unlocked here or the
 * keyring went away.
 */
export async function certifyUserIDs(fingerprint: string, publicKey: Uint8Array, hint: string[]):
  Promise<{ key: Uint8Array; added: string[] } | null> {
  const keys = getKeyring()?.keys ?? [];
  const key = keys.find(k => k.getFingerprint().toUpperCase() === fingerprint.toUpperCase());
  if (!key) throw new Error("the active key is not unlocked in this tab");
  const w = getWorker();
  if (!w) return addPairedUserID(key, publicKey, hint);
  const job = nextJob++;
  const p = new Promise<UIDResult>(resolve => uidJobs.set(job, resolve));
  w.postMessage({ type: "uids", job, fingerprint, publicKey, hint });
  const r = await p;
  if (r.uidsError !== undefined) throw new Error(r.uidsError);
  return r.uids ?? null;
}

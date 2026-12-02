// Bulk decryption of sealed metas off the main thread (mailworker.ts). The
// keys arrive decrypted from the page and live only in this worker's memory.
// Also opens end-to-end (PGP/MIME) messages for their protected subject and
// a preview (the list shows "..." otherwise; docs/E2EE.md, stage C), and adds
// the paired address's user ID to the account key (uids.ts).
import * as openpgp from "openpgp";
import PostalMime from "postal-mime";
import { MAX_PLAINTEXT, OpenRefusedError, openSecureMime } from "./pgpmime";
import { addPairedUserID } from "./uids";

type In =
  | { type: "keys"; keys: Uint8Array[] }
  | { type: "metas"; job: number; items: { id: number; data: Uint8Array }[] }
  | { type: "e2ee"; job: number; id: number; data: Uint8Array; sealed: boolean }
  | { type: "uids"; job: number; fingerprint: string; publicKey: Uint8Array; hint: string[] };

/** A sealed meta is a small JSON object; anything inflating past this is refused. */
const MAX_META = 1 << 20;

let keys: openpgp.PrivateKey[] = [];
let ready: Promise<void> = Promise.resolve();
const post = (msg: unknown) => (self as unknown as Worker).postMessage(msg);

async function decrypt(data: Uint8Array, max: number): Promise<Uint8Array> {
  const message = await openpgp.readMessage({ binaryMessage: data });
  const { data: out } = await openpgp.decrypt({ message, decryptionKeys: keys, format: "binary", config: { maxDecompressedMessageSize: max } });
  return out as Uint8Array;
}

/** Text of an HTML body for a preview (no DOM in a worker). */
const htmlText = (html: string) =>
  html.replace(/<(style|script|head)\b[\s\S]*?<\/\1\s*>/gi, " ").replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;/g, "'");

/** The protected subject and a preview of an end-to-end message (signatures are not checked here). */
async function e2eeMeta(data: Uint8Array, sealed: boolean): Promise<{ subject: string; preview: string }> {
  const raw = sealed ? await decrypt(data, MAX_PLAINTEXT) : data;
  const opened = await openSecureMime(raw, { decryptionKeys: keys, keysFor: async () => [] });
  const email = await PostalMime.parse(opened ? opened.raw : raw, { attachmentEncoding: "arraybuffer" });
  const text = email.text || htmlText(email.html ?? "");
  return { subject: email.subject ?? "", preview: text.replace(/\s+/g, " ").trim().slice(0, 200) };
}

self.onmessage = (e: MessageEvent<In>) => {
  const msg = e.data;
  if (msg.type === "keys") {
    ready = ready.then(async () => {
      keys = [];
      for (const k of msg.keys) {
        try {
          keys.push(await openpgp.readPrivateKey({ binaryKey: k }));
        } catch {
          // a key that does not parse decrypts nothing
        }
      }
    });
    return;
  }
  if (msg.type === "uids") {
    ready = ready.then(async () => {
      try {
        const key = keys.find(k => k.getFingerprint().toUpperCase() === msg.fingerprint.toUpperCase());
        if (!key) throw new Error("the active key is not unlocked here");
        post({ job: msg.job, uids: await addPairedUserID(key, msg.publicKey, msg.hint) });
      } catch (e) {
        post({ job: msg.job, uidsError: String(e instanceof Error ? e.message : e) });
      }
    });
    return;
  }
  if (msg.type === "e2ee") {
    ready = ready.then(async () => {
      try {
        post({ job: msg.job, results: [{ id: msg.id, ...(await e2eeMeta(msg.data, msg.sealed)) }] });
      } catch (e) {
        const reason = e instanceof OpenRefusedError ? e.reason : /decompressed message size/i.test(String(e)) ? "tooLarge" : "keys";
        post({ job: msg.job, results: [{ id: msg.id, error: reason }] });
      }
    });
    return;
  }
  ready = ready.then(async () => {
    const results: { id: number; subject?: string; preview?: string; error?: boolean }[] = [];
    for (const it of msg.items) {
      try {
        const data = await decrypt(it.data, MAX_META);
        const j = JSON.parse(new TextDecoder().decode(data)) as { subject?: unknown; preview?: unknown };
        results.push({ id: it.id, subject: String(j.subject ?? ""), preview: String(j.preview ?? "") });
      } catch {
        results.push({ id: it.id, error: true });
      }
    }
    post({ job: msg.job, results });
  });
};

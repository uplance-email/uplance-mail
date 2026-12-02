// Argon2id off the main thread (see kdf.ts): one job per worker.
import { argon2id } from "hash-wasm";

type Job = { password: string; salt: Uint8Array; t: number; m: number; p: number };

self.onmessage = async (e: MessageEvent<Job>) => {
  const { password, salt, t, m, p } = e.data;
  try {
    const hash = await argon2id({ password: new TextEncoder().encode(password), salt, iterations: t, memorySize: m, parallelism: p, hashLength: 32, outputType: "binary" });
    (self as unknown as Worker).postMessage({ hash }, [hash.buffer]);
  } catch (err) {
    (self as unknown as Worker).postMessage({ error: err instanceof Error ? err.message : String(err) });
  }
};

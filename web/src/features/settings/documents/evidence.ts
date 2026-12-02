// The proof's own check of the evidence (ProofSheet): the canonical JSON the
// server hashed is read here and compared, field by field, with what the
// proof shows (store/esign.go Sign and Countersign write it). A hash of the
// JSON alone would only compare the server with itself.

import type { SignRequest } from "./types";

/**
 * The confirmation a signer ticks, word for word, by language: the same as
 * store.SignStatements (internal/store/esign.go; a Go test keeps the two
 * equal). The evidence must record one of these.
 */
export const SIGN_STATEMENTS: Record<string, string> = {
  de: "Ich habe das Dokument gelesen und verstanden.",
  en: "I have read and understood the document.",
};

/** What the signature's evidence says about the signer, for the rows the request has no field for. */
export type EvidenceExtras = { userId?: number; confirmation?: { lang: string; text: string } };

/** The fields of the evidence that do not match (empty = all match). "unreadable": not JSON of the right kind. */
export type EvidenceCheck = { failed: string[]; extras: EvidenceExtras };

type Obj = Record<string, unknown>;

function parse(json: string): Obj | null {
  try {
    const v: unknown = JSON.parse(json);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : null;
  } catch {
    return null;
  }
}

const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});

/** Two instants, ISO strings, equal to the millisecond. */
function sameTime(a: unknown, b: string | null | undefined): boolean {
  if (typeof a !== "string" || !b) return false;
  const x = Date.parse(a), y = Date.parse(b);
  return Number.isFinite(x) && x === y;
}

/** The signature's evidence against the request shown. */
export function checkSignature(evidence: string, r: SignRequest): EvidenceCheck {
  const e = parse(evidence);
  if (!e) return { failed: ["unreadable"], extras: {} };
  const failed: string[] = [];
  const want = (key: string, ok: boolean) => { if (!ok) failed.push(key); };
  const doc = obj(e.document), signer = obj(e.signer), conf = obj(e.confirmation);
  want("type", e.type === "uplance-mail-signature");
  want("request", e.request === r.id);
  want("document.sha256", doc.sha256 === r.document.sha256);
  want("document.title", doc.title === r.document.title);
  want("document.slug", doc.slug === r.document.slug);
  want("document.version", doc.version === r.document.version);
  want("signer.name", signer.name === r.signerName);
  want("signer.email", signer.email === r.signerEmail);
  want("signer.method", signer.method === r.signerMethod);
  // The account id: the request's while the account exists; after its
  // deletion only the evidence keeps it.
  const userId = typeof signer.userId === "number" && signer.userId > 0 ? signer.userId : undefined;
  want("signer.userId", userId !== undefined && (r.userId === undefined || r.userId === userId));
  want("signedAt", sameTime(e.signedAt, r.signedAt));
  const lang = typeof conf.lang === "string" ? conf.lang : "";
  const text = typeof conf.text === "string" ? conf.text : "";
  want("confirmation", !!lang && SIGN_STATEMENTS[lang] !== undefined && SIGN_STATEMENTS[lang] === text);
  return { failed, extras: { userId, confirmation: lang || text ? { lang, text } : undefined } };
}

/** The countersignature's evidence against the request shown: it must name the signature's evidence hash. */
export function checkCountersignature(evidence: string, r: SignRequest): EvidenceCheck {
  const e = parse(evidence);
  if (!e) return { failed: ["unreadable"], extras: {} };
  const failed: string[] = [];
  const want = (key: string, ok: boolean) => { if (!ok) failed.push(key); };
  const cs = obj(e.countersigner);
  want("type", e.type === "uplance-mail-countersignature");
  want("request", e.request === r.id);
  want("signatureSha256", typeof e.signatureSha256 === "string" && e.signatureSha256 === r.evidenceSha256);
  want("countersigner.name", cs.name === r.countersignerName);
  want("countersigner.email", cs.email === r.countersignerEmail);
  want("countersigner.method", cs.method === r.countersignerMethod);
  want("countersignedAt", sameTime(e.countersignedAt, r.countersignedAt));
  return { failed, extras: {} };
}

// Documents the team signs (internal/accounts/esign.go, docs/TEAM.md).

export type SignStatus = "pending" | "withdrawn" | "signed" | "countersigned";
export type SignMethod = "password" | "key";

/** One version of a document. */
export type SignDocument = {
  id: number;
  slug: string;
  version: number;
  title: string;
  sha256: string;
  required: boolean;
  current: boolean;
  createdAt: string;
  retiredAt: string | null;
  /** Only when one version is asked for. */
  body?: string;
  /** Only in the answer to saving a version: open requests for older versions it withdrew. */
  withdrewRequests?: number;
};

/** A request to sign, and the signature and countersignature once there are. */
export type SignRequest = {
  id: number;
  status: SignStatus;
  /** Absent once the account was deleted. */
  userId?: number;
  email: string;
  /** The owner's lists: the account's team role now. */
  role?: string;
  requestedAt: string;
  withdrawnAt: string | null;
  /** Absent when the owner withdrew it; "new_version" when a newer version was saved. */
  withdrawnReason?: "new_version";
  document: { id: number; slug: string; version: number; title: string; sha256: string; required: boolean; current: boolean };
  signedAt: string | null;
  signerName?: string;
  signerEmail?: string;
  signerMethod?: SignMethod;
  evidenceSha256?: string;
  countersignedAt: string | null;
  countersignerName?: string;
  countersignerEmail?: string;
  countersignerMethod?: SignMethod;
  countersignSha256?: string;
};

/** Everything the printable proof shows. */
export type SignProof = {
  request: SignRequest;
  body: string;
  /** Canonical JSON of the signature; its SHA-256 is request.evidenceSha256. */
  evidence: string;
  /** Canonical JSON of the countersignature; its SHA-256 is request.countersignSha256. */
  countersignEvidence: string;
  /** The confirmation to tick, word for word, by language: only to the signer of a pending request. */
  statements?: Record<string, string>;
};

/** Hex SHA-256 of a text's UTF-8 bytes. */
export async function sha256Hex(text: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(d), b => b.toString(16).padStart(2, "0")).join("");
}

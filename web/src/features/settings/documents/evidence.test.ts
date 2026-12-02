import { describe, expect, it } from "vitest";
import { checkCountersignature, checkSignature, SIGN_STATEMENTS } from "./evidence.ts";
import type { SignRequest } from "./types.ts";

// As the server writes them (store/esign.go): canonical JSON, sorted keys.
const evidence = JSON.stringify({
  confirmation: { lang: "de", text: SIGN_STATEMENTS.de },
  document: { sha256: "ab".repeat(32), slug: "verpflichtung", title: "Verpflichtung", version: 2 },
  request: 7,
  signedAt: "2026-12-01T09:30:00.123Z",
  signer: { email: "ann@uplance.test", method: "password", name: "Ann Example", userId: 3 },
  type: "uplance-mail-signature",
});
const countersign = JSON.stringify({
  countersignedAt: "2026-12-01T10:00:00.000Z",
  countersigner: { email: "owner@uplance.test", method: "key", name: "Olga Owner" },
  request: 7,
  signatureSha256: "cd".repeat(32),
  type: "uplance-mail-countersignature",
});

function req(over: Partial<SignRequest> = {}): SignRequest {
  return {
    id: 7, status: "countersigned", userId: 3, email: "ann@uplance.test", requestedAt: "2026-11-30T08:00:00Z", withdrawnAt: null,
    document: { id: 4, slug: "verpflichtung", version: 2, title: "Verpflichtung", sha256: "ab".repeat(32), required: true, current: true },
    signedAt: "2026-12-01T09:30:00.123Z", signerName: "Ann Example", signerEmail: "ann@uplance.test", signerMethod: "password",
    evidenceSha256: "cd".repeat(32),
    countersignedAt: "2026-12-01T10:00:00Z", countersignerName: "Olga Owner", countersignerEmail: "owner@uplance.test",
    countersignerMethod: "key", countersignSha256: "ef".repeat(32),
    ...over,
  };
}

describe("checkSignature", () => {
  it("passes when every field matches, and reads the account id and confirmation", () => {
    expect(checkSignature(evidence, req())).toEqual({ failed: [], extras: { userId: 3, confirmation: { lang: "de", text: SIGN_STATEMENTS.de } } });
  });
  it("still passes after the account was deleted", () => {
    expect(checkSignature(evidence, req({ userId: undefined })).failed).toEqual([]);
  });
  it("names each field that differs from what is shown", () => {
    const r = req({
      signerName: "Mallory", signerEmail: "eve@uplance.test", userId: 9, signedAt: "2026-12-01T09:30:01Z",
      document: { ...req().document, sha256: "00".repeat(32), title: "Other", version: 1 },
    });
    expect(checkSignature(evidence, r).failed).toEqual(
      ["document.sha256", "document.title", "document.version", "signer.name", "signer.email", "signer.userId", "signedAt"]);
  });
  it("refuses a confirmation that is not one of the statements", () => {
    const forged = evidence.replace(SIGN_STATEMENTS.de, "Ich habe nichts gelesen.");
    expect(checkSignature(forged, req()).failed).toEqual(["confirmation"]);
    const noConfirmation = JSON.stringify({ ...JSON.parse(evidence), confirmation: undefined });
    expect(checkSignature(noConfirmation, req()).failed).toEqual(["confirmation"]);
  });
  it("refuses what is not evidence", () => {
    expect(checkSignature("", req()).failed).toEqual(["unreadable"]);
    expect(checkSignature("[1]", req()).failed).toEqual(["unreadable"]);
    expect(checkSignature(countersign, req()).failed).toContain("type");
  });
});

describe("checkCountersignature", () => {
  it("passes when it names the signature's evidence hash", () => {
    expect(checkCountersignature(countersign, req()).failed).toEqual([]);
  });
  it("fails for another signature or other countersigner", () => {
    expect(checkCountersignature(countersign, req({ evidenceSha256: "00".repeat(32) })).failed).toEqual(["signatureSha256"]);
    expect(checkCountersignature(countersign, req({ countersignerName: "X", id: 8 })).failed).toEqual(["request", "countersigner.name"]);
  });
});

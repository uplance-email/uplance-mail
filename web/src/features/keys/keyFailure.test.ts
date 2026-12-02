import { describe, expect, it } from "vitest";
import { ApiError } from "@/api/client";
import { t as tAuth } from "@/features/auth/i18n";
import { keySetupProblem } from "./keyFailure";

describe("keySetupProblem", () => {
  it("names the refused address confirmation (pre-audit L2), not a generic text", () => {
    const why = tAuth("keys.addressRefused");
    expect(keySetupProblem(new ApiError(422, "validation_failed", why, { password: why }))).toBe(why);
  });

  it("says nothing for failures the user cannot act on", () => {
    expect(keySetupProblem(new ApiError(0, "network", "x"))).toBeNull();
    expect(keySetupProblem(new ApiError(422, "validation_failed", "x", { login: "bad" }))).toBeNull();
    expect(keySetupProblem(new Error("x"))).toBeNull();
    expect(keySetupProblem(undefined)).toBeNull();
  });
});

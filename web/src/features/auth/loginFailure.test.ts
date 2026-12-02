import { describe, expect, it } from "vitest";
import { ApiError } from "@/api";
import { loginFailureText } from "./loginFailure";

const texts = { tooManyAttempts: "too many", tooLong: "too long" };
const generic = (e: unknown) => (e instanceof ApiError && e.code === "validation_failed" ? "Some fields are not right." : "other");

describe("loginFailureText", () => {
  it("says why the browser refused (H1: the v1 password warning was cancelled), not the generic validation text", () => {
    const why = "Your password was not sent. If this account should already use the new sign-in, contact support.";
    const err = new ApiError(422, "validation_failed", why, { password: why });
    expect(loginFailureText(err, texts, generic)).toBe(why);
  });

  it("keeps the generic text for a validation error without a password message", () => {
    expect(loginFailureText(new ApiError(422, "validation_failed", "x", { login: "bad" }), texts, generic)).toBe("Some fields are not right.");
  });

  it("maps rate limits and an expired second step", () => {
    expect(loginFailureText(new ApiError(429, "rate_limited", "x"), texts, generic)).toBe("too many");
    expect(loginFailureText(new ApiError(400, "mfa_expired", "x"), texts, generic)).toBe("too long");
    expect(loginFailureText(new ApiError(401, "invalid_credentials", "x"), texts, generic)).toBe("other");
  });
});

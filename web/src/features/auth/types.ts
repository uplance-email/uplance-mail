// Mirrors of internal/accounts DTOs used by the signed-out pages.

/** GET /api/auth/signup/config */
export type SignupConfig = {
  enabled: boolean;
  domains: string[];
  /** "" = no captcha. */
  turnstileSiteKey: string;
  /**
   * The captcha origin's page to frame (internal/accounts/captcha.go);
   * "" with a site key = Turnstile inline (development only).
   */
  captchaUrl?: string;
  termsUrl: string;
  /** Version of the terms a sign-up accepts now (internal/legal/terms); sent back with the sign-up. */
  termsVersion?: string;
  minPasswordLength: number;
  minLocalLength: number;
  maxLocalLength: number;
  /** Offered domain -> the partner domain whose address the account gets too (internal/paired). */
  paired?: Record<string, string>;
};

/** GET /api/auth/signup/check */
export type Availability = {
  available: boolean;
  reason: "" | "domain" | "invalid" | "not_allowed" | "reserved" | "taken";
  message?: string;
};

/**
 * What POST /api/auth/login (and the reset endpoint) answers instead of a
 * session when the account has two-factor authentication: the password was
 * right, the second step is still to do (internal/auth.MFAChallenge).
 */
export type MfaChallenge = {
  mfaRequired: true;
  mfaToken: string;
  /** Usable on this address, preferred first. */
  methods: Array<"passkey" | "totp" | "recovery">;
  /** Other addresses the user's passkeys work on, when none works here. */
  passkeyHosts: string[];
  /** Former web addresses whose passkeys of this account work here (legacyPasskey.ts). */
  legacyPasskeyHosts?: string[];
  /** Seconds until mfaToken expires. */
  expiresIn: number;
};

export function isMfaChallenge(r: unknown): r is MfaChallenge {
  return typeof r === "object" && r !== null && (r as { mfaRequired?: unknown }).mfaRequired === true;
}

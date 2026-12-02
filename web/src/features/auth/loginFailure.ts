// What the sign-in form says when signing in fails (LoginPage). Kept apart
// so the mapping is testable without rendering the page.
import { isApiError } from "@/api";

export type LoginFailureTexts = { tooManyAttempts: string; tooLong: string };

/**
 * The alert text for a failed sign-in. The browser's own refusals
 * (crypto/unlock.ts: the v1 password warning cancelled, the desktop app, an
 * address not confirmed, a server that already saw v2, ...) come as a
 * validation error whose password field says why; the generic "some fields
 * are not right" would hide that, so the field message wins.
 */
export function loginFailureText(err: unknown, texts: LoginFailureTexts, errorText: (e: unknown) => string): string {
  if (isApiError(err, "rate_limited")) return texts.tooManyAttempts;
  if (isApiError(err, "mfa_expired")) return texts.tooLong;
  if (isApiError(err, "validation_failed") && err.fields.password) return err.fields.password;
  return errorText(err);
}

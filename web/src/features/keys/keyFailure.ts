// Why the browser did not make or open the account key at a sign-in
// (crypto/unlock.ts finishSignIn, which never fails the sign-in for that),
// for the screen that comes next (ResetNotice.tsx). Like
// features/auth/loginFailure.ts: the browser's own refusals (the address a
// new key would certify was not confirmed, pre-audit L2; a server that
// already saw v2; ...) come as a validation error whose password field says
// why. Kept apart so the mapping is testable without rendering.

import { isApiError } from "@/api/client";

/** The reason to show, or null when there is nothing the user can act on. */
export function keySetupProblem(err: unknown): string | null {
  if (isApiError(err, "validation_failed") && err.fields.password) return err.fields.password;
  return null;
}

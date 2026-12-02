// Passkeys of the former web addresses (internal/auth/passkey.go, "Moved web
// app"). The app moved from mail.uplance.cloud and mail.casacloner.com to
// uplance.email; passkeys made on an old address keep working here in
// browsers with WebAuthn Related Origin Requests (Chrome/Edge 128+, Safari
// 18+). Where a browser cannot, the old address still serves the sign-in
// once (/login?legacy=1). After a sign-in with such a passkey the app
// suggests adding a new one.

import { api } from "@/api";

/** GET /api/auth/methods */
export type AuthMethods = {
  passkeys: boolean;
  emailLogin: boolean;
  /** Relying party IDs of the former web addresses whose passkeys work here. */
  legacyPasskeys?: string[];
  /** https://<first former address> (older clients; use legacySignInURL). */
  legacyOrigin?: string;
};

let methods: Promise<AuthMethods> | null = null;

/** The sign-in methods of this address (fetched once per page load). */
export function authMethods(): Promise<AuthMethods> {
  methods ??= api.get<AuthMethods>("/api/auth/methods").catch(e => { methods = null; throw e; });
  return methods;
}

/** A former web address's sign-in, for browsers that cannot use its passkeys here. */
export function legacySignInURL(host: string): string {
  return "https://" + host + "/login?legacy=1";
}

/**
 * The relying party a passkey prompt used, when it is not this address
 * itself: a passkey of the former web address. null otherwise.
 */
export function legacyRpId(publicKey: Record<string, unknown>): string | null {
  const rpId = typeof publicKey.rpId === "string" ? publicKey.rpId.toLowerCase() : "";
  return rpId && rpId !== location.hostname.toLowerCase() ? rpId : null;
}

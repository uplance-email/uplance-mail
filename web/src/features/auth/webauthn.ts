// Passkeys in the browser: turns the server's WebAuthn options (JSON with
// base64url fields, internal/auth/passkey.go) into navigator.credentials
// calls and the browser's answer back into JSON.
//
// A passkey belongs to the address it was created on: one registered on
// mail.uplance.cloud is not offered on mail.casacloner.com. The server only
// lists the ones for the address in the address bar.

import { t } from "./i18n";

/* eslint-disable @typescript-eslint/no-explicit-any */
type Json = Record<string, any>;

function toBytes(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function toText(buf: ArrayBuffer | null | undefined): string | undefined {
  if (!buf) return undefined;
  let bin = "";
  for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Whether this browser can use passkeys at all. */
export function passkeysSupported(): boolean {
  // The desktop app's origin is not a web origin passkeys are bound to (uplance.email, mail.uplance.cloud).
  if (import.meta.env.VITE_DESKTOP === "1") return false;
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && !!navigator.credentials;
}

function descriptors(list: Json[] | undefined): PublicKeyCredentialDescriptor[] | undefined {
  return list?.map(d => ({ ...d, id: toBytes(d.id) }) as PublicKeyCredentialDescriptor);
}

/** navigator.credentials.create with the server's options; returns the JSON to post back. */
export async function createPasskey(options: Json): Promise<Json> {
  const publicKey = {
    ...options,
    challenge: toBytes(options.challenge),
    user: { ...options.user, id: toBytes(options.user.id) },
    excludeCredentials: descriptors(options.excludeCredentials),
  } as PublicKeyCredentialCreationOptions;
  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!cred) throw new DOMException("No passkey was created.", "NotAllowedError");
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id,
    rawId: toText(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      clientDataJSON: toText(r.clientDataJSON),
      attestationObject: toText(r.attestationObject),
      transports: typeof r.getTransports === "function" ? r.getTransports() : [],
    },
    clientExtensionResults: {},
  };
}

/** navigator.credentials.get with the server's options; returns the JSON to post back. */
export async function getPasskey(options: Json): Promise<Json> {
  const publicKey = {
    ...options,
    challenge: toBytes(options.challenge),
    allowCredentials: descriptors(options.allowCredentials),
  } as PublicKeyCredentialRequestOptions;
  const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!cred) throw new DOMException("No passkey was chosen.", "NotAllowedError");
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: toText(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      clientDataJSON: toText(r.clientDataJSON),
      authenticatorData: toText(r.authenticatorData),
      signature: toText(r.signature),
      userHandle: toText(r.userHandle),
    },
    clientExtensionResults: {},
  };
}

/**
 * What to tell the user when a passkey prompt fails in the browser; null when
 * they simply closed it (nothing to report).
 */
export function passkeyProblem(e: unknown): string | null {
  if (!(e instanceof DOMException)) return null;
  switch (e.name) {
    case "NotAllowedError":
    case "AbortError":
      return null;
    case "InvalidStateError":
      return t("passkey.registered");
    case "SecurityError":
      return t("error.passkeys_unavailable");
    case "NotSupportedError":
      return t("passkey.unsupported");
    default:
      return e.message || t("passkey.failed");
  }
}

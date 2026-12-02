// Where the mail app may send the browser to pay (billing.ts): the payment
// origin the server names, over https. One exception for local development
// (docs/BILLING.md, "Local end-to-end test"): while this app itself runs on
// plain http, an http payment origin on a loopback host (localhost,
// *.localhost, 127.0.0.1, [::1]) is accepted too, so the sandbox walk-through
// works without certificates. A deployed app runs on https and never accepts
// an http payment origin. Its own module, without imports, so
// scripts/mail-check.mjs can test it.

const LOOPBACK = /^(localhost|([a-z0-9-]+\.)+localhost|127\.0\.0\.1|\[::1\])$/;

/** The origin of url if the browser may go there to pay, else "". pageProtocol is this app's location.protocol. */
export function payOriginOf(url: string, pageProtocol: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "";
  }
  if (u.protocol === "https:") return u.origin;
  if (u.protocol === "http:" && pageProtocol === "http:" && LOOPBACK.test(u.hostname)) return u.origin;
  return "";
}

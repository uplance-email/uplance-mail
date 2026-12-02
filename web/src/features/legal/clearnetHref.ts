// Where a legal page lives for a visitor on the Tor onion host: the operator
// is never named over Tor (internal/legal, GET /api/legal "onion"), so the
// Impressum, the privacy policy, the terms and the contract pages are links
// to the clearnet site there. Its own module, without imports, so
// scripts/mail-check.mjs can test it.

/** The clearnet site when the server has not named it (yet). */
export const CLEARNET_FALLBACK = "https://uplance.email";

/** The https origin of url (no path, no trailing slash), else the fallback. Never an .onion host. */
export function clearnetOrigin(url: string | null | undefined): string {
  try {
    const u = new URL(url ?? "");
    if (u.protocol === "https:" && u.hostname && !/\.onion\.?$/i.test(u.hostname)) return u.origin;
  } catch {
    // not a URL: the fallback
  }
  return CLEARNET_FALLBACK;
}

/** path unchanged on clearnet; on the onion host the same path on the clearnet site. */
export function clearnetHref(path: string, onion: boolean, clearnetUrl: string | null | undefined): string {
  if (!onion) return path;
  return clearnetOrigin(clearnetUrl) + (path.startsWith("/") ? path : `/${path}`);
}

/** "uplance.email": the clearnet site's host name, for labels. */
export function clearnetHost(clearnetUrl: string | null | undefined): string {
  return new URL(clearnetOrigin(clearnetUrl)).host;
}

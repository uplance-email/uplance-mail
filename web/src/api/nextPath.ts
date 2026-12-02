// Where the app goes after signing in (?next=). Its own module so that
// scripts/mail-check.mjs can run it without React.

/** Where signed-in users land. */
export const HOME_PATH = "/mail";

/**
 * The target after signing in: ?next= if it names a page of this origin
 * (its path, query and hash), else HOME_PATH. Resolved like the browser
 * resolves it, so "/\evil.example", "/%09/evil.example" and the like
 * (another origin, or a URL the router cannot take) fall back.
 */
export function nextPath(search: string, origin: string = typeof location !== "undefined" ? location.origin : "http://localhost"): string {
  const next = new URLSearchParams(search).get("next");
  if (!next || !next.startsWith("/")) return HOME_PATH;
  let u: URL;
  try {
    u = new URL(next, origin);
  } catch {
    return HOME_PATH;
  }
  if (u.origin !== origin) return HOME_PATH;
  const path = u.pathname + u.search + u.hash;
  // What the router gets must resolve to itself (no "//" or "\\" start left).
  return path.startsWith("/") && !path.startsWith("//") && !path.includes("\\") ? path : HOME_PATH;
}

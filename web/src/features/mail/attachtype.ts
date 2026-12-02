/**
 * The type a decrypted attachment's blob: URL gets. A blob: URL has the
 * page's origin, so a sender-chosen type such as text/html or image/svg+xml
 * would run as our page when opened; only types a browser shows inertly keep
 * their type, everything else downloads as application/octet-stream.
 */
const INERT_TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf"]);

export function blobType(type: string): string {
  const t = type.split(";")[0].trim().toLowerCase();
  return INERT_TYPES.has(t) ? t : "application/octet-stream";
}

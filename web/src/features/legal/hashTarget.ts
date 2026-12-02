// Scrolling to the address's #anchor on the legal pages. Most of their text
// appears only after /api/legal answered, too late for the browser's own
// jump, so a link to a clause (the statements of reasons cite
// /nutzungsbedingungen#missbrauch) would otherwise land at the top. Its own
// module, without imports, so scripts/mail-check.mjs can test it on jsdom.

/** The element id a location hash names; "" for none or a malformed one. */
export function hashId(hash: string): string {
  try {
    return decodeURIComponent(hash.replace(/^#/, ""));
  } catch {
    return "";
  }
}

/**
 * Scrolls to the element with id as soon as it is in root's document: at
 * once if it is there, else when it appears under root (watched for at most
 * timeoutMs). Returns the cleanup.
 */
export function scrollToWhenPresent(id: string, root: Node, timeoutMs = 10_000): () => void {
  const doc = root.ownerDocument ?? (root as Document);
  const go = () => {
    const el = doc.getElementById(id);
    if (el) el.scrollIntoView({ block: "start" });
    return !!el;
  };
  if (!id || go()) return () => {};
  const view = doc.defaultView ?? window;
  let timer = 0;
  const mo = new view.MutationObserver(() => {
    if (go()) {
      mo.disconnect();
      view.clearTimeout(timer);
    }
  });
  mo.observe(root, { childList: true, subtree: true });
  timer = view.setTimeout(() => mo.disconnect(), timeoutMs);
  return () => {
    mo.disconnect();
    view.clearTimeout(timer);
  };
}

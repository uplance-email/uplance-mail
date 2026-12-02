// The sealed contacts and calendars API (internal/dav/sealed_api.go) over
// HTTP, and the switch between it and the old plaintext API
// (sealedDavEnabled). docs/E2EE.md, stage D.

import { api, ApiError, query } from "@/api";
import { getKeyring, onKeyringChange } from "./keys";
import { workerCrypto } from "./davworker";
import type { CollectionsAnswer, DavDeps, DavKind, DavTransport } from "./davsync";

async function rawData(id: number): Promise<{ bytes: Uint8Array; sealed: boolean; etag: string }> {
  let res: Response;
  try {
    res = await fetch(`/api/dav/objects/${id}/data`, { credentials: "same-origin", headers: { Accept: "application/octet-stream" } });
  } catch {
    throw new ApiError(0, "network", "Cannot reach the server. Check your connection and try again.");
  }
  if (!res.ok) {
    let code = "http_" + res.status;
    let message = res.statusText || "Request failed";
    try {
      const b = (await res.json()) as { error?: { code?: string; message?: string } };
      code = b.error?.code || code;
      message = b.error?.message || message;
    } catch {
      // not JSON
    }
    throw new ApiError(res.status, code, message);
  }
  return {
    bytes: new Uint8Array(await res.arrayBuffer()),
    sealed: res.headers.get("X-Sealed") === "true",
    etag: (res.headers.get("ETag") ?? "").replace(/^"|"$/g, ""),
  };
}

export const httpTransport: DavTransport = {
  collections: kind => api.get<CollectionsAnswer>("/api/dav/collections" + query({ kind })),
  objects: (collectionId, since, data, limit) =>
    api.get("/api/dav/objects" + query({ collectionId, since: since || undefined, data: data ? 1 : undefined, limit })),
  objectData: rawData,
  put: body => api.put("/api/dav/objects", body),
  batch: (collectionId, items, deletes) => api.post("/api/dav/objects/batch", { collectionId, items, deletes }),
  remove: (id, ifMatch) => api.delete(`/api/dav/objects/${id}` + query({ ifMatch: ifMatch || undefined })),
  move: (id, collectionId, ifMatch) => api.post(`/api/dav/objects/${id}/move`, { collectionId, ifMatch }),
  createCollection: body => api.post("/api/dav/collections", body),
  patchCollection: (id, body) => api.patch(`/api/dav/collections/${id}`, body),
  deleteCollection: (kind, id) => api.delete(kind === "addressbook" ? `/api/contacts/books/${id}` : `/api/calendar/calendars/${id}`),
};

/** The browser's transport and crypto. */
export const browserDeps: DavDeps = { transport: httpTransport, crypto: workerCrypto };

// ---------------------------------------------------------------- the switch

const modes = new Map<DavKind, { p: Promise<boolean>; at: number; plain?: boolean }>();

/** How long a "plaintext" answer holds before it is asked again. */
const PLAIN_TTL_MS = 60_000;

/** Forget the answers (another user signed in in this tab). */
let lastUser: number | null = null;
onKeyringChange(() => {
  const u = getKeyring()?.userId ?? null;
  if (u !== null && u !== lastUser) modes.clear();
  if (u !== null) lastUser = u;
});

/**
 * Whether this account's contacts (or calendars) take the sealed path.
 * The sealed API answers 404 no_key for an account without a key: those stay
 * on the old plaintext API. For an account with a key, the server's
 * "sealed" flag on GET /api/dav/collections decides (sealing is on for it,
 * or it has sealed data); until a server sends that flag, a collection with
 * sealed properties (encProps) counts as sealed data too. Asked once per tab
 * and kind.
 */
export function sealedDavEnabled(kind: DavKind = "addressbook"): Promise<boolean> {
  const m = modes.get(kind);
  // "Sealed" holds for the tab; "plaintext" only a minute, so a tab open
  // when sealing is switched on moves over instead of writing plaintext.
  if (m && !(m.plain && Date.now() - m.at > PLAIN_TTL_MS)) return m.p;
  const entry: { p: Promise<boolean>; at: number; plain?: boolean } = { p: Promise.resolve(false), at: Date.now() };
  entry.p = api.get<CollectionsAnswer>("/api/dav/collections" + query({ kind })).then(
    r => {
      const sealed = r.sealed === true || r.items.some(c => !!c.encProps);
      entry.plain = !sealed;
      return sealed;
    },
    e => {
      // Only the server's own "this account has no key" means plaintext; any
      // other 404 (a proxy, an older server) is an error, never a fallback.
      if (e instanceof ApiError && e.status === 404 && e.code === "no_key") {
        entry.plain = true;
        return false;
      }
      modes.delete(kind); // asked again next time
      throw e;
    },
  );
  modes.set(kind, entry);
  return entry.p;
}

/** Forgets the cached answers (after creating a key, or for tests). */
export function resetDavMode() {
  modes.clear();
}

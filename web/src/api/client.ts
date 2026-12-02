// The one way the web app talks to the server. Every feature imports from
// "@/api" and never calls fetch itself, so auth, CSRF and errors behave the
// same everywhere.
//
//   const page = await api.get<Page<Message>>("/api/messages" + query({ mailbox: "inbox", limit: 50 }));
//   await api.post("/api/drafts", { subject });
//   try { ... } catch (e) { if (isApiError(e, "quota_exceeded")) ... }
//
// Server conventions (internal/httpapi): same-origin cookie session; JSON in
// and out; non-GET requests carry the X-CSRF-Token header; every request
// names this page's account slot (./account.ts) and an answer from another
// slot is refused; failures are {"error":{"code","message","fields"?}};
// lists are {items, nextCursor}.

import { ACCOUNT_SIGNED_IN_HEADER, accountHeaders, answeredBySlot, parseSlot } from "./account";

/** The body of every failed API response. */
export type ApiErrorBody = {
  error: { code: string; message: string; fields?: Record<string, string>; fieldCodes?: Record<string, string> };
};

/** A paginated list. Pass nextCursor back as ?cursor= for the next page; null means the end. */
export type Page<T> = { items: T[]; nextCursor: string | null };

/** Thrown by every api.* call that does not get a 2xx answer. */
export class ApiError extends Error {
  /** HTTP status; 0 when the server could not be reached at all. */
  readonly status: number;
  /** Machine-readable code: "unauthorized", "validation_failed", "not_found", "rate_limited", "network", ... */
  readonly code: string;
  /** Per-field messages of a "validation_failed" (422) answer, keyed by the request's field names. */
  readonly fields: Record<string, string>;
  /** Seconds to wait before retrying (429), if the server said so. */
  readonly retryAfter?: number;
  /** On "account_signed_in" (409): the account slot of this browser that already holds the account. */
  readonly signedInSlot?: number;

  constructor(status: number, code: string, message: string, fields: Record<string, string> = {}, retryAfter?: number, signedInSlot?: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.fields = fields;
    this.retryAfter = retryAfter;
    this.signedInSlot = signedInSlot;
  }
}

/** Narrows an unknown catch value; with a code, also checks it. */
export function isApiError(e: unknown, code?: string): e is ApiError {
  return e instanceof ApiError && (code === undefined || e.code === code);
}

let translateError: ((e: unknown) => string) | null = null;
let translateField: ((code: string) => string | undefined) | null = null;

/**
 * Set once by @/i18n: the words for a field code the server sends next to a
 * validation message (fieldCodes, e.g. "password_common"); unknown codes
 * keep the server's English message.
 */
export function setFieldTranslator(fn: ((code: string) => string | undefined) | null): void {
  translateField = fn;
}

/** Set once by @/i18n: turns known error codes into the user's language. */
export function setErrorTranslator(fn: ((e: unknown) => string) | null): void {
  translateError = fn;
}

/** A sentence to show for any thrown value, in the user's language where the code is known. */
export function errorMessage(e: unknown): string {
  if (translateError) return translateError(e);
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error && e.message) return e.message;
  return "Something went wrong.";
}

type QueryValue = string | number | boolean | null | undefined;

/** Builds "?a=1&b=x" from an object, skipping null/undefined/"" ("" when nothing is left). */
export function query(params: Record<string, QueryValue>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== null && v !== undefined && v !== "") q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

// ── CSRF token and session loss ────────────────────────────────────────────

const CSRF_HEADER = "X-CSRF-Token";
let csrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

/** Set by the session provider after login / GET /api/session; cleared on logout. */
export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

/** Called when a request finds the session gone (401 "unauthorized"). One handler: the session provider's. */
export function onUnauthorized(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

let passwordChangeHandler: (() => void) | null = null;

/**
 * Called when a request is refused with 403 "password_change_required" (the
 * account was reset by an administrator, docs/E2EE.md): the session
 * provider re-reads /api/me and the app shows only the password change.
 */
export function onPasswordChangeRequired(handler: (() => void) | null): void {
  passwordChangeHandler = handler;
}

/**
 * Why the app is about to show the sign-in page: a request or the event
 * stream found the session gone (unauthorized), or another tab of this
 * browser signed out (elsewhere).
 */
export type SignOutReason = "unauthorized" | "elsewhere";

/**
 * What onSignOut listeners get. hold() keeps the app from switching to the
 * sign-in page until the returned release function is called (by every
 * holder): e.g. an open compose window that wants to keep its text on
 * screen until the user has dealt with it. Without a hold the switch is
 * immediate. A holder that has seen the same account signed in again (e.g.
 * the user signed in in another tab and /api/me answers for the same user)
 * releases with signedInAgain: then, once every hold is released, the app
 * stays where it is instead of switching.
 */
export type SignOutEvent = { reason: SignOutReason; hold: () => (signedInAgain?: boolean) => void };

const signOutListeners = new Set<(ev: SignOutEvent) => void>();
/** A sign-out that listeners hold back; later 401s join it. */
let signingOut = false;
const sessionChannel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("uplance-session") : null;

/** Hears every global sign-out before the app leaves for the sign-in page. Returns the unsubscribe. */
export function onSignOut(fn: (ev: SignOutEvent) => void): () => void {
  signOutListeners.add(fn);
  return () => { signOutListeners.delete(fn); };
}

/** Tells the other tabs of this browser that the session is gone (they check, then follow). */
function announceSignedOut(): void {
  try {
    sessionChannel?.postMessage({ type: "signed-out" });
  } catch {
    // a closed channel: nothing to tell
  }
}

/**
 * The one way to the signed-out state: listeners first (they may hold it),
 * then the session provider's handler (which drops the keys and shows the
 * sign-in page). A tab that thought it was signed in tells the others.
 */
export function signedOut(reason: SignOutReason): void {
  if (signingOut) return;
  if (reason !== "elsewhere" && csrfToken !== null) announceSignedOut();
  signingOut = true;
  let holds = 0;
  let done = false;
  let resumed = false;
  const finish = () => {
    if (done) return;
    done = true;
    signingOut = false;
    if (!resumed) unauthorizedHandler?.();
  };
  const ev: SignOutEvent = {
    reason,
    hold: () => {
      holds++;
      let released = false;
      return (signedInAgain = false) => {
        if (released) return;
        released = true;
        if (signedInAgain) resumed = true;
        if (--holds === 0) finish();
      };
    },
  };
  for (const fn of [...signOutListeners]) {
    try {
      fn(ev);
    } catch {
      // a listener's failure never keeps the app signed in
    }
  }
  if (holds === 0) finish();
}

// Another tab signed out (or found the session gone): check this tab's
// session once, and follow when it is gone too.
sessionChannel?.addEventListener("message", (e: MessageEvent<{ type?: string }>) => {
  if (e.data?.type !== "signed-out" || csrfToken === null) return;
  void send("GET", "/api/session", undefined, {}).then(async res => {
    if (!res.ok) return;
    const body = (await res.json()) as { user?: unknown };
    if (!body.user) signedOut("elsewhere");
  }).catch(() => {});
});

// ── Locked mailbox ─────────────────────────────────────────────────────────

let lockedHandler: (() => Promise<boolean>) | null = null;
const unlockListeners = new Set<() => void>();

/**
 * Called when a request finds the mailbox locked (423 "mailbox_locked": the
 * mail is sealed and this session holds no key, docs/E2EE.md). The handler
 * asks for the password and resolves true once the session is unlocked; the
 * request is then sent again, once. One handler: the unlock dialog's.
 */
export function onLocked(handler: (() => Promise<boolean>) | null): void {
  lockedHandler = handler;
}

/** Runs fn after every unlock (views reload what they showed locked). Returns the unsubscribe. */
export function onMailboxUnlocked(fn: () => void): () => void {
  unlockListeners.add(fn);
  return () => { unlockListeners.delete(fn); };
}

/** Tells the views that the mailbox was just unlocked. */
export function notifyMailboxUnlocked(): void {
  for (const fn of [...unlockListeners]) fn();
}

// ── Requests ───────────────────────────────────────────────────────────────

export type RequestOptions = {
  /** Aborts the request (e.g. from an effect's cleanup). */
  signal?: AbortSignal;
  /** Extra headers. */
  headers?: Record<string, string>;
};

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

function isRawBody(body: unknown): body is FormData | Blob | ArrayBuffer | URLSearchParams {
  return body instanceof FormData || body instanceof Blob || body instanceof ArrayBuffer || body instanceof URLSearchParams;
}

async function send(method: Method, path: string, body: unknown, opts: RequestOptions): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json", ...opts.headers };
  let payload: BodyInit | undefined;
  if (body !== undefined && body !== null) {
    if (isRawBody(body)) {
      payload = body; // the browser sets the Content-Type (multipart boundary etc.)
    } else {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
  } else if (method !== "GET" && method !== "DELETE") {
    // The server insists on JSON for bodies it decodes; an empty object is the empty body.
    headers["Content-Type"] = "application/json";
    payload = "{}";
  }
  if (method !== "GET" && csrfToken) headers[CSRF_HEADER] = csrfToken;
  return fetchAs(path, { method, headers, body: payload, signal: opts.signal });
}

/**
 * fetch for one of our URLs, as this page's account: the slot header goes
 * with it, and an answer the server gave as another slot is refused (an
 * ApiError "account_mismatch"; something in between dropped the header).
 * For the few requests that cannot use api.* (raw bytes, uploads);
 * credentials are same-origin.
 */
export async function fetchAs(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  for (const [k, v] of Object.entries(accountHeaders())) headers.set(k, v);
  let res: Response;
  try {
    res = await fetch(path, { ...init, headers, credentials: "same-origin" });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError(0, "network", "Cannot reach the server. Check your connection and try again.");
  }
  if (!answeredBySlot(res)) {
    throw new ApiError(0, "account_mismatch", "The answer came from another account signed in in this browser. Reload the page.");
  }
  return res;
}

async function toError(res: Response): Promise<ApiError> {
  let code = "http_" + res.status;
  let message = res.statusText || "Request failed";
  let fields: Record<string, string> | undefined;
  try {
    const body = (await res.json()) as Partial<ApiErrorBody>;
    if (body.error) {
      code = body.error.code || code;
      message = body.error.message || message;
      fields = body.error.fields;
      const codes = body.error.fieldCodes;
      if (fields && codes && translateField) {
        fields = { ...fields };
        for (const [f, c] of Object.entries(codes)) {
          const text = translateField(c);
          if (text && f in fields) fields[f] = text;
        }
      }
    }
  } catch {
    // Not JSON (a proxy's error page): keep the status text.
  }
  const retry = Number(res.headers.get("Retry-After"));
  const held = parseSlot(res.headers.get(ACCOUNT_SIGNED_IN_HEADER));
  return new ApiError(res.status, code, message, fields, Number.isFinite(retry) && retry > 0 ? retry : undefined, held ?? undefined);
}

/** Fetches a fresh CSRF token for the current session; false if there is no session. */
async function refreshCsrf(): Promise<boolean> {
  // The probe answers {user: null} without a session, so a gone session is no extra failed request.
  const res = await send("GET", "/api/session", undefined, {});
  if (!res.ok) return false;
  const body = (await res.json()) as { csrfToken?: string };
  if (!body.csrfToken) return false;
  csrfToken = body.csrfToken;
  return true;
}

async function request<T>(method: Method, path: string, body?: unknown, opts: RequestOptions = {}, retried = false): Promise<T> {
  let res = await send(method, path, body, opts);
  // Signed out here: the other tabs follow at once (each checks its own account).
  if (method === "POST" && (path === "/api/auth/logout" || path === "/api/auth/logout-all")) announceSignedOut();
  if (res.status === 403 && method !== "GET") {
    // The token can be stale or missing (page restored from cache, another tab signed in again).
    const err = await toError(res);
    if (err.code === "password_change_required") passwordChangeHandler?.();
    if (err.code !== "csrf" || !(await refreshCsrf())) throw err;
    res = await send(method, path, body, opts);
  }
  if (!res.ok) {
    const err = await toError(res);
    if (err.status === 401 && err.code === "unauthorized") signedOut("unauthorized");
    if (err.status === 403 && err.code === "password_change_required") passwordChangeHandler?.();
    if (err.status === 423 && err.code === "mailbox_locked" && !retried && lockedHandler && !path.startsWith("/api/keys/")) {
      if (await lockedHandler()) return request<T>(method, path, body, opts, true);
    }
    throw err;
  }
  if (res.status === 204 || res.headers.get("Content-Length") === "0") return undefined as T;
  const type = res.headers.get("Content-Type") ?? "";
  if (!type.includes("application/json")) return undefined as T;
  const data = (await res.json()) as T;
  // Billing off: the read routes answer 200 {enabled:false} (no console 404); callers still expect the error.
  if (method === "GET" && /^\/api\/(admin\/)?(billing|admin\/users\/[^/]+\/billing)(\?|$)/.test(path)
    && (data as { enabled?: unknown } | null)?.enabled === false) {
    const d = data as { message?: string };
    throw new ApiError(404, "billing_not_configured", d.message ?? "Paid plans are not available on this server.");
  }
  return data;
}

/**
 * JSON API calls. Paths are absolute ("/api/..."). Each resolves with the
 * decoded body (undefined for 204) or throws an ApiError.
 * body may be a plain object (sent as JSON) or FormData / Blob (sent as is, for uploads).
 */
export const api = {
  get: <T>(path: string, opts?: RequestOptions) => request<T>("GET", path, undefined, opts),
  post: <T = void>(path: string, body?: unknown, opts?: RequestOptions) => request<T>("POST", path, body, opts),
  put: <T = void>(path: string, body?: unknown, opts?: RequestOptions) => request<T>("PUT", path, body, opts),
  patch: <T = void>(path: string, body?: unknown, opts?: RequestOptions) => request<T>("PATCH", path, body, opts),
  delete: <T = void>(path: string, opts?: RequestOptions) => request<T>("DELETE", path, undefined, opts),
};

/** Loads every page of a list endpoint, following nextCursor (for short lists only). */
export async function fetchAll<T>(path: string, params: Record<string, QueryValue> = {}, opts?: RequestOptions): Promise<T[]> {
  const out: T[] = [];
  let cursor: string | null = null;
  do {
    const page: Page<T> = await api.get<Page<T>>(path + query({ ...params, cursor }), opts);
    out.push(...page.items);
    cursor = page.nextCursor;
  } while (cursor);
  return out;
}

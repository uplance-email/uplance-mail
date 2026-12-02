// Several accounts in one browser (docs/ARCHITECTURE.md, "Several accounts
// in one browser"). The server keeps one session cookie per account slot
// (0 to 4, internal/httpapi/accounts.go); every request names the slot it
// acts as, and the answer names the slot that was used.
//
// A page acts as one slot for its whole life: the slot is chosen here,
// before the first request, and never changes in a running page. Switching
// to another account loads the page again in that slot. So nothing one
// account's page held in memory (its keys, decrypted mail, the search index,
// the workers and their caches) is ever there for another account: the page
// itself is the boundary. What outlives a page is namespaced by account
// (the reload key K by user id, crypto/unlock.ts) or holds nothing of an
// account (theme, language).
//
// Which slot a page starts in: ?account=<n> in its URL (the account menu's
// "open in a new tab"), else this tab's slot (sessionStorage: a reload stays
// in its account, and two tabs can show two accounts), else the slot used
// last in this browser (a new tab, a mailto: link), else 0.
//
// No imports: the tests load it on its own.

/** How many accounts one browser can be signed in to (httpapi.MaxAccountSlots). */
export const MAX_ACCOUNTS = 5;
/** The request header naming the slot (httpapi.AccountHeader); the answer echoes it. */
export const ACCOUNT_HEADER = "X-Uplance-Account";
/** On a 409 "account_signed_in": the slot that already holds the account (httpapi.AccountSignedInHeader). */
export const ACCOUNT_SIGNED_IN_HEADER = "X-Uplance-Account-Signed-In";
/** The same as a query parameter, where no header can be sent (event stream, downloads, images). */
export const ACCOUNT_QUERY = "_acct";
/** The page parameter that opens a page in a slot (removed from the address bar at once). */
export const ACCOUNT_PARAM = "account";

const TAB_KEY = "uplance.account";
const LAST_KEY = "uplance.account.last";
const PREV_KEY = "uplance.account.prev";

// The desktop app (VITE_DESKTOP build) has the same accounts: its Rust side
// keeps a cookie per slot, forwards the slot header and opens the event
// stream of the page's slot (uplance-email/desktop, src-tauri). It has one
// window, so "open in a new tab" is left out there. import.meta.env is
// missing outside Vite.
function desktopBuild(): boolean {
  try {
    return import.meta.env?.VITE_DESKTOP === "1";
  } catch {
    return false;
  }
}

/** The desktop app: one window, no tabs. */
export const desktopApp = desktopBuild();

/** A slot number from text ("0" to "4"), else null. */
export function parseSlot(v: unknown): number | null {
  return typeof v === "string" && /^[0-4]$/.test(v) ? Number(v) : null;
}

function read(store: () => Storage, key: string): number | null {
  try {
    return parseSlot(store().getItem(key));
  } catch {
    return null;
  }
}

function write(store: () => Storage, key: string, value: number | null): void {
  try {
    if (value === null) store().removeItem(key);
    else store().setItem(key, String(value));
  } catch {
    // storage off: the page still knows its slot; a reload starts again
  }
}

const session = () => sessionStorage;
const local = () => localStorage;

/** The slot a page loaded at href starts in (and remembers it for the tab). Exported for the tests. */
export function startSlot(href: string | null): number {
  let fromUrl: number | null = null;
  if (href) {
    try {
      fromUrl = parseSlot(new URL(href).searchParams.get(ACCOUNT_PARAM));
    } catch {
      // no URL: no parameter
    }
  }
  const s = fromUrl ?? read(session, TAB_KEY) ?? read(local, LAST_KEY) ?? 0;
  write(session, TAB_KEY, s);
  write(local, LAST_KEY, s);
  return s;
}

function pageHref(): string | null {
  try {
    return typeof location === "undefined" ? null : location.href;
  } catch {
    return null;
  }
}

let slot = startSlot(pageHref());

// ?account=<n> has done its job: the address bar keeps the plain URL (a copied
// link opens in whatever account the other tab uses).
try {
  if (typeof location !== "undefined" && typeof history !== "undefined") {
    const u = new URL(location.href);
    if (u.searchParams.has(ACCOUNT_PARAM)) {
      u.searchParams.delete(ACCOUNT_PARAM);
      history.replaceState(history.state, "", u.pathname + u.search + u.hash);
    }
  }
} catch {
  // not in a browser
}

/** The slot this page acts as. */
export function accountSlot(): number {
  return slot;
}

/** For the tests only: act as another slot without loading a page. */
export function setSlotForTests(n: number): void {
  slot = n;
}

/** The headers that name this page's slot (for the few requests made without @/api). */
export function accountHeaders(): Record<string, string> {
  return { [ACCOUNT_HEADER]: String(slot) };
}

/**
 * One of our URLs with this page's slot as a query parameter: for links and
 * sources the browser fetches itself (downloads, images, the event stream),
 * which carry no header. Always named, also slot 0: team pages refuse a
 * request that names no account while several are signed in.
 */
export function withAccount(url: string): string {
  const hash = url.indexOf("#");
  const base = hash < 0 ? url : url.slice(0, hash);
  const frag = hash < 0 ? "" : url.slice(hash);
  if (new RegExp(`[?&]${ACCOUNT_QUERY}=`).test(base)) return url;
  const sep = base.includes("?") ? (base.endsWith("?") || base.endsWith("&") ? "" : "&") : "?";
  return `${base}${sep}${ACCOUNT_QUERY}=${slot}${frag}`;
}

/**
 * Whether an answer came from this page's account: the server names the slot
 * it used. A missing name is fine (not one of our API routes); another slot
 * means something in between dropped the header, and the answer belongs to
 * another account.
 */
export function answeredBySlot(res: { headers: { get(name: string): string | null } }): boolean {
  const echoed = res.headers.get(ACCOUNT_HEADER);
  return echoed === null || echoed === String(slot);
}

/** The lowest slot not in use, or null when every slot is. */
export function freeSlot(used: number[]): number | null {
  for (let i = 0; i < MAX_ACCOUNTS; i++) if (!used.includes(i)) return i;
  return null;
}

/** The slot this tab came from when it went to add an account (for Cancel), or null. */
export function previousSlot(): number | null {
  return read(session, PREV_KEY);
}

/**
 * Loads path in another slot (a full page load: see above). remember: the
 * slot to go back to from the sign-in page (adding an account).
 */
export function switchAccount(to: number, path: string, remember = false): void {
  write(session, PREV_KEY, remember ? slot : null);
  write(session, TAB_KEY, to);
  write(local, LAST_KEY, to);
  location.assign(path);
}

/** A URL that opens path in slot n in a new tab. */
export function accountHref(n: number, path: string): string {
  const [p, frag = ""] = path.split("#", 2);
  return `${p}${p.includes("?") ? "&" : "?"}${ACCOUNT_PARAM}=${n}${frag ? "#" + frag : ""}`;
}

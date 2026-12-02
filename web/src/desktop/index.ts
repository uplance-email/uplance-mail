// What only the desktop app (VITE_DESKTOP build) does in the page, started
// from main.tsx: system notifications for new mail, opening the paths the
// Rust side asks for (mailto: links, the tray) and locking the mailbox after
// a while in the tray. Loaded as its own chunk, never in the web app.

import { api, subscribeEvents, type ServerEvent } from "@/api";
import { getKeyring, requestUnlock } from "@/crypto/keys";
import { forgetKeys } from "@/crypto/unlock";
import { invoke, listen } from "./bridge";

type Prefs = { privacy: "full" | "private"; mail: boolean };

let prefs: { value: Prefs | null; at: number } = { value: null, at: 0 };

/** The user's notification settings (Settings -> Notifications), read at most every five minutes. */
async function notifyPrefs(): Promise<Prefs | null> {
  if (Date.now() - prefs.at < 5 * 60_000) return prefs.value;
  try {
    const info = await api.get<{ prefs: Prefs }>("/api/notifications/push");
    prefs = { value: info.prefs, at: Date.now() };
  } catch {
    prefs = { value: null, at: Date.now() };
  }
  return prefs.value;
}

const en = () => document.documentElement.lang === "en";
const newMessage = () => (en() ? "New message" : "Neue Nachricht");
const newMessages = (n: number) => (en() ? `${n} new messages` : `${n} neue Nachrichten`);

/** More new mails than this at once become one summary notification. */
const MAX_SINGLE = 3;
/** How long to wait for more message.added events before looking (and at most). */
const SETTLE_MS = 1500, MAX_WAIT_MS = 5000;

const pending = new Set<number>();
let settle: ReturnType<typeof setTimeout> | undefined;
let firstAt = 0;

/**
 * message.added while the window is not in front: collected, so a burst of
 * new mail (a sync, a mailing list) costs one inbox request instead of one
 * per message.
 */
function onEvent(ev: ServerEvent): void {
  if (ev.type !== "message.added" || !ev.messageId) return;
  if (document.visibilityState === "visible" && document.hasFocus()) return;
  pending.add(ev.messageId);
  if (!firstAt) firstAt = Date.now();
  clearTimeout(settle);
  settle = setTimeout(() => void flush().catch(() => {}), Math.max(0, Math.min(SETTLE_MS, firstAt + MAX_WAIT_MS - Date.now())));
}

/**
 * New unseen mail in the inbox: a system notification each, or one summary
 * for many. Sender and subject only with the "full" privacy setting (like
 * Web Push, internal/notify); the subject of sealed mail is decrypted here,
 * with the keys of this window, never by the server.
 */
async function flush(): Promise<void> {
  const ids = new Set(pending);
  pending.clear();
  firstAt = 0;
  if (document.visibilityState === "visible" && document.hasFocus()) return;
  const p = await notifyPrefs();
  if (!p?.mail) return;
  const [{ mailApi }, sealed] = await Promise.all([import("@/features/mail/api"), import("@/features/mail/sealed")]);
  const page = await mailApi.list("inbox", null, 20).catch(() => null);
  const fresh = page?.items.filter(x => ids.has(x.id) && !x.seen) ?? [];
  if (fresh.length === 0) return;
  if (fresh.length > MAX_SINGLE) {
    await invoke("notify", { title: newMessages(fresh.length), body: "", path: "/mail/inbox" }).catch(() => {});
    return;
  }
  if (p.privacy === "full") await sealed.requestMetas(fresh.filter(m => m.sealed)).catch(() => {});
  for (const m of fresh) {
    let title = newMessage();
    let body = "";
    if (p.privacy === "full") {
      const from = m.from[0];
      title = from ? (from.name?.trim() || from.email) : title;
      if (m.sealed) {
        if (sealed.sealedState(m) === "plain") body = sealed.withMeta(m).subject;
      } else {
        body = m.subject;
      }
      if (!body.trim()) body = newMessage();
    }
    await invoke("notify", { title, body, path: `/mail/inbox/${m.id}` }).catch(() => {});
  }
}

/** Goes to an in-app path the Rust side asks for (BrowserRouter follows popstate). */
function go(path: string): void {
  if (!path.startsWith("/") || path.startsWith("//")) return;
  window.history.pushState(null, "", path);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

/** Locked from the tray while this page held keys: ask for them when it is back. */
let askOnReturn = false;

/**
 * The window sat hidden in the tray for a while (src-tauri/src/tray.rs):
 * the keys go, as when a browser tab closes. The session stays, so
 * notifications go on (without the subject of sealed mail).
 */
function lock(): void {
  if (getKeyring()) askOnReturn = true;
  void forgetKeys(false, true); // every account's reload key in this window, not only the one shown
}

/** The window is shown again after a lock: the unlock dialog asks for the password. */
function back(): void {
  if (!askOnReturn || document.visibilityState !== "visible") return;
  askOnReturn = false;
  if (!getKeyring()) void requestUnlock().catch(() => false);
}

export function startDesktop(): void {
  subscribeEvents(onEvent, ["message.added"]);
  void listen<string>("uplance:open", go);
  void listen<null>("uplance:lock", lock);
  document.addEventListener("visibilitychange", back);
  window.addEventListener("focus", back);
}

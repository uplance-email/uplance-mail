// Uplance Mail service worker: shows Web Push notifications and opens the
// right page when one is clicked. Owner: the notify feature
// (internal/notify). It talks only to our own origin; pushes arrive from the
// browser's push service. No caching: the app stays online-only.
//
// Payload (internal/notify pushPayload): {title, body?, url, tag?, kind, acct?}.
// acct is an opaque tag of the account the push is for (several accounts in
// one browser, docs/ARCHITECTURE.md 5i); the payload is encrypted for this
// browser (RFC 8291), the push service sees none of it.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));

self.addEventListener("push", event => {
  let p = {};
  try { p = event.data ? event.data.json() : {}; } catch { p = { title: event.data ? event.data.text() : "" }; }
  const title = p.title || "Uplance Mail";
  const url = typeof p.url === "string" && p.url.startsWith("/") && !p.url.startsWith("//") ? p.url : "/";
  event.waitUntil(self.registration.showNotification(title, {
    body: p.body || "",
    tag: p.tag || undefined,
    icon: "/icon-192.png",
    badge: "/favicon-32.png",
    data: { url, acct: typeof p.acct === "string" ? p.acct : "" },
  }));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const data = event.notification.data || {};
  const path = data.url || "/";
  event.waitUntil((async () => {
    const target = new URL(await accountPath(path, data.acct), self.location.origin).href;
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    // Prefer a tab already on that page, then any tab of ours.
    const same = wins.find(w => w.url === target);
    if (same) return same.focus();
    for (const w of wins) {
      if (new URL(w.url).origin !== self.location.origin) continue;
      try {
        const focused = await w.focus();
        if ("navigate" in focused) return await focused.navigate(target);
        return focused;
      } catch { /* not navigable: open a new one */ }
    }
    return self.clients.openWindow(target);
  })());
});

// The push service rotated or expired our subscription: subscribe again
// with the server's key and tell the server (session cookie + CSRF token).
self.addEventListener("pushsubscriptionchange", event => {
  event.waitUntil((async () => {
    try {
      const old = event.oldSubscription;
      const me = await fetch("/api/me", { credentials: "same-origin" });
      if (!me.ok) return;
      const { csrfToken } = await me.json();
      const post = (path, body) => fetch(path, {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        body: JSON.stringify(body),
      });
      if (old) await post("/api/notifications/push/unsubscribe", { endpoint: old.endpoint });
      let sub = event.newSubscription;
      if (!sub) {
        const k = await fetch("/api/notifications/push/key", { credentials: "same-origin" });
        if (!k.ok) return;
        const { publicKey } = await k.json();
        sub = await self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64ToBytes(publicKey) });
      }
      const j = sub.toJSON();
      await post("/api/notifications/push/subscriptions", { endpoint: j.endpoint, keys: j.keys, label: "" });
    } catch { /* the settings page re-subscribes next time */ }
  })());
});

// The page for a click in the account the push is for: the browser slot
// that holds it (?account=<slot>, web/src/api/account.ts), else the sign-in
// page in a free slot, going on to the page afterwards. Without a tag, or
// when the list cannot be read, the page as it is.
async function accountPath(path, acct) {
  if (typeof acct !== "string" || !acct) return path;
  try {
    const r = await fetch("/api/auth/accounts", { credentials: "same-origin", headers: { Accept: "application/json" } });
    if (!r.ok) return path;
    const list = await r.json();
    const accounts = Array.isArray(list && list.accounts) ? list.accounts : [];
    const hit = accounts.find(a => a && a.pushTag === acct);
    if (hit) return path + (path.includes("?") ? "&" : "?") + "account=" + hit.slot;
    const used = new Set(accounts.map(a => a && a.slot));
    let free = 0;
    while (used.has(free)) free++;
    if (free >= 5) return path;
    return "/login?account=" + free + "&next=" + encodeURIComponent(path);
  } catch {
    return path;
  }
}

function b64ToBytes(s) {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const raw = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

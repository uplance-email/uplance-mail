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
    data: { url, acct: typeof p.acct === "string" && /^[A-Za-z0-9_-]{8,64}$/.test(p.acct) ? p.acct : "" },
  }));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const data = event.notification.data || {};
  const path = data.url || "/";
  event.waitUntil((async () => {
    // The page finds the slot holding the push's account itself (?for=, web/src/api/account.ts).
    const target = new URL(data.acct ? path + (path.includes("?") ? "&" : "?") + "for=" + data.acct : path, self.location.origin).href;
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
      // Only for the account that owns the subscription (several accounts, ownerSlot).
      const slot = await ownerSlot();
      if (slot === null) return;
      const acct = { "X-Uplance-Account": slot };
      const me = await fetch("/api/me", { credentials: "same-origin", headers: acct });
      if (!me.ok || me.headers.get("X-Uplance-Account") !== slot) return;
      const { csrfToken } = await me.json();
      const post = (path, body) => fetch(path, {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken, ...acct },
        body: JSON.stringify(body),
      });
      if (old) await post("/api/notifications/push/unsubscribe", { endpoint: old.endpoint });
      let sub = event.newSubscription;
      if (!sub) {
        const k = await fetch("/api/notifications/push/key", { credentials: "same-origin", headers: acct });
        if (!k.ok) return;
        const { publicKey } = await k.json();
        sub = await self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64ToBytes(publicKey) });
      }
      const j = sub.toJSON();
      await post("/api/notifications/push/subscriptions", { endpoint: j.endpoint, keys: j.keys, label: "" });
    } catch { /* the settings page re-subscribes next time */ }
  })());
});

// The account slot of this browser that owns the push subscription: the
// owner's push tag, kept by the app when it registered the subscription
// (web/src/api/session.tsx rememberPushOwner), looked up among the slots.
// Without a remembered owner, the one account signed in, if exactly one.
// null when unknown: nothing is registered then (never for another account).
async function ownerSlot() {
  let tag = "";
  try {
    const c = await caches.open("uplance-push");
    const r = await c.match("/push-owner");
    if (r) tag = (await r.text()).trim();
  } catch { /* no Cache Storage */ }
  const res = await fetch("/api/auth/accounts", { credentials: "same-origin", headers: { Accept: "application/json" } });
  if (!res.ok) return null;
  const list = await res.json();
  const accounts = Array.isArray(list && list.accounts) ? list.accounts : [];
  const hit = tag ? accounts.find(a => a && a.pushTag === tag) : accounts.length === 1 ? accounts[0] : null;
  return hit && Number.isInteger(hit.slot) ? String(hit.slot) : null;
}

function b64ToBytes(s) {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const raw = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

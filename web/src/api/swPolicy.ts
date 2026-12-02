// When this browser keeps our service worker (/sw.js). It only shows Web
// Push notifications (web/public/sw.js, no caching), so it is registered
// only when push needs it: when the user turns push on
// (features/settings/notifications/push.ts), or to refresh the
// registration of a browser that already has a push subscription. Visitors
// of the public pages and signed-in users without push get none (§ 25
// TDDDG: no storage on the device that is not needed). A registration
// without a subscription is removed: at sign-out, and when the app finds
// one left behind by an earlier version that registered it for everyone.
//
// No imports: web/scripts/mail-check.mjs runs it directly.

export type SwState = {
  /** A service worker registration for "/" exists. */
  registered: boolean;
  /** That registration has a push subscription. */
  subscribed: boolean;
};

/** "keep": leave it; "update": register again (fetch a new sw.js); "remove": unregister. */
export type SwAction = "keep" | "update" | "remove";

/**
 * What to do with the registration. moment: "load" (app start or sign-in,
 * signed in), "anonymous" (app start signed out, a public page), "signout"
 * (right after sign-out ended this browser's push subscription).
 */
export function swAction(moment: "load" | "anonymous" | "signout", s: SwState): SwAction {
  if (!s.registered) return "keep";
  if (!s.subscribed) return "remove";
  // A subscription: push stays working. Signed in, refresh the worker;
  // signed out (another account's push in this browser was ended at its
  // sign-out, so this one is still wanted) leave it alone.
  return moment === "load" ? "update" : "keep";
}

// Keeps or removes this browser's service worker registration as
// swPolicy.ts decides. Registering happens only where push is turned on
// (features/settings/notifications/push.ts).

import { swAction } from "./swPolicy";

export async function tidyServiceWorker(moment: "load" | "anonymous" | "signout"): Promise<void> {
  // The desktop app has no service worker and no Web Push (it notifies natively).
  if (import.meta.env.VITE_DESKTOP === "1") return;
  if (!window.isSecureContext || !("serviceWorker" in navigator)) return;
  const reg = await navigator.serviceWorker.getRegistration("/");
  const sub = reg && "pushManager" in reg ? await reg.pushManager.getSubscription() : null;
  switch (swAction(moment, { registered: !!reg, subscribed: !!sub })) {
    case "remove":
      await reg?.unregister();
      break;
    case "update":
      await reg?.update();
      break;
  }
}

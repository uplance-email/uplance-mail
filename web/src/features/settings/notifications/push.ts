// Browser side of Web Push: the service worker registration and this
// device's PushSubscription. Mirrors internal/notify.

import { api } from "@/api";
import { setPushBound } from "@/api/session";
import { t } from "../i18n";

export type Prefs = { privacy: "full" | "private"; mail: boolean; alerts: boolean };
export type Device = { id: number; label: string; service: string; endpoint: string; createdAt: string; lastUsedAt: string | null };
export type PushInfo = { publicKey: string; available: boolean; prefs: Prefs; devices: Device[] };
export type PushResult = { sent: number; failed: number; removed: number };

export function pushSupported(): boolean {
  if (import.meta.env.VITE_DESKTOP === "1") return false; // the desktop app notifies natively
  return window.isSecureContext && "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
}

function keyBytes(b64: string): Uint8Array<ArrayBuffer> {
  const pad = "=".repeat((4 - (b64.length % 4)) % 4);
  const raw = atob((b64 + pad).replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(new ArrayBuffer(raw.length));
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

async function registration(): Promise<ServiceWorkerRegistration> {
  const existing = await navigator.serviceWorker.getRegistration("/");
  if (!existing) await navigator.serviceWorker.register("/sw.js", { scope: "/" });
  return navigator.serviceWorker.ready;
}

/** This browser's current subscription, if any. */
export async function currentSubscription(): Promise<PushSubscription | null> {
  if (!pushSupported()) return null;
  const reg = await navigator.serviceWorker.getRegistration("/");
  return reg ? reg.pushManager.getSubscription() : null;
}

/** Asks for permission, subscribes with the server's key and registers the device. */
export async function enablePush(publicKey: string, label: string): Promise<Device> {
  const perm = await Notification.requestPermission();
  if (perm !== "granted") throw new Error(perm === "denied" ? t("push.blocked") : t("push.notAllowed"));
  const reg = await registration();
  let sub = await reg.pushManager.getSubscription();
  // A subscription made with another key (e.g. a reset server) cannot be used.
  if (sub && sub.options.applicationServerKey) {
    const have = new Uint8Array(sub.options.applicationServerKey);
    const want = keyBytes(publicKey);
    if (have.length !== want.length || have.some((b, i) => b !== want[i])) { await sub.unsubscribe(); sub = null; }
  }
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(publicKey) });
  const j = sub.toJSON();
  const dev = await api.post<Device>("/api/notifications/push/subscriptions", { endpoint: j.endpoint, keys: j.keys, label });
  setPushBound(true);
  return dev;
}

/** Unsubscribes this browser and forgets it on the server. */
export async function disablePush(): Promise<void> {
  setPushBound(false);
  const sub = await currentSubscription();
  if (!sub) return;
  await api.post("/api/notifications/push/unsubscribe", { endpoint: sub.endpoint });
  await sub.unsubscribe();
}

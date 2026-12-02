// Pre-audit fixes review F1: a lying server says authVersion 1 in its
// session answer; the unlock dialog must still never send the password (or
// the recovery key) itself. It goes through unlock.ts, which decides from
// the key material and refuses (desktop) or asks in the app's dialog.

import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionProvider } from "@/api/session";
import { Providers } from "@/components/providers";
import { UnlockProvider, unlockMailbox } from "./UnlockDialog";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) { this.setAttribute("open", ""); };
HTMLDialogElement.prototype.close = function (this: HTMLDialogElement) { this.removeAttribute("open"); };

const PASSWORD = "correct horse battery staple";
const RECOVERY = "ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567";
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const kdf = { alg: "argon2id", t: 3, m: 65536, p: 1 };

/** The server: the session says v1, the key material says v1 too. */
function lyingServer(): string[] {
  const bodies: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (path: string, init: RequestInit = {}) => {
    if (init.body) bodies.push(`${path} ${String(init.body)}`);
    const user = { id: 7, email: "alice@uplance.email", displayName: "A", authVersion: 1, role: "user", permissions: [] };
    if (path === "/api/session" || path === "/api/me") return json(200, { user, csrfToken: "t" });
    if (path === "/api/keys/slots") {
      return json(200, { userId: 7, version: 1, salt: btoa("0123456789abcdef"), kdf, slots: [], recovery: [], privateKeys: [], needsSetup: false, nextGeneration: 1 });
    }
    if (path === "/api/keys/unlock") return json(200, { unlocked: true });
    return json(404, { error: { code: "not_found", message: "x" } });
  }));
  return bodies;
}

async function typeAndSubmit(secret: string, recovery: boolean) {
  const div = document.createElement("div");
  document.body.appendChild(div);
  const root = createRoot(div);
  await act(async () => {
    root.render(<Providers><SessionProvider><UnlockProvider /></SessionProvider></Providers>);
  });
  await act(async () => { await new Promise(r => setTimeout(r, 50)); });
  let opened!: Promise<boolean>;
  await act(async () => { opened = unlockMailbox(); });
  if (recovery) {
    const toggle = [...div.ownerDocument.querySelectorAll("button")].find(b => /recovery|wiederherstellung/i.test(b.textContent ?? ""));
    expect(toggle).toBeTruthy();
    await act(async () => { toggle!.click(); });
  }
  const input = (recovery
    ? document.querySelector("input.mono")
    : document.querySelector('input[type="password"]')) as HTMLInputElement;
  expect(input).toBeTruthy();
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, secret);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await act(async () => {
    (input.form as HTMLFormElement).requestSubmit();
    await new Promise(r => setTimeout(r, 200));
  });
  return { root, div, opened };
}

describe("the unlock dialog never sends a secret itself (review F1)", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    localStorage.clear();
    document.body.innerHTML = "";
  });

  it("desktop build, browser that saw v2: the password is not sent", async () => {
    vi.stubEnv("VITE_DESKTOP", "1");
    localStorage.setItem("uplance.v2.any", "1");
    const bodies = lyingServer();
    const native = vi.fn(() => true);
    vi.stubGlobal("confirm", native);
    const { root } = await typeAndSubmit(PASSWORD, false);
    expect(native).not.toHaveBeenCalled();
    expect(bodies.some(b => b.includes(PASSWORD))).toBe(false);
    expect(bodies.some(b => b.startsWith("/api/keys/unlock"))).toBe(false);
    act(() => root.unmount());
  }, 30_000);

  it("web build, empty profile: the recovery key is never sent", async () => {
    const bodies = lyingServer();
    const { root } = await typeAndSubmit(RECOVERY, true);
    expect(bodies.some(b => b.includes("ABCD"))).toBe(false);
    expect(bodies.some(b => b.startsWith("/api/keys/unlock"))).toBe(false);
    act(() => root.unmount());
  }, 30_000);
});

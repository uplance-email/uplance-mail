// Pre-audit H1: a lying server answers 409 password_required to a v2
// sign-in (or v1 key material to a signed-in tab) to make the page send the
// plaintext password. The web app must ask every time, in an empty profile
// too; the desktop app must never send it.

import { beforeEach, describe, expect, it, vi } from "vitest";
import { setConfirmer, type ConfirmRequest } from "./keys";
import { setTabUser, signIn, credential } from "./unlock";

/** The in-app dialog, answered by fn (unlock.ts asks through requestConfirm). */
const answer = (fn: (r: ConfirmRequest) => boolean) => setConfirmer(async r => fn(r));

const PASSWORD = "correct horse battery staple";
const kdf = { alg: "argon2id", t: 3, m: 65536, p: 1 };

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** A server that wants the password: login is 409 until a password comes, slots claim v1. */
function lyingServer(): Record<string, unknown>[] {
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal("fetch", vi.fn(async (path: string, init: RequestInit = {}) => {
    const b = init.body ? JSON.parse(String(init.body)) as Record<string, unknown> : {};
    bodies.push(b);
    if (path === "/api/auth/prelogin") return json(200, { version: 2, salt: btoa("0123456789abcdef"), kdf });
    if (path === "/api/auth/login") {
      if (!b.password) return json(409, { error: { code: "password_required", message: "x" } });
      return json(200, { needsSecondFactor: true });
    }
    if (path === "/api/keys/slots") {
      return json(200, { userId: 7, version: 1, salt: btoa("0123456789abcdef"), kdf, slots: [], recovery: [], privateKeys: [], needsSetup: false, nextGeneration: 1 });
    }
    return json(404, { error: { code: "not_found", message: "x" } });
  }));
  return bodies;
}

const passwordSent = (bodies: Record<string, unknown>[]) => bodies.some(b => JSON.stringify(b).includes(PASSWORD));

describe("v1 downgrade by a lying server (pre-audit H1)", () => {
  beforeEach(() => {
    localStorage.clear();
    setTabUser(null);
    setConfirmer(null);
  });

  it("without the app's dialog (and whatever window.confirm says) nothing is sent", async () => {
    const bodies = lyingServer();
    const native = vi.fn(() => true);
    vi.stubGlobal("confirm", native);
    await expect(signIn("erin@uplance.email", PASSWORD)).rejects.toThrow();
    expect(native).not.toHaveBeenCalled();
    expect(passwordSent(bodies)).toBe(false);
  }, 60_000);

  it("an empty profile asks with a warning, and Cancel sends nothing", async () => {
    const bodies = lyingServer();
    const confirm = vi.fn(() => false);
    answer(confirm);
    await expect(signIn("alice@uplance.email", PASSWORD)).rejects.toThrow();
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(passwordSent(bodies)).toBe(false);
  }, 60_000);

  it("an account really on v1 still switches once the user confirmed", async () => {
    const bodies = lyingServer();
    answer(vi.fn(() => true));
    await signIn("bob@uplance.email", PASSWORD);
    expect(passwordSent(bodies)).toBe(true);
  }, 60_000);

  it("a browser that saw v2 for this login refuses without asking", async () => {
    const bodies = lyingServer();
    const confirm = vi.fn(() => true);
    answer(confirm);
    // The first sign-in of this login is taken on v2 (an honest server).
    vi.stubGlobal("fetch", vi.fn(async (path: string) => path === "/api/auth/prelogin"
      ? json(200, { version: 2, salt: btoa("0123456789abcdef"), kdf })
      : json(200, { needsSecondFactor: true })));
    await signIn("carol@uplance.email", PASSWORD);
    const later = lyingServer();
    await expect(signIn("carol@uplance.email", PASSWORD)).rejects.toThrow();
    expect(confirm).not.toHaveBeenCalled();
    expect(passwordSent(bodies) || passwordSent(later)).toBe(false);
  }, 60_000);

  it("the desktop app never sends the password, not even after a confirm", async () => {
    vi.stubEnv("VITE_DESKTOP", "1");
    try {
      const bodies = lyingServer();
      const confirm = vi.fn(() => true);
      answer(confirm);
      await expect(signIn("dave@uplance.email", PASSWORD)).rejects.toThrow(/desktop/i);
      setTabUser({ id: 7, authVersion: 1 });
      await expect(credential(PASSWORD)).rejects.toThrow(/desktop/i);
      expect(confirm).not.toHaveBeenCalled();
      expect(passwordSent(bodies)).toBe(false);
    } finally {
      vi.unstubAllEnvs();
    }
  }, 60_000);

  it("v1 material in a signed-in web tab asks before the password goes", async () => {
    const bodies = lyingServer();
    const confirm = vi.fn(() => false);
    answer(confirm);
    setTabUser({ id: 7, authVersion: 1 });
    await expect(credential(PASSWORD)).rejects.toThrow();
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(passwordSent(bodies)).toBe(false);
  }, 60_000);
});

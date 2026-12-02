// Pre-audit L2: the address a new key certifies comes from the server. The
// browser makes the key only for the address the user typed, or after the
// user confirmed the address shown.

import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SessionInfo } from "@/api/session";
import { t as tAuth } from "@/features/auth/i18n";
import { keySetupProblem } from "@/features/keys/keyFailure";
import { setConfirmer, type ConfirmRequest } from "./keys";
import { setTabUser, signIn, strictAddress } from "./unlock";

const answer = (fn: (r: ConfirmRequest) => boolean) => setConfirmer(async r => fn(r));

const kdf = { alg: "argon2id", t: 3, m: 65536, p: 1 };
const salt = btoa("0123456789abcdef");

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** A server whose sign-in answer says a key is due for serverEmail. */
function server(serverEmail: string): string[] {
  const paths: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (path: string) => {
    paths.push(path);
    if (path === "/api/auth/prelogin") return json(200, { version: 2, salt, kdf });
    if (path === "/api/auth/login") {
      return json(200, {
        csrfToken: "t", user: { id: 7, email: serverEmail, authVersion: 2 },
        keys: { userId: 7, version: 2, salt, kdf, slots: [], recovery: [], privateKeys: [], needsSetup: true, nextGeneration: 1 },
      });
    }
    return json(500, { error: { code: "test", message: "not in this test" } });
  }));
  return paths;
}

const warned: string[] = [];

describe("the address a new key certifies (pre-audit L2)", () => {
  beforeEach(() => {
    warned.length = 0;
    localStorage.clear();
    setTabUser(null);
    vi.spyOn(console, "warn").mockImplementation((...a: unknown[]) => { warned.push(a.map(String).join(" ")); });
  });

  it("signing in with the account number: the user confirms the address, Cancel makes no key", async () => {
    const paths = server("alias@uplance.email");
    const confirm = vi.fn(() => false);
    answer(confirm);
    await signIn("1234 5678 9012", "correct horse battery staple");
    expect(confirm).toHaveBeenCalledTimes(1);
    expect((confirm.mock.calls[0] as unknown as [ConfirmRequest])[0].body).toContain("alias@uplance.email");
    expect(paths).not.toContain("/api/keys/setup");
  }, 60_000);

  it("signing in with the address the server names: no question", async () => {
    server("alice@uplance.email");
    const confirm = vi.fn(() => false);
    answer(confirm);
    await signIn("Alice@Uplance.email", "correct horse battery staple");
    expect(confirm).not.toHaveBeenCalled();
    // The key is made (OpenPGP.js cannot generate under jsdom, so it stops
    // there), never refused for the address.
    expect(warned.join("\n")).not.toContain(tAuth("keys.addressRefused"));
  }, 60_000);

  it("signing in with one address while the server names another: asked", async () => {
    const paths = server("ceo@uplance.email");
    const confirm = vi.fn(() => false);
    answer(confirm);
    const r = await signIn("alice@uplance.email", "correct horse battery staple");
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(paths).not.toContain("/api/keys/setup");
    // The sign-in goes on, and the next screen can say why there is no key (C4).
    expect(keySetupProblem((r as SessionInfo).keyError)).toBe(tAuth("keys.addressRefused"));
  }, 60_000);

  // Review F7: the server's string is checked strictly, and only that
  // checked value would be certified.
  it("a look-alike of the typed address (Kelvin sign) is refused without a question", async () => {
    const paths = server("alicK@uplance.email");
    const confirm = vi.fn(() => true);
    answer(confirm);
    await signIn("alick@uplance.email", "correct horse battery staple");
    expect(confirm).not.toHaveBeenCalled();
    expect(paths).not.toContain("/api/keys/setup");
    expect(warned.join("\n")).toContain(tAuth("keys.addressRefused"));
  }, 60_000);

  it("an address with a line break is refused", async () => {
    const paths = server("alice@uplance.email\nAlso: confirm this");
    const confirm = vi.fn(() => true);
    answer(confirm);
    await signIn("1234 5678 9012", "correct horse battery staple");
    expect(confirm).not.toHaveBeenCalled();
    expect(paths).not.toContain("/api/keys/setup");
  }, 60_000);
});

describe("strictAddress", () => {
  it("takes plain ASCII addresses only", () => {
    expect(strictAddress("Alice@Uplance.Email")).toBe("alice@uplance.email");
    for (const bad of ["alicK@uplance.email", "alice@uplance.email ", " alice@x.de", "a\n@x.de", "a@b", "a..b@x.de", "a@x..de", "ä@x.de", "a b@x.de", ""]) {
      expect(strictAddress(bad), bad).toBeNull();
    }
  });
});

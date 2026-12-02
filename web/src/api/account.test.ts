// Several accounts in one browser (api/account.ts): a page acts as one
// account slot, every request names it, an answer from another slot is
// refused, and what outlives the page is kept apart per account.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ACCOUNT_HEADER, ACCOUNT_PARAM, accountHref, answeredBySlot, freeSlot, setSlotForTests, startSlot, withAccount } from "./account";
import { api, fetchAs, isApiError } from "./client";
import { b64, randomBytes, sealClientBox } from "@/crypto/kdf";
import { getKeyring } from "@/crypto/keys";
import { forgetKeys, restoreKeys, setTabUser } from "@/crypto/unlock";

const json = (status: number, body: unknown, slot?: string) => {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (slot !== undefined) headers[ACCOUNT_HEADER] = slot;
  return new Response(JSON.stringify(body), { status, headers });
};

type Seen = { path: string; slot: string | null };

/** A server holding one session per slot: it answers as the slot the request names (or 0), like httpapi. */
function server(users: Record<string, { id: number }>, override?: (path: string, slot: string) => Response | null): Seen[] {
  const seen: Seen[] = [];
  vi.stubGlobal("fetch", vi.fn(async (path: string, init: RequestInit = {}) => {
    const slot = new Headers(init.headers).get(ACCOUNT_HEADER);
    seen.push({ path, slot });
    const used = slot ?? "0";
    const o = override?.(path, used);
    if (o) return o;
    const u = users[used];
    if (path === "/api/me" || path === "/api/session") {
      return u ? json(200, { user: { id: u.id }, csrfToken: "csrf-" + used }, used) : json(401, { error: { code: "unauthorized", message: "x" } }, used);
    }
    return json(404, { error: { code: "not_found", message: "x" } }, used);
  }));
  return seen;
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  setTabUser(null);
});

afterEach(() => setSlotForTests(0));

describe("the page's slot", () => {
  it("comes from an app-made ?account=, else the tab, else the browser's last, else 0", () => {
    expect(startSlot("http://localhost/mail")).toBe(0);
    localStorage.setItem("uplance.account.last", "3");
    sessionStorage.clear();
    expect(startSlot("http://localhost/mail")).toBe(3);
    sessionStorage.setItem("uplance.account", "2");
    expect(startSlot("http://localhost/mail")).toBe(2);
    const href = "http://localhost" + accountHref(4, "/mail");
    expect(startSlot(href)).toBe(4);
    // remembered for the tab (a reload stays), never as the browser's default
    expect(sessionStorage.getItem("uplance.account")).toBe("4");
    expect(localStorage.getItem("uplance.account.last")).toBe("2");
    // the nonce is used up
    sessionStorage.setItem("uplance.account", "1");
    expect(startSlot(href)).toBe(1);
  });

  it("ignores ?account= from elsewhere (review L5): no nonce, a made-up one, another slot's", () => {
    sessionStorage.setItem("uplance.account", "1");
    localStorage.setItem("uplance.account.last", "1");
    expect(startSlot(`http://localhost/mail?${ACCOUNT_PARAM}=4`)).toBe(1);
    expect(startSlot(`http://localhost/mail?${ACCOUNT_PARAM}=4.0123456789abcdef0123456789abcdef`)).toBe(1);
    const real = new URL("http://localhost" + accountHref(3, "/mail")).searchParams.get(ACCOUNT_PARAM) ?? "";
    expect(startSlot(`http://localhost/mail?${ACCOUNT_PARAM}=4.${real.split(".")[1]}`)).toBe(1);
    expect(localStorage.getItem("uplance.account.last")).toBe("1");
  });

  it("ignores values that are no slot", () => {
    for (const bad of ["5", "-1", "01", "x", ""]) {
      sessionStorage.clear();
      localStorage.clear();
      expect(startSlot(`http://localhost/?${ACCOUNT_PARAM}=${encodeURIComponent(bad)}`)).toBe(0);
    }
    sessionStorage.setItem("uplance.account", "9");
    expect(startSlot("http://localhost/")).toBe(0);
  });

  it("is named in links the browser follows itself", () => {
    setSlotForTests(2);
    expect(withAccount("/api/messages/1/raw")).toBe("/api/messages/1/raw?_acct=2");
    expect(withAccount("/api/contacts/export?bookId=3")).toBe("/api/contacts/export?bookId=3&_acct=2");
    expect(withAccount("/api/x?a=1#frag")).toBe("/api/x?a=1&_acct=2#frag");
    expect(withAccount("/api/x?_acct=2")).toBe("/api/x?_acct=2");
    setSlotForTests(0);
    expect(withAccount("/api/events")).toBe("/api/events?_acct=0"); // always named, also slot 0
    expect(accountHref(3, "/mail/inbox?compose=1")).toMatch(new RegExp(`^/mail/inbox\\?compose=1&${ACCOUNT_PARAM}=3\\.[0-9a-f]{32}$`));
    expect(freeSlot([0, 1, 3])).toBe(2);
    expect(freeSlot([0, 1, 2, 3, 4])).toBeNull();
  });
});

describe("requests act as the page's account only", () => {
  it("every api call names the slot, and gets that account", async () => {
    const seen = server({ "0": { id: 7 }, "1": { id: 8 } });
    setSlotForTests(1);
    const me = await api.get<{ user: { id: number } }>("/api/me");
    expect(me.user.id).toBe(8);
    await fetchAs("/api/me");
    expect(seen.every(s => s.slot === "1")).toBe(true);
  });

  it("an answer given as another slot is refused, its data never returned", async () => {
    // Something in between dropped the header: the server answered as slot 0.
    server({ "0": { id: 7 }, "1": { id: 8 } }, path => (path === "/api/me" ? json(200, { user: { id: 7 }, csrfToken: "csrf-0" }, "0") : null));
    setSlotForTests(1);
    const err = await api.get("/api/me").catch((e: unknown) => e);
    expect(isApiError(err, "account_mismatch")).toBe(true);
    await expect(fetchAs("/api/me")).rejects.toSatisfy(e => isApiError(e, "account_mismatch"));
    expect(answeredBySlot({ headers: new Headers() })).toBe(true); // not an API route: nothing to compare
  });

  it("a sign-in of an account another slot holds names that slot (header, not fields)", async () => {
    server({}, (path, slot) => {
      if (path !== "/api/auth/login") return null;
      const r = json(409, { error: { code: "account_signed_in", message: "x" } }, slot);
      r.headers.set("X-Uplance-Account-Signed-In", "1");
      return r;
    });
    setSlotForTests(2);
    const err = await api.post("/api/auth/login", {}).catch((e: unknown) => e);
    expect(isApiError(err, "account_signed_in") && err.signedInSlot).toBe(1);
  });

  it("a stale CSRF token is not refreshed from another account", async () => {
    // The POST fails with "csrf"; the refresh probe comes back as slot 0 (header dropped).
    let posts = 0;
    server({ "0": { id: 7 }, "1": { id: 8 } }, (path, slot) => {
      if (path === "/api/session") return json(200, { user: { id: 7 }, csrfToken: "csrf-0" }, "0");
      if (path === "/api/account") {
        posts++;
        return json(403, { error: { code: "csrf", message: "x" } }, slot);
      }
      return null;
    });
    setSlotForTests(1);
    await expect(api.patch("/api/account", { displayName: "x" })).rejects.toThrow();
    expect(posts).toBe(1); // not sent again with account 0's token
  });
});

describe("reload keys stay with their account", () => {
  it("signing one account out of a tab leaves the other accounts' K", async () => {
    server({});
    sessionStorage.setItem("uplance.k.7", b64(randomBytes(32)));
    sessionStorage.setItem("uplance.k.8", b64(randomBytes(32)));
    setTabUser({ id: 7, authVersion: 2 });
    await forgetKeys(false);
    expect(sessionStorage.getItem("uplance.k.7")).toBeNull();
    expect(sessionStorage.getItem("uplance.k.8")).not.toBeNull();
    await forgetKeys(false, true); // signing out of all accounts
    expect(sessionStorage.getItem("uplance.k.8")).toBeNull();
  });

  it("the sign-in page of a free slot (adding an account) leaves every account's K", async () => {
    server({});
    sessionStorage.setItem("uplance.k.7", b64(randomBytes(32)));
    sessionStorage.setItem("uplance.k.8", b64(randomBytes(32)));
    setTabUser(null); // the page's slot has no session: it never knew an account
    await forgetKeys(false);
    expect(sessionStorage.getItem("uplance.k.7")).not.toBeNull();
    expect(sessionStorage.getItem("uplance.k.8")).not.toBeNull();
  });

  it("a page of one account never adopts another account's keys", async () => {
    // Account 8's K is in this tab (it was open here before a switch) and a
    // server hands out account 8's box and material to a page of account 7.
    const k = randomBytes(32);
    sessionStorage.setItem("uplance.k.8", b64(k));
    const box = await sealClientBox(k, 8, [{ generation: 1, ak: randomBytes(32) }]);
    const kdf = { alg: "argon2id", t: 3, m: 65536, p: 1 };
    server({ "0": { id: 7 } }, path => {
      if (path === "/api/keys/client-unlock") return json(200, { box: b64(box) }, "0");
      if (path === "/api/keys/slots") {
        return json(200, { userId: 8, version: 2, salt: b64(randomBytes(16)), kdf, slots: [], recovery: [], privateKeys: [], needsSetup: false, nextGeneration: 2 }, "0");
      }
      return null;
    });
    setTabUser({ id: 7, authVersion: 2 });
    expect(await restoreKeys(8)).toBe(false);
    expect(getKeyring()).toBeNull();
  });
});

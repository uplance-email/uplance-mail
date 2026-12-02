// Pre-audit fixes review F1: the user's own secrets (account password,
// recovery key) reach the server only through crypto/unlock.ts, which decides
// from the key material and asks before any v1 path sends the password. This
// scans the app for API calls whose body names such a field anywhere else.

import { describe, expect, it } from "vitest";

// Pages that set a password for *another* account (docs/E2EE.md "Reset by
// someone else", "Account creation" with an initial password): by design,
// whoever sets it knows it, and the account is marked by_other.
const SETS_ANOTHER_ACCOUNTS_PASSWORD = new Set([
  "features/admin/UserPage.tsx",
  "features/admin/UsersPage.tsx",
  "features/domains/MailboxesTab.tsx",
]);

const FIELD = /\b(password|recoveryKey|currentPassword|newPassword|oldPassword)\b\s*[:,}]/;

// Every source file as text (Vite's glob, so no Node APIs in the app's types).
const SOURCES = import.meta.glob(["../**/*.ts", "../**/*.tsx", "!../**/*.test.ts", "!../**/*.test.tsx"], { query: "?raw", import: "default", eager: true }) as Record<string, string>;

/** The argument text of every api.post/put/patch(...) and fetch(...) call (balanced parentheses). */
function calls(src: string): string[] {
  const out: string[] = [];
  const re = /\b(?:api\.(?:post|put|patch|delete)|fetch)\s*(?:<[^>()]*>)?\s*\(/g;
  for (let m = re.exec(src); m; m = re.exec(src)) {
    let depth = 1;
    let i = re.lastIndex;
    for (; i < src.length && depth > 0; i++) {
      if (src[i] === "(") depth++;
      else if (src[i] === ")") depth--;
    }
    out.push(src.slice(re.lastIndex, i));
  }
  return out;
}

describe("no component sends the user's password or recovery key itself", () => {
  it("only crypto/unlock.ts puts them into API bodies", () => {
    const offenders: string[] = [];
    for (const [path, text] of Object.entries(SOURCES)) {
      const rel = path.startsWith("./") ? "crypto/" + path.slice(2) : path.replace(/^\.\.\//, "");
      if (rel === "crypto/unlock.ts" || SETS_ANOTHER_ACCOUNTS_PASSWORD.has(rel)) continue;
      for (const c of calls(text)) {
        if (FIELD.test(c)) offenders.push(`${rel}: ${c.slice(0, 120).replace(/\s+/g, " ")}`);
      }
    }
    expect(Object.keys(SOURCES).length).toBeGreaterThan(100);
    expect(offenders).toEqual([]);
  });

  it("finds a direct post (the check itself works)", () => {
    expect(calls(`await api.post("/api/keys/unlock", useRecovery ? { recoveryKey: secret } : { password: secret });`).some(c => FIELD.test(c))).toBe(true);
  });
});

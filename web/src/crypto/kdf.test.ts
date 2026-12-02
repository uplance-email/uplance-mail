// The pure parts of kdf.ts: the Argon2id bounds a server can ask for, and
// how typed secrets are normalised. The Go test vectors, the boxes and the
// derivations themselves are in scripts/crypto-check.mjs.

import { afterEach, describe, expect, it } from "vitest";
import {
  b64, checkKDF, KDF_CEILING, KDF_FLOOR, type KDF, legacyPasswordForm, newRecoveryKey, normalizeAppPassword,
  normalizePassword, normalizeRecoveryKey, setKDFFloorForTests, unb64, WeakKDFError,
} from "./kdf.ts";

const argon = (t: number, m: number, p: number): KDF => ({ alg: "argon2id", t, m, p });

describe("checkKDF", () => {
  afterEach(() => setKDFFloorForTests(true));

  it("accepts the floor, the ceiling and what lies between", () => {
    expect(() => checkKDF(argon(KDF_FLOOR.t, KDF_FLOOR.m, KDF_FLOOR.p))).not.toThrow();
    expect(() => checkKDF(argon(KDF_CEILING.t, KDF_CEILING.m, KDF_CEILING.p))).not.toThrow();
    expect(() => checkKDF(argon(4, 256 * 1024, 4))).not.toThrow();
  });

  it("refuses parameters a server could use to make passwords cheap to guess", () => {
    for (const k of [argon(2, 64 * 1024, 1), argon(3, 64 * 1024 - 1, 1), argon(3, 64 * 1024, 0), argon(1, 1024, 1)]) {
      expect(() => checkKDF(k), JSON.stringify(k)).toThrow(WeakKDFError);
    }
  });

  it("refuses parameters that would hang the tab", () => {
    for (const k of [argon(11, 64 * 1024, 1), argon(3, 1024 * 1024 + 1, 1), argon(3, 64 * 1024, 9)]) {
      expect(() => checkKDF(k), JSON.stringify(k)).toThrow(WeakKDFError);
    }
  });

  it("refuses non-integers, strings and other algorithms", () => {
    const bad = [
      argon(3.5, 64 * 1024, 1),
      argon(Number.NaN, 64 * 1024, 1),
      argon(Infinity, 64 * 1024, 1),
      { alg: "argon2id", t: "3", m: 65536, p: 1 } as unknown as KDF,
      { alg: "pbkdf2", t: 3, m: 65536, p: 1 } as unknown as KDF,
    ];
    for (const k of bad) expect(() => checkKDF(k), JSON.stringify(k)).toThrow(WeakKDFError);
  });

  it("lowers only the floor for tests, never the ceiling", () => {
    setKDFFloorForTests(false);
    expect(() => checkKDF(argon(1, 1024, 1))).not.toThrow();
    expect(() => checkKDF(argon(1, 1023, 1))).toThrow(WeakKDFError);
    expect(() => checkKDF(argon(11, 1024, 1))).toThrow(WeakKDFError);
  });
});

describe("account passwords", () => {
  const nfc = "café", nfd = "café";

  it("are stretched in NFC form", () => {
    expect(normalizePassword(nfd)).toBe(nfc);
    expect(normalizePassword(nfc)).toBe(nfc);
    expect(normalizePassword("  Spaces stay  ")).toBe("  Spaces stay  ");
  });

  it("have a legacy form only when typing differs from NFC", () => {
    expect(legacyPasswordForm(nfc)).toBeNull();
    expect(legacyPasswordForm("ascii")).toBeNull();
    expect(legacyPasswordForm(nfd)).toBe(nfd);
  });
});

describe("recovery keys", () => {
  it("are 32 base32 characters in eight groups of four, and read back", () => {
    for (let i = 0; i < 20; i++) {
      const k = newRecoveryKey();
      expect(k).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){7}$/);
      expect(normalizeRecoveryKey(k)).toBe(k.replaceAll("-", ""));
    }
  });

  it("forgive case, spacing and the usual misreadings (0→O, 1→I, 8→B)", () => {
    expect(normalizeRecoveryKey("abcd efgh\tijkl\nmnop-qrst\r\nuvwx 2345 6701")).toBe("ABCDEFGHIJKLMNOPQRSTUVWX234567OI");
    expect(normalizeRecoveryKey("8".repeat(32))).toBe("B".repeat(32));
  });

  it("refuse anything else", () => {
    expect(normalizeRecoveryKey("A".repeat(31))).toBeNull();
    expect(normalizeRecoveryKey("A".repeat(33))).toBeNull();
    expect(normalizeRecoveryKey("A".repeat(31) + "9")).toBeNull();
    expect(normalizeRecoveryKey("A".repeat(31) + "Ä")).toBeNull();
    expect(normalizeRecoveryKey("")).toBeNull();
  });
});

describe("app passwords", () => {
  it("lose spaces and dashes and are lower case", () => {
    expect(normalizeAppPassword("ABCD-efgh ijkl-MNOP")).toBe("abcdefghijklmnop");
  });
});

describe("base64", () => {
  it("round-trips every byte value", () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i);
    expect(unb64(b64(all))).toEqual(all);
    expect(b64(new Uint8Array())).toBe("");
  });
});

// What the reader shows of sender-chosen text: bidi controls out, and the
// real host named when a link's text shows another one (punycode look-alikes,
// user info before "@", escapes). scripts/mail-check.mjs has a few more cases.

import { describe, expect, it } from "vitest";
import { linkLabel, stripBidi, stripBidiOverrides } from "./linklabel.ts";

const RLO = "‮", LRO = "‭", PDF = "‬", RLE = "‫", LRI = "⁦", RLI = "⁧", FSI = "⁨", PDI = "⁩";
const LRM = "‎", RLM = "‏", ALM = "؜";

describe("stripBidi", () => {
  it("removes every bidi control, the marks included", () => {
    expect(stripBidi(`invoice${RLO}fdp.exe`)).toBe("invoicefdp.exe");
    expect(stripBidi(`${LRM}a${RLM}b${ALM}c${LRI}d${PDI}${RLE}e${PDF}`)).toBe("abcde");
  });

  it("leaves other text alone", () => {
    expect(stripBidi("Grüße – שלום – مرحبا")).toBe("Grüße – שלום – مرحبا");
  });
});

describe("stripBidiOverrides", () => {
  it("removes embeddings, overrides and isolates", () => {
    expect(stripBidiOverrides(`pay${RLO}gnp.evil`)).toBe("paygnp.evil");
    expect(stripBidiOverrides(`${LRO}a${PDF}${RLE}b${LRI}c${RLI}d${FSI}e${PDI}`)).toBe("abcde");
  });

  it("keeps the marks and right-to-left text", () => {
    expect(stripBidiOverrides(`שלום${LRM} world${RLM} ${ALM}مرحبا`)).toBe(`שלום${LRM} world${RLM} ${ALM}مرحبا`);
  });
});

describe("linkLabel", () => {
  const label = (shown: string, href = shown) => linkLabel(shown, new URL(href).href);

  it("shows a link as it is when the host is the one the browser opens", () => {
    expect(label("https://example.com/a?b=1#c")).toBe("https://example.com/a?b=1#c");
    expect(label("https://Example.COM:8443/x")).toBe("https://Example.COM:8443/x");
  });

  it("names the punycode host of every Unicode host, genuine ones too", () => {
    expect(label("http://例え.テスト/")).toBe("http://例え.テスト/ (xn--r8jz45g.xn--zckzah)");
  });

  it("names the punycode host of a look-alike Unicode host", () => {
    // Cyrillic а (U+0430) instead of Latin a.
    expect(label("https://аpple.com/login")).toBe("https://аpple.com/login (xn--pple-43d.com)");
    expect(label("https://pаypal.com")).toMatch(/ \(xn--[a-z0-9-]+\.com\)$/);
  });

  it("names the real host behind user info, backslashes and escapes", () => {
    expect(label("https://paypal.com@evil.test/x")).toBe("https://paypal.com@evil.test/x (evil.test)");
    // A backslash ends the host (as in the browser): this one goes to bank.test.
    expect(label("https://bank.test\\@evil.test/")).toBe("https://bank.test\\@evil.test/");
    expect(label("https://%65vil.test/")).toBe("https://%65vil.test/ (evil.test)");
  });

  it("strips bidi controls from what it shows", () => {
    expect(label(`https://example.com/${RLO}fdp.exe`, "https://example.com/fdp.exe")).toBe("https://example.com/fdp.exe");
    expect(label(`https://exa${RLO}mple.com/`, "https://example.com/")).toBe("https://example.com/");
  });

  it("names the target when the text shows another host altogether", () => {
    expect(linkLabel("https://bank.test/login", "https://evil.test/login")).toBe("https://bank.test/login (evil.test)");
  });
});

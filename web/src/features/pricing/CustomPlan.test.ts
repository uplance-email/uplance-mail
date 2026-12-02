import { describe, expect, it } from "vitest";
import { bookingHref, emailHref } from "./CustomPlan";

describe("custom plan links", () => {
  it("takes only https booking pages", () => {
    expect(bookingHref({ bookingUrl: "https://cal.example.test/sales", email: "" })).toBe("https://cal.example.test/sales");
    for (const bad of ["", "http://cal.example.test/", "javascript:alert(1)", "//cal.example.test", "not a url"]) {
      expect(bookingHref({ bookingUrl: bad, email: "" })).toBe("");
    }
    expect(bookingHref(null)).toBe("");
    expect(bookingHref(undefined)).toBe("");
  });

  it("encodes the mailto: parts so nothing can add headers or recipients", () => {
    expect(emailHref("sales@uplance.test", "Custom plan", false)).toBe("mailto:sales@uplance.test?subject=Custom%20plan");
    expect(emailHref("a?cc=x@evil.test&b@uplance.test", "x", false)).toBe("mailto:a%3Fcc%3Dx%40evil.test%26b@uplance.test?subject=x");
    expect(emailHref("", "x", false)).toBe("");
    expect(emailHref("sales@", "x", false)).toBe("");
  });

  it("opens compose in the app", () => {
    expect(emailHref("sales@uplance.test", "Individueller Plan", true)).toBe("/mail/inbox?compose=1&to=sales%40uplance.test&subject=Individueller+Plan");
  });
});

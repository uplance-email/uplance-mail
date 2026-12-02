import { describe, expect, it } from "vitest";
import {
  clipIntervals, dayKey, hmToMinutes, intersectIntervals, mergeIntervals, minutesToHm, slugify, slugShapeOk, wallTime, windowSpans, zonedTime,
} from "./time";

describe("availability windows", () => {
  const H = 3_600_000;
  it("follows the DST switch in Europe/Berlin", () => {
    // Summer time starts on Sunday 2026-03-29: 09:00 is 08:00Z on Saturday, 07:00Z on Sunday.
    const from = Date.parse("2026-03-28T00:00:00Z");
    const until = Date.parse("2026-03-30T00:00:00Z");
    const ws = [{ day: 6, start: 540, end: 1020 }, { day: 0, start: 540, end: 1020 }];
    expect(windowSpans(ws, "Europe/Berlin", from, until)).toEqual([
      { start: Date.parse("2026-03-28T08:00:00Z"), end: Date.parse("2026-03-28T16:00:00Z") },
      { start: Date.parse("2026-03-29T07:00:00Z"), end: Date.parse("2026-03-29T15:00:00Z") },
    ]);
    expect(zonedTime(2026, 3, 29, 0, "Europe/Berlin")).toBe(Date.parse("2026-03-28T23:00:00Z"));
    expect(zonedTime(2026, 3, 29, 1440, "Europe/Berlin")).toBe(Date.parse("2026-03-29T22:00:00Z"));
    expect(zonedTime(2026, 10, 25, 1440, "Europe/Berlin")).toBe(Date.parse("2026-10-25T23:00:00Z"));
  });
  it("widens by the padding and keeps only busy times inside", () => {
    const from = Date.parse("2026-07-06T00:00:00Z"); // a Monday
    const until = from + 24 * H;
    const win = windowSpans([{ day: 1, start: 540, end: 600 }], "UTC", from, until, 15 * 60_000);
    expect(win).toEqual([{ start: from + 8.75 * H, end: from + 10.25 * H }]);
    const busy = [{ start: from, end: from + 9 * H }, { start: from + 12 * H, end: from + 13 * H }];
    expect(intersectIntervals(busy, win)).toEqual([{ start: from + 8.75 * H, end: from + 9 * H }]);
  });
});

describe("mergeIntervals", () => {
  it("merges overlapping and touching intervals and sorts them", () => {
    expect(mergeIntervals([
      { start: 50, end: 60 },
      { start: 10, end: 20 },
      { start: 15, end: 30 },
      { start: 30, end: 40 },
      { start: 70, end: 70 },
    ])).toEqual([{ start: 10, end: 40 }, { start: 50, end: 60 }]);
  });
  it("keeps a contained interval inside the outer one", () => {
    expect(mergeIntervals([{ start: 0, end: 100 }, { start: 10, end: 20 }])).toEqual([{ start: 0, end: 100 }]);
  });
  it("clips to the window", () => {
    expect(clipIntervals([{ start: 0, end: 10 }, { start: 20, end: 40 }, { start: 90, end: 120 }], 5, 100))
      .toEqual([{ start: 5, end: 10 }, { start: 20, end: 40 }, { start: 90, end: 100 }]);
  });
});

describe("local times", () => {
  it("converts minutes and HH:mm", () => {
    expect(minutesToHm(540)).toBe("09:00");
    expect(minutesToHm(1440)).toBe("24:00");
    expect(hmToMinutes("09:30")).toBe(570);
    expect(hmToMinutes("00:00", true)).toBe(1440);
    expect(hmToMinutes("00:00")).toBe(0);
    expect(hmToMinutes("25:00")).toBeNaN();
  });
  it("gives the wall time in a zone", () => {
    expect(wallTime("2026-07-01T08:15:00Z", "Europe/Berlin")).toBe("2026-07-01T10:15");
    expect(wallTime("2026-01-01T23:30:00Z", "Europe/Berlin")).toBe("2026-01-02T00:30");
    expect(wallTime("2026-01-01T23:30:00Z", "America/New_York")).toBe("2026-01-01T18:30");
    expect(dayKey("2026-01-01T23:30:00Z", "Europe/Berlin")).toBe("2026-01-02");
  });
  it("makes slugs", () => {
    expect(slugify("Erstgespräch – 30 Min.")).toBe("erstgespraech-30-min");
    expect(slugShapeOk("ab")).toBe(false);
    expect(slugShapeOk("call-me")).toBe(true);
    expect(slugShapeOk("a--b")).toBe(false);
  });
});

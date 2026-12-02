import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BookingDTO } from "./types";

const get = vi.fn();
const post = vi.fn();
const createEvent = vi.fn();

vi.mock("@/api", () => ({
  api: { get: (...a: unknown[]) => get(...a), post: (...a: unknown[]) => post(...a) },
  ApiError: class extends Error {},
}));
vi.mock("@/crypto/pgp", () => ({
  fromBase64: (s: string) => new TextEncoder().encode(s),
  decryptBytes: async (b: Uint8Array) => b,
}));
vi.mock("@/features/calendar/backend", () => ({
  calendarBackend: async () => ({ calendars: async () => [{ id: 7 }], createEvent: (...a: unknown[]) => createEvent(...a) }),
}));
vi.mock("./freebusy", () => ({ scheduleFreeBusySync: () => {} }));

const { addPendingToCalendar } = await import("./bookings");

const booking = (id: number, name: string): BookingDTO => ({
  id, pageId: 1, pageTitle: "Intro", timeZone: "Europe/Berlin", location: "", uid: `u${id}`,
  start: "2026-12-07T09:00:00Z", end: "2026-12-07T09:30:00Z", status: "confirmed",
  details: JSON.stringify({ name, email: "", note: "" }), addedAt: null, cancelledBy: "", cancelledAt: null,
  createdAt: "2026-12-02T12:00:00Z",
});

describe("addPendingToCalendar", () => {
  beforeEach(() => {
    get.mockReset();
    post.mockReset();
    createEvent.mockReset();
  });

  it("adds only what the server still lists as pending, so a stale prompt never makes a second event", async () => {
    // The prompt was shown with Anna and Ben; Anna was added from her row since.
    get.mockImplementation(async (url: string) =>
      url === "/api/booking/bookings?pending=1" ? { items: [booking(2, "Ben")] } : { items: [{ id: 1, calendarIds: [7] }] });
    expect(await addPendingToCalendar()).toBe(1);
    expect(createEvent).toHaveBeenCalledTimes(1);
    expect(createEvent.mock.calls[0][0]).toMatchObject({ calendarId: 7, title: "Intro: Ben" });
    expect(post).toHaveBeenCalledWith("/api/booking/bookings/2/added");
  });

  it("adds nothing when nothing is pending any more", async () => {
    get.mockResolvedValue({ items: [] });
    expect(await addPendingToCalendar()).toBe(0);
    expect(createEvent).not.toHaveBeenCalled();
  });
});

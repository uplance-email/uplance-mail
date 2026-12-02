import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BookingDTO } from "./types";

const get = vi.fn();
const post = vi.fn();
const createEvent = vi.fn();
const deleteEvent = vi.fn();
const events = vi.fn();

class FakeApiError extends Error {
  constructor(public status: number, public code: string, message = "") { super(message); }
}

vi.mock("@/api", () => ({
  api: { get: (...a: unknown[]) => get(...a), post: (...a: unknown[]) => post(...a) },
  ApiError: FakeApiError,
  isApiError: (e: unknown, code?: string) => e instanceof FakeApiError && (!code || e.code === code),
}));
vi.mock("@/crypto/pgp", () => ({
  fromBase64: (s: string) => new TextEncoder().encode(s),
  decryptBytes: async (b: Uint8Array) => b,
}));
vi.mock("@/features/calendar/backend", () => ({
  calendarBackend: async () => ({
    calendars: async () => [{ id: 7 }],
    createEvent: (...a: unknown[]) => createEvent(...a),
    deleteEvent: (...a: unknown[]) => deleteEvent(...a),
    events: (...a: unknown[]) => events(...a),
  }),
}));
vi.mock("./freebusy", () => ({ scheduleFreeBusySync: () => {} }));

const { addPendingToCalendar, addToCalendar, removeCancelledFromCalendar } = await import("./bookings");

const booking = (id: number, name: string, status: BookingDTO["status"] = "confirmed"): BookingDTO => ({
  id, pageId: 1, pageTitle: "Intro", timeZone: "Europe/Berlin", location: "", uid: `u${id}@example.org`,
  start: "2026-12-07T09:00:00Z", end: "2026-12-07T09:30:00Z", status,
  details: JSON.stringify({ name, email: "", note: "" }), addedAt: null, cancelledBy: "", cancelledAt: null,
  createdAt: "2026-12-02T12:00:00Z",
});

describe("bookings in the calendar", () => {
  beforeEach(() => {
    get.mockReset();
    post.mockReset();
    createEvent.mockReset();
    deleteEvent.mockReset();
    events.mockReset();
    events.mockResolvedValue({ items: [] });
  });

  it("adds only what the server still lists as pending, with the booking's UID", async () => {
    // The prompt was shown with Anna and Ben; Anna was added from her row since.
    get.mockImplementation(async (url: string) =>
      url === "/api/booking/bookings?pending=1" ? { items: [booking(2, "Ben")] } : { items: [{ id: 1, calendarIds: [7] }] });
    expect(await addPendingToCalendar()).toBe(1);
    expect(createEvent).toHaveBeenCalledTimes(1);
    expect(createEvent.mock.calls[0][0]).toMatchObject({ calendarId: 7, title: "Intro: Ben" });
    expect(createEvent.mock.calls[0][1]).toBe("u2@example.org");
    expect(post).toHaveBeenCalledWith("/api/booking/bookings/2/added");
  });

  it("adds nothing when nothing is pending any more", async () => {
    get.mockResolvedValue({ items: [] });
    expect(await addPendingToCalendar()).toBe(0);
    expect(createEvent).not.toHaveBeenCalled();
  });

  it("counts an event with the UID already there as added", async () => {
    get.mockResolvedValue({ items: [] });
    createEvent.mockRejectedValue(new FakeApiError(409, "uid_conflict"));
    expect(await addToCalendar([booking(3, "Cara")])).toBe(1);
    expect(post).toHaveBeenCalledWith("/api/booking/bookings/3/added");

    createEvent.mockReset();
    events.mockResolvedValue({ items: [{ id: 9, calendarId: 7, uid: "u4@example.org" }] });
    expect(await addToCalendar([booking(4, "Dan")])).toBe(1);
    expect(createEvent).not.toHaveBeenCalled();
  });

  it("removes cancelled bookings by UID and marks them, also when the event is gone", async () => {
    get.mockResolvedValue({ items: [booking(5, "Eve", "cancelled"), booking(6, "Fay", "cancelled")] });
    events.mockResolvedValue({ items: [{ id: 11, calendarId: 7, uid: "u5@example.org" }, { id: 12, calendarId: 7, uid: "other" }] });
    expect(await removeCancelledFromCalendar()).toBe(2);
    expect(get).toHaveBeenCalledWith("/api/booking/bookings?removable=1");
    expect(deleteEvent).toHaveBeenCalledTimes(1);
    expect(deleteEvent.mock.calls[0][0]).toMatchObject({ id: 11 });
    expect(deleteEvent.mock.calls[0][1]).toBe("all");
    expect(post).toHaveBeenCalledWith("/api/booking/bookings/5/removed");
    expect(post).toHaveBeenCalledWith("/api/booking/bookings/6/removed");
  });
});

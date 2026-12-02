// Mirrors the DTOs of internal/booking (pages.go, bookings.go, public.go).
// Times are RFC 3339 UTC strings; availability windows are minutes after
// local midnight in the page's time zone.

/** Limits of a page; internal/booking/pages.go mirrors them: change both together. */
export const PAGE_LIMITS = {
  title: 120,
  description: 2000,
  location: 300,
  buffer: 240,
  noticeHours: 720,
  horizonDays: 365,
  maxPerDay: 50,
  windowsPerDay: 6,
  calendars: 20,
  busyIntervals: 5000,
  slugMin: 3,
  slugMax: 40,
} as const;

/** Visitor form limits (public.go). */
export const BOOK_LIMITS = { name: 120, email: 254, note: 1000 } as const;

export const DURATIONS = [15, 30, 45, 60, 90] as const;

/** One weekly window: day 0 = Sunday … 6 = Saturday. */
export type Window = { day: number; start: number; end: number };

export type PageInput = {
  slug: string;
  title: string;
  description: string;
  durationMin: number;
  timeZone: string;
  availability: Window[];
  bufferBeforeMin: number;
  bufferAfterMin: number;
  minNoticeHours: number;
  horizonDays: number;
  maxPerDay: number;
  location: string;
  calendarIds: number[];
  freeBusy: boolean;
  paused: boolean;
};

export type PageDTO = PageInput & {
  id: number;
  /** The full public address (<PUBLIC_URL>/book/<slug>). */
  url: string;
  busyUntil: string | null;
  busyUpdatedAt: string | null;
  /** Beyond the plan's number of pages (after a downgrade): takes no bookings. */
  overLimit: boolean;
  /** Confirmed bookings still to come. */
  upcoming: number;
  createdAt: string;
  updatedAt: string;
};

/** GET /api/booking/pages. limit.max -1 = unlimited. bouncePaused: requests paused after repeated bounces. */
export type PageList = { items: PageDTO[]; limit: { max: number; used: number }; bouncePaused?: boolean };

export type BookingDTO = {
  id: number;
  pageId: number;
  pageTitle: string;
  timeZone: string;
  location: string;
  uid: string;
  start: string;
  end: string;
  status: "confirmed" | "cancelled";
  /** Base64 OpenPGP message to the user's key holding Details as JSON. */
  details: string;
  addedAt: string | null;
  cancelledBy: "visitor" | "owner" | "";
  cancelledAt: string | null;
  createdAt: string;
};

/** What a visitor typed, sealed to the owner. */
export type Details = { name: string; email: string; note: string };

/** GET /api/public/booking/{slug}. */
export type PublicPage = {
  slug: string;
  title: string;
  description: string;
  durationMin: number;
  timeZone: string;
  horizonDays: number;
  hasLocation: boolean;
  /** Takes bookings now. */
  open: boolean;
  /** "" = no human check. */
  captchaSiteKey: string;
  /** The captcha origin's page to frame; absent = Turnstile inline (development). */
  captchaUrl?: string;
  /** Where to report the page ("" = none). */
  reportAddress: string;
  /** How long an unconfirmed request holds the time. */
  holdMinutes: number;
};

export type SlotsResponse = { slots: string[]; durationMin: number };

export type BookInput = {
  start: string;
  name: string;
  email: string;
  note: string;
  timeZone: string;
  lang: "de" | "en";
  captchaToken: string;
  website: string;
};

/** 201 of POST .../book: the time is held until the visitor confirms with the mailed link (double opt-in). */
export type HeldDTO = { held: true; start: string; end: string; durationMin: number; holdUntil: string };

/** POST /api/public/booking/confirm(/info) and /api/public/booking/cancel(/info). */
export type ConfirmInfo = {
  title: string;
  location: string;
  start: string;
  end: string;
  timeZone: string;
  status: "held" | "confirmed" | "cancelled" | "expired";
  cancellable: boolean;
  /** The confirmation with the cancel link went out. */
  mailed: boolean;
};

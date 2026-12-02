// Mirrors internal/dav/cal_api.go.

export type CalendarInfo = {
  id: number;
  name: string;
  displayName: string;
  description: string;
  /** "#RRGGBB" or "#RRGGBBAA" (Apple calendar-color). */
  color: string;
  order: number;
  count: number;
  /** The calendar's CalDAV URL. */
  url: string;
};

export type Person = { email: string; name: string; status?: string };

/** One occurrence in a queried range. */
export type Occurrence = {
  id: number;
  calendarId: number;
  uid: string;
  etag: string;
  /** The instance's original start (recurring events only). */
  recurrenceId?: string;
  title: string;
  location: string;
  notes: string;
  /** RFC 3339 instant, or "YYYY-MM-DD" for all-day events. */
  start: string;
  /** Exclusive end, as start. */
  end: string;
  allDay: boolean;
  tz?: string;
  recurring: boolean;
  override: boolean;
  /** The series' RRULE ("" for none). */
  rrule: string;
  /** Minutes before the start. */
  reminders: number[];
  status?: string;
  organizer?: Person;
  attendees: Person[];
  /** Organised by someone else: shown read-only. */
  invitation: boolean;
};

export type EventInput = {
  calendarId?: number;
  title: string;
  location: string;
  notes: string;
  allDay: boolean;
  /** "YYYY-MM-DDTHH:mm" in tz, or "YYYY-MM-DD" (all-day). */
  start: string;
  /** Exclusive for all-day events. */
  end: string;
  tz: string;
  /** Leave out to keep the series' rule; "" removes it. */
  rrule?: string;
  /** Leave out to keep the alarms as they are. */
  reminders?: number[];
  scope?: "all" | "this";
  recurrenceId?: string;
  etag?: string;
};

export type DavInfo = { server: string; principalUrl: string; carddavUrl: string; caldavUrl: string; username: string };

export type View = "month" | "week" | "day" | "agenda";

/** GET /api/calendar/events. incomplete: events that may have more
    occurrences in the range than items holds (the server's recurrence budget
    ran out); truncated: whether there are any. */
export type EventsResponse = { items: Occurrence[]; truncated?: boolean; incomplete?: number[] };

/** POST /api/calendar/import. */
export type ImportResult = {
  imported: number;
  updated: number;
  skipped: number;
  /** code: for a message in the user's language; reason: the same in English. */
  errors: Array<{ uid?: string; title?: string; code: string; reason: string }>;
  /** Errors beyond the ones listed. */
  moreErrors: number;
};

// Sealed calendars in the browser (docs/E2EE.md, stage D, phase 2). The
// server has no time index for sealed events, so the tab fetches every
// event of the user's calendars once (then only what changed, by modseq),
// decrypts it in the worker and keeps the iCalendar text in memory;
// davcore expands the range a view shows, edits events (overrides, series
// shifts, reminders) and splits and joins .ics files. Writes are encrypted
// to the user's key and PUT with the ETag they were made from.

import {
  davcore, decryptRows, fileName, fromB64, isConflict, MAX_OBJECT, Mirror, openProps, rowOf, sealedBody, sealProps, Serial, utf8Text,
  type DavDeps, type Entry, type PutBody, type SealedCollectionDTO, type SealedRow,
} from "@/crypto/davsync";
import type { CalendarInfo, EventInput, EventsResponse, ImportResult, Occurrence } from "./types";

export type SealedCalendar = CalendarInfo & { components: string[]; locked: boolean; sealed: boolean };
export type LoadProgress = { done: number; total: number };

/** The changed-elsewhere case: the store reloaded; the user should try again. */
export class ChangedError extends Error {
  readonly status = 409;
  readonly code = "changed";
  constructor() {
    super("The event was changed elsewhere; reload and try again");
    this.name = "ChangedError";
  }
}

const notFound = () => Object.assign(new Error("Not found"), { status: 404, code: "not_found" });

/** Import errors listed in one answer (davcore maxImportErrors); the rest are counted. */
const MAX_IMPORT_ERRORS = 100;

/** A batch error as an import error code the dialog knows (IcsImport CODES). */
function importCode(code: string): string {
  switch (code) {
    case "contacts_limit": return "limit";
    case "changed": return "uid_conflict";
    case "too_large": case "unsupported_component": case "uid_conflict": return code;
  }
  return "invalid";
}

export class SealedCalendars {
  private cals: SealedCalendar[] = [];
  private mirrors = new Map<number, Mirror<string>>();
  private serial = new Serial();
  private loaded = false;

  private readonly d: DavDeps;
  constructor(d: DavDeps) {
    this.d = d;
  }

  clear() {
    this.cals = [];
    this.mirrors.clear();
    this.loaded = false;
  }

  get isLoaded() { return this.loaded; }

  /** Brings calendars and events up to date; only changes are fetched and decrypted after the first time. */
  load(onProgress?: (p: LoadProgress) => void): Promise<void> {
    return this.serial.run(() => this.doLoad(onProgress));
  }

  private async doLoad(onProgress?: (p: LoadProgress) => void) {
    const { items } = await this.d.transport.collections("calendar");
    await this.setCalendars(items);
    const todo: Array<{ entry: Entry<string>; row: SealedRow }> = [];
    for (const c of this.cals) todo.push(...await this.mirror(c.id).sync(this.d.transport, true));
    const sealed = todo.filter(t => t.row.sealed);
    const total = sealed.length;
    if (total) onProgress?.({ done: 0, total });
    const texts = await decryptRows(this.d.crypto, sealed.map(t => t.row), r => r.data, MAX_OBJECT, done => onProgress?.({ done, total }));
    sealed.forEach((t, i) => { t.entry.value = texts[i]; });
    for (const t of todo) if (!t.row.sealed) t.entry.value = t.row.data ? utf8Text(fromB64(t.row.data)) : null;
    if (total) onProgress?.({ done: total, total });
    this.recount();
    this.loaded = true;
  }

  private recount() {
    for (const c of this.cals) c.count = [...this.mirror(c.id).entries.values()].filter(e => e.row.component === "VEVENT").length;
  }

  private async setCalendars(items: SealedCollectionDTO[]) {
    const props = await openProps(this.d.crypto, items);
    this.cals = items.map(c => {
      const p = props.get(c.id) ?? { displayName: c.displayName, description: c.description, locked: false };
      return { id: c.id, name: c.name, displayName: p.displayName, description: p.description, color: c.color, order: c.order, count: c.count, url: c.url,
        components: c.components ?? [], locked: p.locked, sealed: !!c.encProps };
    });
    const ids = new Set(items.map(c => c.id));
    for (const id of [...this.mirrors.keys()]) if (!ids.has(id)) this.mirrors.delete(id);
  }

  private mirror(id: number): Mirror<string> {
    let m = this.mirrors.get(id);
    if (!m) {
      m = new Mirror<string>(id);
      this.mirrors.set(id, m);
    }
    return m;
  }

  private entry(calendarId: number, id: number): Entry<string> {
    const e = this.mirrors.get(calendarId)?.entries.get(id);
    if (!e) throw notFound();
    return e;
  }

  private async conflict(e: unknown): Promise<never> {
    if (isConflict(e)) {
      await this.doLoad().catch(() => {});
      throw new ChangedError();
    }
    throw e;
  }

  // ---------------------------------------------------------------- reads

  calendars(): SealedCalendar[] { return this.cals.map(c => ({ ...c })); }

  /** Events the tab's keys do not open (sealed to an older key generation). */
  lockedCount(): number {
    let n = 0;
    for (const m of this.mirrors.values()) for (const e of m.entries.values()) if (e.value === null) n++;
    return n;
  }

  /** The occurrences in [start, end) of the events of every calendar (as GET /api/calendar/events). */
  async events(start: string, end: string, tz: string, me: string): Promise<EventsResponse> {
    const objects: Array<{ id: number; calendarId: number; uid: string; etag: string; data: string }> = [];
    for (const m of this.mirrors.values()) {
      for (const e of m.entries.values()) {
        if (e.row.component !== "VEVENT" || typeof e.value !== "string") continue;
        objects.push({ id: e.row.id, calendarId: m.collectionId, uid: e.row.uid, etag: e.row.etag, data: e.value });
      }
    }
    objects.sort((a, b) => a.id - b.id);
    return davcore<EventsResponse>(this.d.crypto, "expandEvents", { objects, start, end, tz, me });
  }

  /** The stored iCalendar text of one event. */
  text(calendarId: number, id: number): string {
    const v = this.entry(calendarId, id).value;
    if (typeof v !== "string") throw Object.assign(new Error("This event is locked"), { status: 423, code: "locked" });
    return v;
  }

  // ---------------------------------------------------------------- writes

  /** The calendar a new event goes to: the one asked for, else the first that holds events. */
  private calendarFor(id?: number): SealedCalendar {
    if (id) {
      const c = this.cals.find(x => x.id === id);
      if (!c) throw notFound();
      return c;
    }
    const c = this.cals.find(x => x.components.length === 0 || x.components.includes("VEVENT")) ?? this.cals[0];
    if (!c) throw notFound();
    return c;
  }

  private async putEvent(calendarId: number, base: Omit<PutBody, "data" | "size" | "collectionId" | "component">, data: string): Promise<SealedRow> {
    const body = await sealedBody(this.d.crypto, { ...base, collectionId: calendarId, component: "VEVENT" }, data);
    const res = await this.d.transport.put(body).catch(e => this.conflict(e));
    const row = rowOf(res, body);
    this.mirror(calendarId).put(row, data);
    this.recount();
    return row;
  }

  /** uid: a given UID for the new event (a booking's); davcore makes one when absent. */
  createEvent(input: EventInput, uid?: string): Promise<{ id: number; calendarId: number; uid: string; etag: string }> {
    return this.serial.run(async () => {
      const cal = this.calendarFor(input.calendarId);
      const r = await davcore<{ uid: string; data: string }>(this.d.crypto, "createEvent", uid ? { input, uid } : { input });
      const row = await this.putEvent(cal.id, { uid: r.uid }, r.data);
      return { id: row.id, calendarId: cal.id, uid: row.uid, etag: row.etag };
    });
  }

  /** As PUT /api/calendar/events/{id}: occ names the event and the ETag the dialog was opened with. */
  updateEvent(occ: Pick<Occurrence, "id" | "calendarId" | "etag">, input: EventInput, me: string): Promise<{ id: number; calendarId: number; etag: string }> {
    return this.serial.run(async () => {
      const e = this.entry(occ.calendarId, occ.id);
      const etag = input.etag || occ.etag;
      if (etag && etag !== e.row.etag) return this.conflict({ status: 409 });
      const data = this.text(occ.calendarId, occ.id);
      const r = await davcore<{ data: string }>(this.d.crypto, "updateEvent", { data, input, me, calendarId: occ.calendarId });
      const row = await this.putEvent(occ.calendarId, { id: occ.id, uid: e.row.uid, ifMatch: e.row.etag }, r.data);
      let calendarId = occ.calendarId;
      if (input.calendarId && input.calendarId !== occ.calendarId && input.scope !== "this") {
        const moved = await this.d.transport.move(occ.id, input.calendarId, row.etag).catch(err => this.conflict(err));
        const src = this.mirror(occ.calendarId);
        const cur = src.entries.get(occ.id);
        src.entries.delete(occ.id);
        if (cur) this.mirror(input.calendarId).put({ ...cur.row, id: moved.id, name: moved.name, etag: moved.etag }, cur.value);
        calendarId = input.calendarId;
        this.recount();
      }
      return { id: row.id, calendarId, etag: row.etag };
    });
  }

  /** As DELETE /api/calendar/events/{id}: one occurrence of a series (scope "this"), else the whole event. */
  deleteEvent(occ: Pick<Occurrence, "id" | "calendarId" | "recurrenceId">, scope: "this" | "all", tz: string): Promise<void> {
    return this.serial.run(async () => {
      const e = this.entry(occ.calendarId, occ.id);
      if (scope === "this" && occ.recurrenceId) {
        const r = await davcore<{ data?: string; deleteAll?: boolean }>(this.d.crypto, "deleteInstance", { data: this.text(occ.calendarId, occ.id), recurrenceId: occ.recurrenceId, tz });
        if (!r.deleteAll && r.data) {
          await this.putEvent(occ.calendarId, { id: occ.id, uid: e.row.uid, ifMatch: e.row.etag }, r.data);
          return;
        }
      }
      await this.d.transport.remove(occ.id, e.row.etag).catch(err => this.conflict(err));
      this.mirror(occ.calendarId).entries.delete(occ.id);
      this.recount();
    });
  }

  /** As POST /api/calendar/import: events whose UID the calendar holds are replaced, the others added. */
  importIcs(calendarId: number, text: string, onProgress?: (p: LoadProgress) => void): Promise<ImportResult> {
    return this.serial.run(async () => {
      const cal = this.calendarFor(calendarId);
      const split = await davcore<{ objects: Array<{ uid: string; component: string; title: string; data: string }>; errors: ImportResult["errors"]; moreErrors: number; skipped: number }>(
        this.d.crypto, "splitICS", { data: text, components: cal.components });
      const res: ImportResult = { imported: 0, updated: 0, skipped: split.skipped, errors: split.errors ?? [], moreErrors: split.moreErrors ?? 0 };
      const fail = (uid: string, title: string, code: string, reason: string) => {
        res.skipped++;
        if (res.errors.length >= MAX_IMPORT_ERRORS) res.moreErrors++;
        else res.errors.push({ uid, title, code, reason });
      };
      const m = this.mirror(cal.id);
      let full = false;
      for (let i = 0; i < split.objects.length; i += 200) {
        const chunk = split.objects.slice(i, i + 200);
        if (full) {
          for (const o of chunk) fail(o.uid, o.title, "limit", "Not imported: the storage is full.");
          continue;
        }
        const bodies: PutBody[] = [];
        for (const o of chunk) {
          const hit = m.byUID(o.uid);
          bodies.push(await sealedBody(this.d.crypto, hit
            ? { collectionId: cal.id, id: hit.row.id, uid: o.uid, component: o.component, ifMatch: "*" }
            : { collectionId: cal.id, uid: o.uid, component: o.component }, o.data));
        }
        const ans = await this.d.transport.batch(cal.id, bodies, []);
        ans.results.forEach((r, k) => {
          const o = chunk[k];
          if (r.error || !r.id || !r.etag) {
            const code = importCode(r.error?.code ?? "");
            if (code === "limit") full = true;
            fail(o.uid, o.title, code, r.error?.message ?? "Not imported.");
            return;
          }
          if (r.created) res.imported++;
          else res.updated++;
          m.put(rowOf(r as Parameters<typeof rowOf>[0], bodies[k]), o.data);
        });
        onProgress?.({ done: Math.min(i + 200, split.objects.length), total: split.objects.length });
      }
      this.recount();
      return res;
    });
  }

  /** The calendar as one .ics file (as GET /api/calendar/calendars/{id}/export); locked events are left out. */
  async exportCalendar(calendarId: number): Promise<{ name: string; data: string; locked: number }> {
    const cal = this.calendarFor(calendarId);
    const m = this.mirror(cal.id);
    const entries = [...m.entries.values()].sort((a, b) => a.row.id - b.row.id);
    const objects = entries.map(e => e.value).filter((v): v is string => typeof v === "string");
    const { data } = await davcore<{ data: string }>(this.d.crypto, "joinICS", { displayName: cal.displayName, objects });
    return { name: fileName(cal.displayName, "calendar", ".ics"), data, locked: entries.length - objects.length };
  }

  /** One event as an .ics file. */
  exportEvent(calendarId: number, id: number, title: string): { name: string; data: string } {
    return { name: fileName(title, "event", ".ics"), data: this.text(calendarId, id) };
  }

  // ---------------------------------------------------------------- calendars

  createCalendar(displayName: string, color: string): Promise<SealedCalendar> {
    return this.serial.run(async () => {
      const encProps = await sealProps(this.d.crypto, { displayName: displayName.trim(), description: "" });
      const c = await this.d.transport.createCollection({ kind: "calendar", encProps, color });
      const cal: SealedCalendar = { id: c.id, name: c.name, displayName: displayName.trim(), description: "", color: c.color, order: c.order, count: 0, url: c.url,
        components: c.components ?? [], locked: false, sealed: true };
      this.cals.push(cal);
      return cal;
    });
  }

  /** displayName undefined keeps the name (and sends nothing about it). */
  updateCalendar(id: number, p: { displayName?: string; color?: string }): Promise<void> {
    return this.serial.run(async () => {
      const cal = this.cals.find(x => x.id === id);
      if (!cal) throw notFound();
      const body: { encProps?: string; color?: string } = {};
      if (p.displayName !== undefined) body.encProps = await sealProps(this.d.crypto, { displayName: p.displayName.trim(), description: cal.description });
      if (p.color !== undefined) body.color = p.color;
      const c = await this.d.transport.patchCollection(id, body);
      if (p.displayName !== undefined) Object.assign(cal, { displayName: p.displayName.trim(), sealed: true });
      cal.color = c.color;
    });
  }

  deleteCalendar(id: number): Promise<void> {
    return this.serial.run(async () => {
      await this.d.transport.deleteCollection("calendar", id);
      this.cals = this.cals.filter(c => c.id !== id);
      this.mirrors.delete(id);
    });
  }
}

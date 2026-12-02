-- CardDAV address books and CalDAV calendars (one table, kind tells them
-- apart). name is the URL segment under the user's home set. sync_seq is the
-- collection's change counter: every change to a member (or to the
-- collection's properties) increments it, so it serves as CTag and as the
-- RFC 6578 sync token. Tombstones at or below tomb_floor were pruned: older
-- tokens are refused and the client resynchronizes from scratch.
CREATE TABLE dav_collections (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind         TEXT    NOT NULL CHECK (kind IN ('addressbook', 'calendar')),
    name         TEXT    NOT NULL,
    display_name TEXT    NOT NULL DEFAULT '',
    description  TEXT    NOT NULL DEFAULT '',
    color        TEXT    NOT NULL DEFAULT '',            -- calendars: "#RRGGBB[AA]" (Apple calendar-color)
    sort_order   INTEGER NOT NULL DEFAULT 0,             -- calendars: Apple calendar-order
    components   TEXT    NOT NULL DEFAULT '',            -- calendars: "VEVENT,VTODO"
    sync_seq     INTEGER NOT NULL DEFAULT 0,
    tomb_floor   INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    UNIQUE (user_id, kind, name)
);

-- One vCard or iCalendar object resource, stored as the client sent it.
-- user_id repeats the collection's owner for usage queries. full_name and
-- search are derived from vCards (sorting and the Contacts page search).
CREATE TABLE dav_objects (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    collection_id INTEGER NOT NULL REFERENCES dav_collections (id) ON DELETE CASCADE,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name          TEXT    NOT NULL,                      -- URL segment, e.g. "<uid>.vcf"
    uid           TEXT    NOT NULL,
    component     TEXT    NOT NULL,                      -- VCARD, VEVENT, VTODO, VJOURNAL
    etag          TEXT    NOT NULL,
    data          BLOB    NOT NULL,
    size          INTEGER NOT NULL,
    modseq        INTEGER NOT NULL,
    full_name     TEXT    NOT NULL DEFAULT '',
    search        TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    UNIQUE (collection_id, name),
    UNIQUE (collection_id, uid)
);
CREATE INDEX dav_objects_sync ON dav_objects (collection_id, modseq);
CREATE INDEX dav_objects_user ON dav_objects (user_id);

-- Deleted members, for sync-collection reports. Pruned after 90 days.
CREATE TABLE dav_tombstones (
    collection_id INTEGER NOT NULL REFERENCES dav_collections (id) ON DELETE CASCADE,
    name          TEXT    NOT NULL,
    modseq        INTEGER NOT NULL,
    deleted_at    INTEGER NOT NULL,
    PRIMARY KEY (collection_id, name)
);
CREATE INDEX dav_tombstones_sync ON dav_tombstones (collection_id, modseq);

-- Email addresses of the vCards in address books (recipient autocomplete).
CREATE TABLE dav_emails (
    object_id  INTEGER NOT NULL REFERENCES dav_objects (id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    email      TEXT    NOT NULL,                         -- lower case
    name       TEXT    NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);
CREATE INDEX dav_emails_user ON dav_emails (user_id, email);
CREATE INDEX dav_emails_object ON dav_emails (object_id);

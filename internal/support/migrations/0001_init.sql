-- support feature tables. Owner: support (internal/support).
-- Tickets are business data the team reads: stored readable, never sealed
-- (docs/E2EE.md, "Support"). No IP address anywhere.

-- One support request. Its number is the id ("#123").
CREATE TABLE support_tickets (
    id               INTEGER PRIMARY KEY,
    token            TEXT    NOT NULL,                   -- random; threads replies (Message-ID, Reply-To +tag)
    subject          TEXT    NOT NULL,
    status           TEXT    NOT NULL DEFAULT 'open',    -- open | waiting | solved | spam
    category         TEXT    NOT NULL DEFAULT '',
    requester_email  TEXT    NOT NULL,                   -- lower case
    requester_name   TEXT    NOT NULL DEFAULT '',
    user_id          INTEGER REFERENCES users(id) ON DELETE SET NULL, -- the local account of the requester
    support_address  TEXT    NOT NULL,                   -- replies go out from here
    assignee_id      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    tags             TEXT    NOT NULL DEFAULT '[]',      -- JSON array of short words
    source           TEXT    NOT NULL,                   -- mail | app
    staff_unread     INTEGER NOT NULL DEFAULT 1,         -- a customer message the team has not opened yet
    user_unread      INTEGER NOT NULL DEFAULT 0,         -- a team reply the requester has not opened in the app
    created_at       INTEGER NOT NULL,                   -- unix ms
    updated_at       INTEGER NOT NULL                    -- last message or change
);
CREATE INDEX support_tickets_status ON support_tickets (status, updated_at);
CREATE INDEX support_tickets_user ON support_tickets (user_id, updated_at);
CREATE INDEX support_tickets_requester ON support_tickets (requester_email);

-- The conversation: customer mail or app messages, team replies (sent as
-- mail), internal notes (never sent) and system entries (bounces, auto-replies).
CREATE TABLE support_messages (
    id          INTEGER PRIMARY KEY,
    ticket_id   INTEGER NOT NULL REFERENCES support_tickets(id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL,                        -- customer | staff | note | system
    author_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    from_email  TEXT    NOT NULL DEFAULT '',
    from_name   TEXT    NOT NULL DEFAULT '',
    body_text   TEXT    NOT NULL,
    body_html   TEXT    NOT NULL DEFAULT '',             -- sanitized (bluemonday); shown in a sandboxed frame
    message_id  TEXT    NOT NULL DEFAULT '',             -- RFC 5322 Message-ID, without brackets
    created_at  INTEGER NOT NULL
);
CREATE INDEX support_messages_ticket ON support_messages (ticket_id, id);
CREATE INDEX support_messages_msgid ON support_messages (message_id) WHERE message_id <> '';

-- Files of customer messages (size-limited, see intake.go).
CREATE TABLE support_attachments (
    id            INTEGER PRIMARY KEY,
    message_id    INTEGER NOT NULL REFERENCES support_messages(id) ON DELETE CASCADE,
    filename      TEXT    NOT NULL,
    content_type  TEXT    NOT NULL,
    size          INTEGER NOT NULL,
    data          BLOB    NOT NULL
);
CREATE INDEX support_attachments_message ON support_attachments (message_id);

-- Canned responses.
CREATE TABLE support_snippets (
    id          INTEGER PRIMARY KEY,
    title       TEXT    NOT NULL,
    body        TEXT    NOT NULL,
    updated_at  INTEGER NOT NULL
);

-- Help articles (plain paragraphs), German and English.
CREATE TABLE support_faq (
    id          INTEGER PRIMARY KEY,
    position    INTEGER NOT NULL DEFAULT 0,
    title_de    TEXT    NOT NULL,
    body_de     TEXT    NOT NULL,
    title_en    TEXT    NOT NULL DEFAULT '',
    body_en     TEXT    NOT NULL DEFAULT '',
    updated_at  INTEGER NOT NULL
);

-- Accounts that work the support desk besides the admins.
CREATE TABLE support_staff (
    user_id   INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    added_at  INTEGER NOT NULL
);

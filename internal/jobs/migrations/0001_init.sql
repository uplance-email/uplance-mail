-- jobs feature tables. Owner: jobs (internal/jobs).
-- Job postings the team publishes on /jobs, and the applications sent
-- through the public form. Applications are business data the team reads;
-- no IP address, no user agent (the form's limits live in memory only).
-- Retention: see retention.go.

CREATE TABLE job_postings (
    id               INTEGER PRIMARY KEY,
    slug             TEXT    NOT NULL UNIQUE,              -- a-z0-9 and single hyphens
    title            TEXT    NOT NULL,
    team             TEXT    NOT NULL DEFAULT '',
    location         TEXT    NOT NULL DEFAULT '',
    employment_type  TEXT    NOT NULL,                     -- full_time | part_time | contract | internship | volunteer
    workplace        TEXT    NOT NULL,                     -- onsite | hybrid | remote
    summary          TEXT    NOT NULL DEFAULT '',
    body             TEXT    NOT NULL DEFAULT '',          -- plain text / light markdown
    status           TEXT    NOT NULL DEFAULT 'draft',     -- draft | open | closed
    author_id        INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at       INTEGER NOT NULL,                     -- unix ms
    updated_at       INTEGER NOT NULL,
    published_at     INTEGER                               -- first time it was opened; NULL = never
);
CREATE INDEX job_postings_status ON job_postings (status, published_at);

CREATE TABLE job_applications (
    id          INTEGER PRIMARY KEY,
    posting_id  INTEGER NOT NULL REFERENCES job_postings(id) ON DELETE CASCADE,
    name        TEXT    NOT NULL,
    email       TEXT    NOT NULL,                          -- lower case
    links       TEXT    NOT NULL DEFAULT '[]',             -- JSON array of https URLs
    message     TEXT    NOT NULL DEFAULT '',
    status      TEXT    NOT NULL DEFAULT 'new',            -- new | reviewing | rejected | hired
    note        TEXT    NOT NULL DEFAULT '',               -- internal, never shown to the applicant
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
-- One application per address and posting (the address is stored lower case).
CREATE UNIQUE INDEX job_applications_email ON job_applications (posting_id, email);
CREATE INDEX job_applications_updated ON job_applications (updated_at);

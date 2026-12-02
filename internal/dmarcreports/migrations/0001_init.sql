-- dmarcreports feature tables. Owner: dmarcreports (internal/dmarcreports).

-- One DMARC aggregate report (RFC 7489 appendix C <feedback>). A report is
-- identified by the reporting organization and its report id: the same
-- report arriving twice (resent, or mailed to two report mailboxes) is
-- stored once.
CREATE TABLE dmarcreports_reports (
    id             INTEGER PRIMARY KEY,
    org_name       TEXT    NOT NULL,
    org_email      TEXT    NOT NULL DEFAULT '',
    extra_contact  TEXT    NOT NULL DEFAULT '',
    report_id      TEXT    NOT NULL,
    domain         TEXT    NOT NULL,                  -- policy_published/domain, lower case
    date_begin     INTEGER NOT NULL,                  -- unix ms
    date_end       INTEGER NOT NULL,                  -- unix ms
    adkim          TEXT    NOT NULL DEFAULT '',       -- 'r' | 's'
    aspf           TEXT    NOT NULL DEFAULT '',
    p              TEXT    NOT NULL DEFAULT '',       -- none | quarantine | reject
    sp             TEXT    NOT NULL DEFAULT '',
    pct            INTEGER NOT NULL DEFAULT 100,
    fo             TEXT    NOT NULL DEFAULT '',
    errors         TEXT    NOT NULL DEFAULT '',       -- report_metadata/error, newline separated
    total_count    INTEGER NOT NULL DEFAULT 0,        -- sum of record counts
    pass_count     INTEGER NOT NULL DEFAULT 0,        -- messages that passed DMARC (aligned DKIM or SPF)
    record_count   INTEGER NOT NULL DEFAULT 0,
    mailbox        TEXT    NOT NULL DEFAULT '',       -- report mailbox it was read from
    subject        TEXT    NOT NULL DEFAULT '',       -- subject of that mail
    received_at    INTEGER NOT NULL,                  -- when it was stored (unix ms)
    UNIQUE (org_name, report_id)
);
CREATE INDEX dmarcreports_reports_domain ON dmarcreports_reports (domain, date_end);
CREATE INDEX dmarcreports_reports_end ON dmarcreports_reports (date_end, id);

-- One <record>: a source IP and what happened to its messages.
CREATE TABLE dmarcreports_records (
    id            INTEGER PRIMARY KEY,
    report_id     INTEGER NOT NULL REFERENCES dmarcreports_reports (id) ON DELETE CASCADE,
    source_ip     TEXT    NOT NULL,
    count         INTEGER NOT NULL,
    disposition   TEXT    NOT NULL DEFAULT '',        -- none | quarantine | reject
    dkim_aligned  TEXT    NOT NULL DEFAULT '',        -- policy_evaluated/dkim: pass | fail
    spf_aligned   TEXT    NOT NULL DEFAULT '',        -- policy_evaluated/spf: pass | fail
    header_from   TEXT    NOT NULL DEFAULT '',
    envelope_from TEXT    NOT NULL DEFAULT '',
    envelope_to   TEXT    NOT NULL DEFAULT '',
    dkim          TEXT    NOT NULL DEFAULT '[]',      -- JSON [{domain, selector, result}]
    spf           TEXT    NOT NULL DEFAULT '[]',      -- JSON [{domain, scope, result}]
    reasons       TEXT    NOT NULL DEFAULT '[]'       -- JSON [{type, comment}]
);
CREATE INDEX dmarcreports_records_report ON dmarcreports_records (report_id);
CREATE INDEX dmarcreports_records_ip ON dmarcreports_records (source_ip);

-- Reverse DNS cache for source IPs (filled in the background).
CREATE TABLE dmarcreports_rdns (
    ip         TEXT    PRIMARY KEY,
    name       TEXT    NOT NULL DEFAULT '',           -- '' = no PTR record (or lookup failed)
    looked_up  INTEGER NOT NULL                       -- unix ms
);

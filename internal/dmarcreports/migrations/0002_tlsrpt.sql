-- SMTP TLS reports (TLS-RPT, RFC 8460). Owner: dmarcreports.
-- No IP addresses are stored: sending-mta-ip and receiving-ip are dropped
-- while parsing, and IP literals in free text are replaced by "[ip]".

-- One TLS report. Like DMARC reports, identified by the reporting
-- organization and its report id, so a report arriving twice is stored once.
CREATE TABLE dmarcreports_tls_reports (
    id             INTEGER PRIMARY KEY,
    org_name       TEXT    NOT NULL,                  -- organization-name
    contact_info   TEXT    NOT NULL DEFAULT '',
    report_id      TEXT    NOT NULL,
    domain         TEXT    NOT NULL,                  -- policy-domain of the first policy, lower case
    date_begin     INTEGER NOT NULL,                  -- unix ms
    date_end       INTEGER NOT NULL,                  -- unix ms
    success_count  INTEGER NOT NULL DEFAULT 0,        -- sum of total-successful-session-count
    failure_count  INTEGER NOT NULL DEFAULT 0,        -- sum of total-failure-session-count
    policy_count   INTEGER NOT NULL DEFAULT 0,
    policy_types   TEXT    NOT NULL DEFAULT '',       -- distinct policy-type values, comma separated
    mailbox        TEXT    NOT NULL DEFAULT '',       -- report mailbox it was read from
    subject        TEXT    NOT NULL DEFAULT '',
    received_at    INTEGER NOT NULL,                  -- when it was stored (unix ms)
    UNIQUE (org_name, report_id)
);
CREATE INDEX dmarcreports_tls_reports_domain ON dmarcreports_tls_reports (domain, date_end);
CREATE INDEX dmarcreports_tls_reports_end ON dmarcreports_tls_reports (date_end, id);

-- One entry of "policies": the applied policy and its session counts.
CREATE TABLE dmarcreports_tls_policies (
    id             INTEGER PRIMARY KEY,
    report_id      INTEGER NOT NULL REFERENCES dmarcreports_tls_reports (id) ON DELETE CASCADE,
    policy_type    TEXT    NOT NULL,                  -- sts | tlsa | no-policy-found
    policy_domain  TEXT    NOT NULL,
    policy_strings TEXT    NOT NULL DEFAULT '[]',     -- JSON array of policy-string lines
    mx_hosts       TEXT    NOT NULL DEFAULT '[]',     -- JSON array of mx-host patterns
    success_count  INTEGER NOT NULL DEFAULT 0,
    failure_count  INTEGER NOT NULL DEFAULT 0,
    failures       TEXT    NOT NULL DEFAULT '[]'      -- JSON [{resultType, receivingMxHostname, receivingMxHelo, failedSessions, additionalInformation, failureReasonCode}]
);
CREATE INDEX dmarcreports_tls_policies_report ON dmarcreports_tls_policies (report_id);

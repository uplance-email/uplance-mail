-- TLS results of remote delivery, counted like an RFC 8460 (TLS-RPT) report
-- (tlsrpt.go): per UTC day, recipient domain, policy, receiving MX host and
-- result type. No IP addresses.
CREATE TABLE outbound_tls_results (
    day          TEXT    NOT NULL,                     -- 'YYYY-MM-DD' (UTC)
    domain       TEXT    NOT NULL,                     -- recipient domain (the policy domain)
    policy_type  TEXT    NOT NULL,                     -- 'sts' | 'no-policy-found'
    policy_id    TEXT    NOT NULL DEFAULT '',          -- id= of the _mta-sts record the policy came with
    mode         TEXT    NOT NULL DEFAULT '',          -- MTA-STS mode: 'enforce' | 'testing'
    policy       TEXT    NOT NULL DEFAULT '',          -- the policy as RFC 8460 policy-string lines
    mx_host      TEXT    NOT NULL DEFAULT '',          -- receiving MX host name; '' for policy-level failures
    result_type  TEXT    NOT NULL,                     -- 'success' or an RFC 8460 result type
    sessions     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, domain, policy_type, policy_id, mx_host, result_type)
);
CREATE INDEX outbound_tls_results_domain ON outbound_tls_results (domain, day);

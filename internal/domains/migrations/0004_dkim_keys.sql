-- DKIM key history and rotation (see dkimrotate.go). The active RSA key of a
-- domain stays in the core domains table (dkim_selector, dkim_private_key),
-- which outbound signs with; this table knows every key of the domain:
--
--   pending   created by "start rotation", its TXT record must be published;
--             never used for signing. verified_at > 0 once DNS showed it.
--   active    signing. For RSA a mirror of the core columns (private_key ''
--             here); an Ed25519 key signs next to it and keeps its key here.
--   retiring  replaced, no longer signing; its record stays published until
--             retire_after so mail signed before the switch still verifies.
--   retired   grace period over: the owner may remove the TXT record.
CREATE TABLE domains_dkim_keys (
    id           INTEGER PRIMARY KEY,
    domain_id    INTEGER NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    selector     TEXT    NOT NULL,
    algorithm    TEXT    NOT NULL DEFAULT 'rsa',       -- 'rsa' | 'ed25519'
    state        TEXT    NOT NULL,                     -- 'pending' | 'active' | 'retiring' | 'retired'
    private_key  TEXT    NOT NULL DEFAULT '',          -- PEM (pending keys, active Ed25519); '' otherwise
    public_txt   TEXT    NOT NULL,                     -- the TXT value of <selector>._domainkey.<domain>
    created_at   INTEGER NOT NULL,
    created_by   INTEGER NOT NULL DEFAULT 0,           -- user id; 0 = system / adopted
    checked_at   INTEGER NOT NULL DEFAULT 0,           -- last DNS check (pending keys)
    verified_at  INTEGER NOT NULL DEFAULT 0,           -- last DNS check that found the record
    problem      TEXT    NOT NULL DEFAULT '',          -- what the last DNS check found wrong
    activated_at INTEGER NOT NULL DEFAULT 0,           -- signing since (adopted keys: best guess)
    retire_after INTEGER NOT NULL DEFAULT 0,           -- retiring: the record may go after this
    retired_at   INTEGER NOT NULL DEFAULT 0,
    reminded_at  INTEGER NOT NULL DEFAULT 0,           -- active: last "rotate me" alert
    UNIQUE (domain_id, selector)
);
CREATE INDEX domains_dkim_keys_state ON domains_dkim_keys (state, domain_id);

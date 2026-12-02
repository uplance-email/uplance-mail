-- Public keys a user imported or pinned for an address (docs/E2EE.md,
-- stage C). Public data: the armored key as given (one entity), its
-- fingerprint, and where it came from ("imported" by hand, "pinned" from a
-- lookup result).
CREATE TABLE contact_keys (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    email       TEXT    NOT NULL COLLATE NOCASE,
    public_key  TEXT    NOT NULL,
    fingerprint TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,             -- unix ms
    UNIQUE (user_id, email, fingerprint)
);
CREATE INDEX contact_keys_user_email ON contact_keys (user_id, email);

-- Parallel pending claims. The core domains table allows one row per name, so
-- while one user's unverified claim sits there, further users claim the same
-- name here, each with its own TXT token. Whoever verifies first gets the
-- domains row; every other pending claim for the name is then deleted.
CREATE TABLE domains_claims (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL,                     -- lowercase ASCII (punycode)
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    verify_token TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    UNIQUE (name, user_id)
);
CREATE INDEX domains_claims_user ON domains_claims (user_id);

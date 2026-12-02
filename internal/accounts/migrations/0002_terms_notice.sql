-- The informational notice about a new version of the terms of use and the
-- privacy policy (termsnotice.go): which version an account was last told
-- about and dismissed. Not a consent: acceptances stay in user_terms.
CREATE TABLE accounts_terms_seen (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    version TEXT    NOT NULL,
    seen_at INTEGER NOT NULL
);

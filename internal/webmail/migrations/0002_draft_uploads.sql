-- Uploads a saved draft was built from, so that discarding the draft also
-- removes the files waiting under <data>/webmail/uploads (they would
-- otherwise stay until the 24 h sweep). draft_id is a messages.id; rows of
-- drafts removed some other way (IMAP, empty Drafts) go with the sweep.
CREATE TABLE webmail_draft_uploads (
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    draft_id   INTEGER NOT NULL,
    upload_id  TEXT    NOT NULL,
    PRIMARY KEY (draft_id, upload_id)
) WITHOUT ROWID;

CREATE INDEX webmail_draft_uploads_user ON webmail_draft_uploads (user_id, upload_id);

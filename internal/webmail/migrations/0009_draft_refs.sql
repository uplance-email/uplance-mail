-- The message a saved draft answers or forwards (ComposeBody.replyToId,
-- forwardOfId), so that a draft reopened later still names it and its send
-- is checked like the first one (aliases.CheckReplyFrom). Drafts the browser
-- seals itself carry them inside (docs/E2EE.md). Ids only, nothing else.
CREATE TABLE webmail_draft_refs (
    draft_id      INTEGER PRIMARY KEY REFERENCES messages (id) ON DELETE CASCADE,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    reply_to_id   INTEGER NOT NULL DEFAULT 0,
    forward_of_id INTEGER NOT NULL DEFAULT 0
);

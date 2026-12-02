-- Pending invitations to become a domain administrator (see invites.go).
-- Adding an administrator no longer grants at once: the invited account
-- accepts (or declines) in the app first. A row is written for every
-- address the inviter typed, eligible or not, so the inviter's list of
-- pending invitations says nothing about which addresses have an account;
-- user_id is set only when the address belonged to an active account that
-- may administer the domain at the time of the invitation, and only that
-- account (by id, not by address) can accept. NULL = nobody can accept.
-- Existing grants in domains_admins stay as they are.
CREATE TABLE domains_admin_invites (
    id         INTEGER PRIMARY KEY,
    domain_id  INTEGER NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    email      TEXT    NOT NULL,                       -- lowercase, as the inviter typed it
    user_id    INTEGER REFERENCES users (id) ON DELETE SET NULL,
    invited_by INTEGER NOT NULL DEFAULT 0,             -- user id of the inviter
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    UNIQUE (domain_id, email)
);
CREATE INDEX domains_admin_invites_user ON domains_admin_invites (user_id) WHERE user_id IS NOT NULL;

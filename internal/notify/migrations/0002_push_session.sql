-- A push subscription belongs to the web session that made it (sessions.id,
-- the SHA-256 of the cookie token; '' = made before this column existed).
-- Pushes name the sender and subject of new mail, so they must not outlive
-- that session: it ends with the session (sign-out, revoke, "sign out other
-- sessions", a password change, a reset), and a session that only expired
-- gets no pushes (push.go) until the prune deletes it, and the subscription
-- with it. Rows whose session is gone also go at the user's next auth epoch
-- bump (a password change or a reset bumps it).
--
-- Subscriptions made before this migration belong to no known session: they
-- are deleted here, so none keeps receiving pushes after the session that
-- made it ended. The web app registers this browser's subscription again on
-- its next load, bound to the session it runs in (web/src/api/session.tsx,
-- syncPush), so a user who enabled push keeps it without doing anything.

ALTER TABLE notify_push_subs ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
CREATE INDEX notify_push_subs_session ON notify_push_subs (session_id);
DELETE FROM notify_push_subs WHERE session_id = '';

CREATE TRIGGER notify_push_subs_session_end AFTER DELETE ON sessions
BEGIN
    DELETE FROM notify_push_subs WHERE session_id = OLD.id;
END;

CREATE TRIGGER notify_push_subs_epoch AFTER UPDATE OF auth_epoch ON users
WHEN NEW.auth_epoch <> OLD.auth_epoch
BEGIN
    DELETE FROM notify_push_subs WHERE user_id = NEW.id
        AND (session_id = '' OR session_id NOT IN (SELECT id FROM sessions WHERE user_id = NEW.id));
END;

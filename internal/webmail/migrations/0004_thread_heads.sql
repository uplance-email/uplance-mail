-- Conversation view: the newest message of every thread per mailbox, kept by
-- triggers so that listing a page of conversations is an index range scan
-- instead of a GROUP BY over the whole mailbox. thread_id is threads.id.
CREATE TABLE webmail_thread_heads (
    mailbox_id  INTEGER NOT NULL,
    thread_id   INTEGER NOT NULL,
    latest_date INTEGER NOT NULL,                  -- messages.internal_date of the newest message
    latest_id   INTEGER NOT NULL,                  -- its messages.id
    PRIMARY KEY (mailbox_id, thread_id)
) WITHOUT ROWID;
CREATE INDEX webmail_thread_heads_list ON webmail_thread_heads (mailbox_id, latest_date DESC, latest_id DESC);

INSERT INTO webmail_thread_heads (mailbox_id, thread_id, latest_date, latest_id)
SELECT m.mailbox_id, m.thread_id, m.internal_date, m.id
  FROM messages m
 WHERE m.id = (SELECT x.id FROM messages x
                WHERE x.mailbox_id = m.mailbox_id AND x.thread_id = m.thread_id
                ORDER BY x.internal_date DESC, x.id DESC LIMIT 1);

CREATE TRIGGER webmail_thread_heads_ai AFTER INSERT ON messages
BEGIN
    INSERT INTO webmail_thread_heads (mailbox_id, thread_id, latest_date, latest_id)
    VALUES (NEW.mailbox_id, NEW.thread_id, NEW.internal_date, NEW.id)
    ON CONFLICT (mailbox_id, thread_id) DO UPDATE
       SET latest_date = excluded.latest_date, latest_id = excluded.latest_id
     WHERE (excluded.latest_date, excluded.latest_id) > (webmail_thread_heads.latest_date, webmail_thread_heads.latest_id);
END;

CREATE TRIGGER webmail_thread_heads_ad AFTER DELETE ON messages
BEGIN
    DELETE FROM webmail_thread_heads WHERE mailbox_id = OLD.mailbox_id AND thread_id = OLD.thread_id;
    INSERT INTO webmail_thread_heads (mailbox_id, thread_id, latest_date, latest_id)
    SELECT mailbox_id, thread_id, internal_date, id FROM messages
     WHERE mailbox_id = OLD.mailbox_id AND thread_id = OLD.thread_id
     ORDER BY internal_date DESC, id DESC LIMIT 1;
END;

-- Threads merge when a message connects them (store.assignThread).
CREATE TRIGGER webmail_thread_heads_au AFTER UPDATE OF thread_id ON messages
WHEN OLD.thread_id <> NEW.thread_id
BEGIN
    DELETE FROM webmail_thread_heads WHERE mailbox_id = OLD.mailbox_id AND thread_id = OLD.thread_id;
    INSERT INTO webmail_thread_heads (mailbox_id, thread_id, latest_date, latest_id)
    SELECT mailbox_id, thread_id, internal_date, id FROM messages
     WHERE mailbox_id = OLD.mailbox_id AND thread_id = OLD.thread_id
     ORDER BY internal_date DESC, id DESC LIMIT 1;
    INSERT INTO webmail_thread_heads (mailbox_id, thread_id, latest_date, latest_id)
    VALUES (NEW.mailbox_id, NEW.thread_id, NEW.internal_date, NEW.id)
    ON CONFLICT (mailbox_id, thread_id) DO UPDATE
       SET latest_date = excluded.latest_date, latest_id = excluded.latest_id
     WHERE (excluded.latest_date, excluded.latest_id) > (webmail_thread_heads.latest_date, webmail_thread_heads.latest_id);
END;

-- Hide-my-email aliases in admin views (docs/ARCHITECTURE.md 5b). hidden = 1
-- marks a queue entry sent from an alias (envelope or header From), a forward
-- of mail an alias received, or a DSN back to an alias. The admin queue, the
-- spam review and the delivery log then show no user id for it, and the
-- ?userId= filters leave it out. Set at submission (Queue.submitTx).
ALTER TABLE outbound_messages ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;
ALTER TABLE outbound_spam ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;

-- Existing rows: the addresses as stored, and without a +tag. The aliases
-- module's migrations run first (owners apply alphabetically), and the
-- outbound package imports it, so aliases_issued exists.
UPDATE outbound_messages SET hidden = 1 WHERE EXISTS (SELECT 1 FROM aliases_issued a WHERE a.email IN (
    lower(mail_from), lower(header_from), lower(forwarded_for),
    lower(CASE WHEN instr(mail_from, '+') BETWEEN 1 AND instr(mail_from, '@')
        THEN substr(mail_from, 1, instr(mail_from, '+') - 1) || substr(mail_from, instr(mail_from, '@')) ELSE mail_from END),
    lower(CASE WHEN instr(header_from, '+') BETWEEN 1 AND instr(header_from, '@')
        THEN substr(header_from, 1, instr(header_from, '+') - 1) || substr(header_from, instr(header_from, '@')) ELSE header_from END),
    lower(CASE WHEN instr(forwarded_for, '+') BETWEEN 1 AND instr(forwarded_for, '@')
        THEN substr(forwarded_for, 1, instr(forwarded_for, '+') - 1) || substr(forwarded_for, instr(forwarded_for, '@')) ELSE forwarded_for END)));

UPDATE outbound_messages SET hidden = 1 WHERE hidden = 0 AND kind = 'system' AND EXISTS (
    SELECT 1 FROM outbound_rcpts r JOIN aliases_issued a ON a.email IN (lower(r.rcpt),
        lower(CASE WHEN instr(r.rcpt, '+') BETWEEN 1 AND instr(r.rcpt, '@')
            THEN substr(r.rcpt, 1, instr(r.rcpt, '+') - 1) || substr(r.rcpt, instr(r.rcpt, '@')) ELSE r.rcpt END))
    WHERE r.message_id = outbound_messages.id);

UPDATE outbound_spam SET hidden = 1 WHERE
    EXISTS (SELECT 1 FROM outbound_messages m WHERE m.id = outbound_spam.message_id AND m.hidden = 1)
    OR EXISTS (SELECT 1 FROM aliases_issued a WHERE a.email IN (lower(mail_from),
        lower(CASE WHEN instr(mail_from, '+') BETWEEN 1 AND instr(mail_from, '@')
            THEN substr(mail_from, 1, instr(mail_from, '+') - 1) || substr(mail_from, instr(mail_from, '@')) ELSE mail_from END)));

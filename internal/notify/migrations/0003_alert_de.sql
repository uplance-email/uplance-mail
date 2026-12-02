-- German title and body of an alert, for the alert mail to recipients
-- whose language is German (mail.go, mailLang); '' = the alert has only the
-- English texts, which the mail then uses for everyone.

ALTER TABLE notify_alerts ADD COLUMN title_de TEXT NOT NULL DEFAULT '';
ALTER TABLE notify_alerts ADD COLUMN body_de  TEXT NOT NULL DEFAULT '';

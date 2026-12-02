-- What an app password signs in to: a space-separated set of "imap", "smtp"
-- and "dav" (store.AppScopes). App passwords made before this keep all three.
ALTER TABLE app_passwords ADD COLUMN scopes TEXT NOT NULL DEFAULT 'imap smtp dav';

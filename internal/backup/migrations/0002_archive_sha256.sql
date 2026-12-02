-- sha256 of the encrypted archive as uploaded: the operator's proof of origin
-- for "backup restore -sha256" (the bucket manifest can be rewritten by anyone
-- with write access to the bucket).
ALTER TABLE backup_runs ADD COLUMN archive_sha256 TEXT NOT NULL DEFAULT '';

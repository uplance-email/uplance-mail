-- Sealed contacts and calendars (docs/E2EE.md, stage D). A sealed object's
-- data is an OpenPGP message (binary, SEIPDv1) of the vCard or iCalendar
-- text, encrypted to the owner's key; for cards, enc_summary is one of the
-- JSON the web app lists them by (davcore.Summary). full_name and search
-- stay empty and the card has no dav_emails rows. size stays the plaintext
-- size (getcontentlength); stored_size is the ciphertext, which the storage
-- limits count (NULL for rows from before: their size is what is stored).
-- A sealed collection keeps its display name and description in enc_props
-- (sealed JSON {displayName, description}) and leaves the columns empty.
ALTER TABLE dav_collections ADD COLUMN enc_props BLOB;
ALTER TABLE dav_objects ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dav_objects ADD COLUMN enc_summary BLOB;
ALTER TABLE dav_objects ADD COLUMN stored_size INTEGER;

-- Once sealed, an object never goes back to plaintext, from any path (like
-- messages_seal_only for mail).
CREATE TRIGGER dav_objects_seal_only BEFORE UPDATE OF sealed ON dav_objects
WHEN OLD.sealed = 1 AND NEW.sealed = 0
BEGIN
    SELECT RAISE(ABORT, 'dav_objects: a sealed object cannot become plaintext');
END;

-- What is still plaintext, per user (the sealing job of a later stage).
CREATE INDEX dav_objects_plain ON dav_objects (user_id) WHERE sealed = 0;

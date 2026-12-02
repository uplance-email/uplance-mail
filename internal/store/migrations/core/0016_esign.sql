-- Documents the team signs inside the app (store/esign.go, docs/TEAM.md
-- "Signed commitments"): the commitment to the secrecy of
-- telecommunications every team member signs before getting a role.
--
-- A document is a run of versions under one slug. Each version is
-- immutable: its exact body, the SHA-256 of that body (hex), its title and
-- whether it is required before a team role. Saving a new version retires
-- the one before (retired_at), the only column that changes later.
CREATE TABLE esign_documents (
    id         INTEGER PRIMARY KEY,
    slug       TEXT    NOT NULL,
    version    INTEGER NOT NULL,
    title      TEXT    NOT NULL,
    body       TEXT    NOT NULL,
    sha256     TEXT    NOT NULL,
    required   INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    created_by INTEGER REFERENCES users (id) ON DELETE SET NULL,
    retired_at INTEGER NOT NULL DEFAULT 0,
    UNIQUE (slug, version)
);
CREATE UNIQUE INDEX esign_documents_current ON esign_documents (slug) WHERE retired_at = 0;

CREATE TRIGGER esign_documents_immutable
BEFORE UPDATE OF slug, version, title, body, sha256, required, created_at ON esign_documents
BEGIN
    SELECT RAISE(ABORT, 'esign: a document version is immutable');
END;

CREATE TRIGGER esign_documents_keep
BEFORE DELETE ON esign_documents
BEGIN
    SELECT RAISE(ABORT, 'esign: document versions are kept');
END;

-- A request to sign one document version, and once signed, the signature.
-- The signature outlives the signer's account: user_id is set to NULL when
-- the account is deleted, and the name and address typed or held at signing
-- stay. Only when and how, never where from: no IP address, no user agent.
--
-- status: pending → signed → countersigned, or pending → withdrawn.
-- withdrawn_reason: '' (the owner withdrew it) or 'new_version' (a newer
-- version of the document was saved). Unsigned requests (pending or
-- withdrawn) are deleted with the account (DeleteUser).
-- evidence is the canonical JSON of what was signed (document, version,
-- hash, signer name, address and account id, the confirmation ticked and
-- its language, time, method), evidence_sha256 its SHA-256;
-- countersign_evidence / countersign_sha256 the same for the countersignature
-- (it includes evidence_sha256). A signed row is never deleted or replaced,
-- and the only changes to it are the countersignature (once) and the
-- account references going to NULL when an account is deleted.
CREATE TABLE esign_requests (
    id                   INTEGER PRIMARY KEY,
    document_id          INTEGER NOT NULL REFERENCES esign_documents (id),
    user_id              INTEGER REFERENCES users (id) ON DELETE SET NULL,
    email                TEXT    NOT NULL,
    requested_by         INTEGER REFERENCES users (id) ON DELETE SET NULL,
    requested_at         INTEGER NOT NULL,
    status               TEXT    NOT NULL DEFAULT 'pending',
    withdrawn_at         INTEGER NOT NULL DEFAULT 0,
    withdrawn_reason     TEXT    NOT NULL DEFAULT '',
    signed_at            INTEGER NOT NULL DEFAULT 0,
    signer_name          TEXT    NOT NULL DEFAULT '',
    signer_email         TEXT    NOT NULL DEFAULT '',
    signer_method        TEXT    NOT NULL DEFAULT '',
    evidence             TEXT    NOT NULL DEFAULT '',
    evidence_sha256      TEXT    NOT NULL DEFAULT '',
    countersigned_at     INTEGER NOT NULL DEFAULT 0,
    countersigner_id     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    countersigner_name   TEXT    NOT NULL DEFAULT '',
    countersigner_email  TEXT    NOT NULL DEFAULT '',
    countersigner_method TEXT    NOT NULL DEFAULT '',
    countersign_evidence TEXT    NOT NULL DEFAULT '',
    countersign_sha256   TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX esign_requests_user ON esign_requests (user_id, status);
CREATE INDEX esign_requests_document ON esign_requests (document_id);
CREATE UNIQUE INDEX esign_requests_pending ON esign_requests (document_id, user_id) WHERE status = 'pending';

CREATE TRIGGER esign_requests_signed_keep
BEFORE DELETE ON esign_requests
WHEN OLD.signed_at > 0
BEGIN
    SELECT RAISE(ABORT, 'esign: signatures are kept');
END;

-- A signed row allows two changes, nothing else:
--  * an account is deleted (ON DELETE SET NULL): user_id, requested_by or
--    countersigner_id go to NULL, every other column stays;
--  * the countersignature: signed → countersigned with countersigned_at and
--    the countersign columns filled, every other column stays.
CREATE TRIGGER esign_requests_signed_fixed
BEFORE UPDATE ON esign_requests
WHEN OLD.signed_at > 0 AND NOT (
    NEW.id IS OLD.id AND NEW.document_id IS OLD.document_id AND NEW.email IS OLD.email
    AND NEW.requested_at IS OLD.requested_at AND NEW.withdrawn_at IS OLD.withdrawn_at AND NEW.withdrawn_reason IS OLD.withdrawn_reason
    AND NEW.signed_at IS OLD.signed_at AND NEW.signer_name IS OLD.signer_name AND NEW.signer_email IS OLD.signer_email
    AND NEW.signer_method IS OLD.signer_method AND NEW.evidence IS OLD.evidence AND NEW.evidence_sha256 IS OLD.evidence_sha256
    AND (NEW.user_id IS OLD.user_id OR NEW.user_id IS NULL)
    AND (NEW.requested_by IS OLD.requested_by OR NEW.requested_by IS NULL)
    AND (
        (NEW.status IS OLD.status AND (NEW.countersigner_id IS OLD.countersigner_id OR NEW.countersigner_id IS NULL)
            AND NEW.countersigned_at IS OLD.countersigned_at AND NEW.countersigner_name IS OLD.countersigner_name
            AND NEW.countersigner_email IS OLD.countersigner_email AND NEW.countersigner_method IS OLD.countersigner_method
            AND NEW.countersign_evidence IS OLD.countersign_evidence AND NEW.countersign_sha256 IS OLD.countersign_sha256)
        OR
        (OLD.status = 'signed' AND NEW.status = 'countersigned' AND OLD.countersigned_at = 0 AND NEW.countersigned_at > 0
            AND NEW.user_id IS OLD.user_id AND NEW.requested_by IS OLD.requested_by
            AND NEW.countersigner_name <> '' AND NEW.countersigner_email <> '' AND NEW.countersigner_method <> ''
            AND NEW.countersign_evidence <> '' AND NEW.countersign_sha256 <> '')
    )
)
BEGIN
    SELECT RAISE(ABORT, 'esign: a signature is fixed');
END;

-- No row is written over (INSERT OR REPLACE with a used id).
CREATE TRIGGER esign_requests_no_replace
BEFORE INSERT ON esign_requests
WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM esign_requests WHERE id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'esign: a request is never replaced');
END;

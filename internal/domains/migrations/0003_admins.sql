-- Domain administrators: users besides the owner who may manage the
-- mailboxes and aliases of one domain (see admins.go). Granted by the owner
-- of a user domain or by a global admin (any domain, platform ones too).
CREATE TABLE domains_admins (
    domain_id  INTEGER NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    added_by   INTEGER NOT NULL DEFAULT 0,             -- user id of the granter; 0 = CLI / import
    created_at INTEGER NOT NULL,
    PRIMARY KEY (domain_id, user_id)
) WITHOUT ROWID;
CREATE INDEX domains_admins_user ON domains_admins (user_id);

-- What domain administrators created on platform domains. Platform domains
-- have no owner whose limits apply, so these rows are what the platform
-- tier's mailbox and alias limits are counted against (per domain).
CREATE TABLE domains_platform_mailboxes (
    user_id    INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    domain_id  INTEGER NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    created_by INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX domains_platform_mailboxes_domain ON domains_platform_mailboxes (domain_id);

CREATE TABLE domains_platform_aliases (
    address_id INTEGER PRIMARY KEY REFERENCES addresses (id) ON DELETE CASCADE,
    domain_id  INTEGER NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    created_by INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX domains_platform_aliases_domain ON domains_platform_aliases (domain_id);

-- Spam blocks of mail sent from a hide-my-email alias count for the alias,
-- not for its owner (docs/ARCHITECTURE.md 5b, "Sanctions"). alias is the
-- alias's base address (no +tag) when the block was mail from one of the
-- user's own aliases, else ''. The suspension count (noteBlock) leaves such
-- rows out; noteAliasBlock counts them per alias. Never shown in a view.
ALTER TABLE outbound_spam ADD COLUMN alias TEXT NOT NULL DEFAULT '';
CREATE INDEX outbound_spam_alias ON outbound_spam (alias, created_at) WHERE alias <> '';

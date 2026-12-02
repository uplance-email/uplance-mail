-- from_alias: the message was sent from a hide-my-email alias (internal/aliases),
-- recorded when it is created. Its /s/ page never offers the account key for a
-- reply, also after the alias is deleted (a live lookup would then miss it).
-- Rows from before this column read 0: the check falls back to the alias
-- register (aliases.Issued, which outlives a deleted alias).
ALTER TABLE securemsg_messages ADD COLUMN from_alias INTEGER NOT NULL DEFAULT 0;

-- Queue messages whose "queued" delivery log row was written while they
-- were on hold (spam scan or moderator review): their recipients are
-- logged as "…@domain" until the hold is released (docs/TEAM.md, held
-- mail). See syncOutboundHeld.
CREATE TABLE logs_outbound_held (
    queue_id INTEGER PRIMARY KEY
);

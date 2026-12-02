-- Team roles on Discord (store/staff.go). staff_synced is the staff role a
-- linked member's Discord roles were last matched to ('' = none; a
-- suspended account counts as none). The worker compares it with
-- users.staff_role every minute and on store.EventRoleChanged, so a role
-- change the event bus did not deliver (an overflow, the CLI while the
-- server was down) still reaches Discord. The Uplance role, not a Discord
-- role id: changed role ids are the resync's job (discord_retired_roles).
ALTER TABLE discord_links ADD COLUMN staff_synced TEXT NOT NULL DEFAULT '';

-- Team roles (internal/store/staff.go) replace the desk's own list: every
-- account in support_staff without a role gets the role support, so nobody
-- loses the desk at the upgrade (administrators keep theirs: admin).
--
-- This writes a core table, which feature sets normally leave alone: only
-- this set knows support_staff, and it runs after core (0010 added
-- users.staff_role), so the copy cannot live there.
--
-- support_staff stays, unused and no longer written: a downgrade to a
-- release without roles still finds the old list.

UPDATE users SET staff_role = 'support'
    WHERE staff_role = '' AND id IN (SELECT user_id FROM support_staff);

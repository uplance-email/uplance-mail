-- Staff roles (internal/store/staff.go): '' (none), support, moderator,
-- admin, owner. is_admin stays and the store keeps it equal to
-- staff_role IN ('admin', 'owner'), so every existing administrator check
-- keeps meaning "admin or owner". Every administrator becomes an admin; at
-- most one owner (the index), and none until root names one on the server
-- (`uplancemail user role <email> owner`) or the owner hands it over.

ALTER TABLE users ADD COLUMN staff_role TEXT NOT NULL DEFAULT ''
    CHECK (staff_role IN ('', 'support', 'moderator', 'admin', 'owner'));

UPDATE users SET staff_role = 'admin' WHERE is_admin = 1;

CREATE UNIQUE INDEX users_one_owner ON users(staff_role) WHERE staff_role = 'owner';

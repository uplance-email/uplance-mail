package auth

// StaffAccessSQL is an SQL condition on a users row aliased u that holds when
// AdminAccess lets u use their staff role: SettingRequireAdminMFA is off
// (explicitly "0"), or u has two-factor authentication on (mfaEnabled). For
// queries that pick staff to tell something only the staff routes show (the
// moderation events), so that nobody kept out of those routes is told.
// TestStaffAccessSQL keeps it in step with AdminAccess.
const StaffAccessSQL = `(COALESCE((SELECT trim(value, ' ' || char(9) || char(10) || char(13)) FROM settings
		WHERE key = '` + SettingRequireAdminMFA + `'), '') = '0'
	OR EXISTS (SELECT 1 FROM auth_totp WHERE user_id = u.id AND confirmed_at > 0)
	OR EXISTS (SELECT 1 FROM auth_passkeys WHERE user_id = u.id))`

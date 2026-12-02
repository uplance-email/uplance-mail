package store

import (
	"context"
	"strings"
)

// Role addresses: every mail domain must accept postmaster (RFC 5321
// section 4.5.1), and abuse is where reports about it are sent (RFC 2142).
// When no address row of a verified local domain matches one (no explicit
// address, no catch-all), delivery routes it with RoleTargets: no mailbox
// or address row is created.
var roleLocalParts = map[string]bool{"postmaster": true, "abuse": true}

// IsRoleLocalPart reports whether local (lower case, no "+tag") is a role
// address that every domain accepts.
func IsRoleLocalPart(local string) bool { return roleLocalParts[local] }

// SettingRoleAddresses chooses where role addresses of platform domains go:
//
//	unset or "admins"  the active platform administrators (the default)
//	"off"              nowhere: they are refused like any unknown address
//	addresses          a comma- or space-separated list of addresses (local
//	                   or external) the mail is forwarded to
//
// User domains always go to their owner while the owner is active, and to
// this default otherwise.
const SettingRoleAddresses = "delivery.role_addresses"

// RoleTargets returns where a role address of the verified local domain
// goes when no address row matches it: local users, and addresses to
// forward to. Both empty means it is refused.
func (s *Store) RoleTargets(ctx context.Context, domain string) (users []int64, forwards []string, err error) {
	var owner int64
	var ownerActive bool
	err = s.r.QueryRowContext(ctx, `SELECT COALESCE(d.owner_user_id, 0), COALESCE(u.status = ?, 0)
		FROM domains d LEFT JOIN users u ON u.id = d.owner_user_id
		WHERE d.name = ? AND d.verified_at > 0`, UserActive, domain).Scan(&owner, &ownerActive)
	if err != nil {
		return nil, nil, notFound(err)
	}
	if owner != 0 && ownerActive {
		return []int64{owner}, nil, nil
	}
	v, _, err := s.GetSetting(ctx, SettingRoleAddresses)
	if err != nil {
		return nil, nil, err
	}
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "off":
		return nil, nil, nil
	case "", "admins":
		rows, err := s.r.QueryContext(ctx, `SELECT id FROM users WHERE is_admin = 1 AND status = ? ORDER BY id`, UserActive)
		if err != nil {
			return nil, nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, nil, err
			}
			users = append(users, id)
		}
		return users, nil, rows.Err()
	}
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if _, _, err := SplitAddress(f); err == nil {
			forwards = append(forwards, f)
		}
	}
	return nil, forwards, nil
}

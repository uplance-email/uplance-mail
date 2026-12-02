package discord

import (
	"context"
	"net/http"
	"strconv"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func (s *service) adminRoutes() {
	api := s.a.API
	api.Admin("GET /api/admin/discord", s.adminGet)
	api.Admin("PUT /api/admin/discord", s.adminPut)
	api.Admin("POST /api/admin/discord/sync", s.adminSync)
}

// EnvDTO is one environment variable: whether it is set, never its value.
type EnvDTO struct {
	Name string `json:"name"`
	Set  bool   `json:"set"`
}

// AdminDTO is the admin page. Links are a count only: who is linked is not
// shown anywhere.
type AdminDTO struct {
	Configured        bool        `json:"configured"`
	Env               []EnvDTO    `json:"env"`
	Problems          []string    `json:"problems"`
	RedirectURI       string      `json:"redirectUri"`
	Enabled           bool        `json:"enabled"`
	RoleVerified      string      `json:"roleVerified"`
	RoleEarlyAdopter  string      `json:"roleEarlyAdopter"`
	EarlyAdopterCount int64       `json:"earlyAdopterCount"`
	RoleTeam          string      `json:"roleTeam"`
	RoleModerator     string      `json:"roleModerator"`
	RoleSupport       string      `json:"roleSupport"`
	Linked            int64       `json:"linked"`
	Syncing           bool        `json:"syncing"`
	LastSync          *syncResult `json:"lastSync"`
	// RoleError: the last refused role change outside a resync (a link, a
	// staff role change, a queued removal); nil once a clean run followed.
	RoleError *roleError `json:"roleError"`
	// LastCheck: the last role check against the member list (audit.go).
	LastCheck *auditResult `json:"lastCheck"`
}

func (s *service) adminDTO(ctx context.Context) (*AdminDTO, error) {
	rc := s.roles(ctx)
	d := &AdminDTO{Configured: s.cfg.ok(), Problems: append([]string{}, s.cfg.problems...), RedirectURI: s.cfg.redirectURI,
		Enabled: s.enabled(ctx), RoleVerified: rc.verified, RoleEarlyAdopter: rc.early, EarlyAdopterCount: rc.count,
		RoleTeam: rc.team, RoleModerator: rc.moderator, RoleSupport: rc.support,
		Syncing: s.syncing.Load(), LastSync: s.lastSync(ctx), RoleError: s.lastRoleError(ctx),
		LastCheck: s.lastAudit(ctx)}
	for _, e := range []struct {
		name string
		val  string
	}{{EnvClientID, s.cfg.clientID}, {EnvClientSecret, s.cfg.clientSecret}, {EnvBotToken, s.cfg.botToken}, {EnvGuildID, s.cfg.guildID}} {
		d.Env = append(d.Env, EnvDTO{Name: e.name, Set: e.val != ""})
	}
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM discord_links`).Scan(&d.Linked); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *service) adminGet(w http.ResponseWriter, r *http.Request) error {
	d, err := s.adminDTO(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

// SettingsInput is PUT /api/admin/discord. A field left out keeps its value;
// a role id "" means no role.
type SettingsInput struct {
	Enabled           *bool   `json:"enabled"`
	RoleVerified      *string `json:"roleVerified"`
	RoleEarlyAdopter  *string `json:"roleEarlyAdopter"`
	EarlyAdopterCount *int64  `json:"earlyAdopterCount"`
	RoleTeam          *string `json:"roleTeam"`      // owner and admin
	RoleModerator     *string `json:"roleModerator"` // moderator
	RoleSupport       *string `json:"roleSupport"`   // support
}

const maxEarlyCount = 1_000_000

func (s *service) adminPut(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in SettingsInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	fields := map[string]string{}
	before := s.roles(ctx)
	// The role ids in the order a clash is reported in: on the later one.
	ids := []struct {
		field, setting, name string
		in                   *string
		val                  string // as it will be
	}{
		{"roleVerified", SettingRoleVerified, "Verified", in.RoleVerified, before.verified},
		{"roleEarlyAdopter", SettingRoleEarly, "Early Adopter", in.RoleEarlyAdopter, before.early},
		{"roleTeam", SettingRoleTeam, "Team", in.RoleTeam, before.team},
		{"roleModerator", SettingRoleModerator, "Moderator", in.RoleModerator, before.moderator},
		{"roleSupport", SettingRoleSupport, "Support", in.RoleSupport, before.support},
	}
	for i := range ids {
		if v := ids[i].in; v != nil {
			ids[i].val = *v
			if *v != "" && !snowflake(*v) {
				fields[ids[i].field] = "Not a Discord id (digits only, 15–20 of them)."
			}
		}
	}
	// Checked against the settings as they will be, not only the fields of
	// this request: one role id serves one purpose.
	for i := range ids {
		for j := range i {
			if ids[i].val != "" && ids[i].val == ids[j].val && fields[ids[i].field] == "" {
				fields[ids[i].field] = "Must differ from the " + ids[j].name + " role."
			}
		}
	}
	if in.EarlyAdopterCount != nil && (*in.EarlyAdopterCount < 0 || *in.EarlyAdopterCount > maxEarlyCount) {
		fields["earlyAdopterCount"] = "Between 0 and 1000000."
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	set := map[string]string{}
	if in.Enabled != nil {
		set[SettingEnabled] = map[bool]string{true: "1", false: "0"}[*in.Enabled]
	}
	for _, x := range ids {
		if x.in != nil {
			set[x.setting] = *x.in
		}
	}
	if in.EarlyAdopterCount != nil {
		set[SettingEarlyCount] = strconv.FormatInt(*in.EarlyAdopterCount, 10)
	}
	for k, v := range set {
		if err := s.st.SetSetting(ctx, k, v); err != nil {
			return err
		}
	}
	after := s.roles(ctx)
	if err := s.retireRoles(ctx, before, after); err != nil {
		return err
	}
	u := httpapi.UserFrom(ctx)
	if err := s.st.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "discord.settings",
		Detail: map[string]any{"enabled": s.enabled(ctx), "earlyAdopterCount": after.count}}); err != nil {
		s.log.Warn("audit write failed", "action", "discord.settings", "err", err)
	}
	if s.cfg.ok() {
		s.requestSync()
	}
	d, err := s.adminDTO(ctx)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

// retireRoles records the role ids the settings no longer use: they are
// taken back from everyone at the next resync (kept in the database until
// then). A role id in use again, for any purpose, is no longer retired; one
// that moved to another purpose is matched by the rules instead.
func (s *service) retireRoles(ctx context.Context, before, after roleConfig) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		for _, r := range before.ids() {
			if after.uses(r) {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO discord_retired_roles (role_id, retired_at) VALUES (?, ?)`,
				r, s.now().UnixMilli()); err != nil {
				return err
			}
		}
		for _, r := range after.ids() {
			if _, err := tx.ExecContext(ctx, `DELETE FROM discord_retired_roles WHERE role_id = ?`, r); err != nil {
				return err
			}
		}
		return nil
	})
}

// retiredRoles lists the role ids still to be taken back.
func (s *service) retiredRoles(ctx context.Context) ([]string, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT role_id FROM discord_retired_roles ORDER BY retired_at, role_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *service) adminSync(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if !s.cfg.ok() {
		return httpapi.Conflict("discord_not_configured", "Discord is not configured on this server.")
	}
	u := httpapi.UserFrom(ctx)
	if err := s.st.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "discord.sync"}); err != nil {
		s.log.Warn("audit write failed", "action", "discord.sync", "err", err)
	}
	s.requestSync()
	httpapi.JSON(w, http.StatusAccepted, map[string]bool{"started": true})
	return nil
}

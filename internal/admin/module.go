// Package admin is the HTTP API of the admin panel: users (list, create,
// suspend, quota, tier, delete), platform domains and their signup switch,
// tiers and limits, reserved names, instance settings (signup on/off), the
// audit log and system status. Owner: the "admin" feature agent, together
// with web/src/features/admin.
//
// Routes: /api/admin/* registered with a.API.Admin (session + CSRF + admin
// role are enforced by the router), the user lookups and the account
// actions the smaller team roles may take with a.API.Staff (store/staff.go).
// Exception: /api/admin/outbound/* and /api/admin/inbound/* belong to those
// modules.
//
// It is a thin layer over the store: ListUsers / UpdateUser / DeleteUser /
// SetUserTier / SetUserSendLimits, ListDomains / CreateDomain{Kind:
// store.DomainPlatform} / SetDomainSignupOpen, ListTiers / SaveTier /
// DeleteTier, ListReservedNames / AddReservedName / DeleteReservedName,
// GetSetting / SetSetting (store.SettingSignupEnabled), ListAudit. Record
// every change with a.Store.Audit(Actor: "web"). Listing queries the typed
// API does not cover (search, counts) may read through a.Store.Reader().
//
// Own tables are prefixed "admin_" and registered through Module.Migrations.
//
// Implemented:
//
//	GET    /api/admin/stats                      dashboard numbers
//	GET    /api/admin/users                      team: ?q=&status=active|suspended&admin=1&role=&tier=&signin=&cursor=&limit=
//	                                             (q: email, name, or an account number or its first 5+ characters;
//	                                             role: owner|admin|moderator|support, staff = any, none;
//	                                             signin=v1, admins: the accounts still on sign-in v1, StatsDTO.SignInV1)
//	POST   /api/admin/users                      {email, password, displayName, isAdmin, tierId, quotaBytes}
//	                                             (isAdmin: the owner only)
//	GET    /api/admin/users/{id}                 team: detail: user, limits, addresses, domains, counts, recent audit
//	PATCH  /api/admin/users/{id}                 moderator: {status?}; admin also {displayName?, quotaBytes?, tierId?,
//	                                             applyTierQuota?, sendLimits?{perHour, perDay}}; roles: PUT …/role
//	POST   /api/admin/users/{id}/password        support: {password}
//	DELETE /api/admin/users/{id}
//	GET    /api/admin/domains                    ?q=&kind=platform|user&cursor=&limit=
//	POST   /api/admin/domains                    {name, signupOpen}: platform domain, verified, with DKIM key
//	PATCH  /api/admin/domains/{id}               {signupOpen} (platform domains)
//	DELETE /api/admin/domains/{id}
//	GET    /api/admin/tiers  POST /api/admin/tiers  PUT|DELETE /api/admin/tiers/{id}
//	GET    /api/admin/reserved-names  POST /api/admin/reserved-names  DELETE /api/admin/reserved-names/{name}
//	GET    /api/admin/settings  PUT /api/admin/settings   {signupEnabled, webEmailLogin, roleAddresses, sales}
//	                                             (GET adds users, unconfirmedNumbers)
//	GET    /api/admin/audit                      ?action=&actor=&user=&q=&cursor=&limit=
//
// "team" is every staff role, "support" and "moderator" those roles and
// above; the rest is the administrators'. Every change of an account needs
// a rank above its owner's (store.User.MayActOn, 403 "rank").
//
// The DNS report and addresses of any domain are served by the domains
// package (/api/domains/{id}/..., admins may open every domain).
package admin

import (
	"net/http"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func init() {
	app.Register(app.Module{
		Name: "admin",
		Init: func(a *app.App) error {
			h := &handlers{a: a, st: a.Store}
			h.routes()
			return nil
		},
	})
}

type handlers struct {
	a  *app.App
	st *store.Store
}

func (h *handlers) routes() {
	api := h.a.API
	api.Admin("GET /api/admin/stats", h.stats)

	// Looking accounts up is for the whole team; changing them follows the
	// role (updateUser checks each field) and the rank (ActOn).
	api.Staff(store.PermUsers, "GET /api/admin/users", h.listUsers)
	api.Admin("POST /api/admin/users", h.createUser)
	api.Admin("POST /api/admin/users/{id}/setup-link", h.setupLink)
	api.Staff(store.PermUsers, "GET /api/admin/users/{id}", h.getUser)
	api.Staff(store.PermModerate, "PATCH /api/admin/users/{id}", h.updateUser)
	api.Staff(store.PermSupport, "POST /api/admin/users/{id}/password", h.userPassword)
	api.Admin("DELETE /api/admin/users/{id}", h.deleteUser)
	api.Admin("PUT /api/admin/users/{id}/role", h.setRole)
	api.Admin("GET /api/admin/team", h.team)

	api.Admin("GET /api/admin/domains", h.listDomains)
	api.Admin("POST /api/admin/domains", h.createDomain)
	api.Admin("PATCH /api/admin/domains/{id}", h.updateDomain)
	api.Admin("DELETE /api/admin/domains/{id}", h.deleteDomain)
	h.pairedRoutes()

	api.Admin("GET /api/admin/tiers", h.listTiers)
	api.Admin("POST /api/admin/tiers", h.createTier)
	api.Admin("PUT /api/admin/tiers/{id}", h.updateTier)
	api.Admin("DELETE /api/admin/tiers/{id}", h.deleteTier)

	api.Admin("GET /api/admin/reserved-names", h.listReserved)
	api.Admin("POST /api/admin/reserved-names", h.addReserved)
	api.Admin("DELETE /api/admin/reserved-names/{name}", h.deleteReserved)

	api.Admin("GET /api/admin/settings", h.getSettings)
	api.Admin("PUT /api/admin/settings", h.putSettings)

	api.Admin("GET /api/admin/audit", h.listAudit)
}

func (h *handlers) audit(r *http.Request, action, target string, detail map[string]any) {
	e := store.AuditEntry{Actor: "web", Action: action, Target: target, Detail: detail}
	if u := httpapi.UserFrom(r.Context()); u != nil {
		e.UserID = u.ID
	}
	if err := h.st.Audit(r.Context(), e); err != nil {
		h.a.Log.Warn("admin: audit", "err", err)
	}
}

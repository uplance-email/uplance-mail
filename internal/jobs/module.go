// Package jobs is the job board: the team writes postings on /admin/jobs,
// visitors read the open ones on /jobs and apply through a form, and the
// applications are read and handled in the admin panel only. The applicant
// gets one automatic confirmation mail (confirm.go), nothing else by mail.
// Owner: the jobs feature, together with the /jobs and /admin/jobs pages of
// the web app.
//
// Routes:
//
//	GET    /api/public/jobs                        public: {jobs: [PublicListItem]} open postings, newest first (rate-limited)
//	GET    /api/public/jobs/{slug}                 public: PublicPosting; 404 not_found unless open
//	POST   /api/public/jobs/{slug}/apply           public: ApplyInput → 201 {ok: true}, also for a repeat (limited, apply.go)
//	GET    /api/admin/jobs                         admin: {jobs: [AdminPosting]} every status, newest first
//	POST   /api/admin/jobs                         admin: PostingInput → 201 AdminPosting (409 slug_taken)
//	GET    /api/admin/jobs/{id}                    admin: AdminPosting
//	PUT    /api/admin/jobs/{id}                    admin: PostingInput → AdminPosting (empty slug keeps the current one)
//	DELETE /api/admin/jobs/{id}                    admin: 204; its applications go with it
//	GET    /api/admin/jobs/{id}/applications       admin: {applications: [ApplicationDTO]} newest first
//	PATCH  /api/admin/jobs/applications/{id}       admin: {status?, note?} → ApplicationDTO
//	DELETE /api/admin/jobs/applications/{id}       admin: 204
//
// Timestamps are unix ms numbers. Validation errors are 400 "invalid" with
// per-field reasons in "fields" (required | too_long | too_many | invalid).
//
// Every admin write is audited (jobs.create, jobs.edit, jobs.delete,
// jobs.application.update, jobs.application.delete) with ids, slug and
// status only, never what an applicant wrote. A new application raises the
// admin alert "jobs.application" (internal/notify) naming only the posting
// (linked to /admin/jobs/{id}#applications) and queues the confirmation to
// the applicant from the system sender (title and name only, skipped when
// there is no system sender);
// the form's total limit refusing one raises "jobs.apply_limit" (at most
// hourly).
//
// Privacy: applications are business data the team reads, stored readable
// in this module's tables. No IP address or user agent is kept; the form's
// limits (5 attempts per hour per client, IPv6 per /64, and the instance
// setting "jobs.apply.per_hour", default 100, in all) are in memory. A
// filled-in honeypot field and a second application from the same address
// (any case; stored as typed) for the same posting are answered like a
// success and nothing is stored or sent,
// so the form does not tell who applied. No files: applicants send https
// links (CV, portfolio).
//
// Retention (retention.go, hourly): a rejected application is deleted 6
// months after its last change, any application 12 months after it.
// Deleting a posting deletes its applications.
package jobs

import (
	"context"
	"embed"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// publicLimit bounds the public reads per client, as for the news.
var publicLimit = auth.Limit{Max: 60, Window: time.Minute}

func init() {
	var s *service
	var cancel context.CancelFunc
	app.Register(app.Module{
		Name:       "jobs",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s = newService(a)
			current = s
			s.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			ctx, cancel = context.WithCancel(ctx)
			a.Go("jobs-retention", func() error { s.runRetention(ctx); return nil })
			return nil
		},
		Stop: func(context.Context) error {
			if cancel != nil {
				cancel()
			}
			return nil
		},
	})
}

// current is the running service (one per process; tests start one at a time).
var current *service

type service struct {
	a   *app.App
	st  *store.Store
	log *slog.Logger
	now func() time.Time
}

func newService(a *app.App) *service {
	return &service{a: a, st: a.Store, log: a.Log.With("pkg", "jobs"), now: time.Now}
}

func (s *service) routes() {
	api := s.a.API
	api.Public("GET /api/public/jobs", s.publicList)
	api.Public("GET /api/public/jobs/{slug}", s.publicGet)
	api.Public("POST /api/public/jobs/{slug}/apply", s.apply)
	api.Admin("GET /api/admin/jobs", s.adminList)
	api.Admin("POST /api/admin/jobs", s.create)
	api.Admin("GET /api/admin/jobs/{id}", s.adminGet)
	api.Admin("PUT /api/admin/jobs/{id}", s.update)
	api.Admin("DELETE /api/admin/jobs/{id}", s.remove)
	api.Admin("GET /api/admin/jobs/{id}/applications", s.listApplications)
	api.Admin("PATCH /api/admin/jobs/applications/{id}", s.patchApplication)
	api.Admin("DELETE /api/admin/jobs/applications/{id}", s.deleteApplication)
}

// invalid is the 400 of a refused form: code "invalid", the reason per field.
func invalid(fields map[string]string) *httpapi.Error {
	return &httpapi.Error{Status: http.StatusBadRequest, Code: "invalid", Message: "Some fields are invalid", Fields: fields}
}

func userID(r *http.Request) int64 {
	if u := httpapi.UserFrom(r.Context()); u != nil {
		return u.ID
	}
	return 0
}

// audit records an admin action: ids, slug and status only, never text an
// applicant wrote.
func (s *service) audit(r *http.Request, action, target string, id int64, detail map[string]any) {
	e := store.AuditEntry{Actor: "web", Action: action, Target: target + ":" + strconv.FormatInt(id, 10), UserID: userID(r), Detail: detail}
	if err := s.st.Audit(r.Context(), e); err != nil {
		s.log.Warn("jobs: audit", "err", err)
	}
}

// publicAllowed takes one public read from the client's budget.
func (s *service) publicAllowed(r *http.Request) error {
	if _, ok := s.a.Auth.Take("publicjobs:"+auth.ClientKey(s.a.API.ClientIP(r)), publicLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: publicLimit.Window}
	}
	return nil
}

package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"uplancemail/internal/auth"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Limits of an application. The form mirrors them in
// web/src/features/jobs/types.ts (APPLY_LIMITS): change both together.
const (
	MaxName    = 120  // runes
	MaxEmail   = 254  // bytes
	MaxLinks   = 5    // links per application
	MaxLink    = 500  // bytes per link
	MaxMessage = 5000 // runes
	MaxNote    = 5000 // runes of the team's internal note
)

// Statuses of an application.
const (
	AppNew       = "new"
	AppReviewing = "reviewing"
	AppRejected  = "rejected"
	AppHired     = "hired"
)

var appStatuses = []string{AppNew, AppReviewing, AppRejected, AppHired}

// In-memory limits of the form (never stored): per client (IPv6 per /64),
// counting every attempt, and in all for the attempts that pass the form's
// checks, so that rotating addresses cannot bury the team in alerts. The
// total is the instance setting SettingApplyPerHour (default
// defaultApplyPerHour); when it refuses an application, the administrators
// get the alert EventApplyLimit, at most once per limitAlert window.
var (
	limitApply = auth.Limit{Max: 5, Window: time.Hour}
	limitAlert = auth.Limit{Max: 1, Window: time.Hour}
)

// SettingApplyPerHour is the instance setting with the most applications
// per hour in all (a positive number; anything else means the default).
const SettingApplyPerHour = "jobs.apply.per_hour"

const defaultApplyPerHour = 100

// EventApplication is published to every administrator for a new
// application and becomes an admin alert (internal/notify). Data:
// {postingId, applicationId, title}: the posting only, nothing the
// applicant wrote.
const EventApplication events.Type = "jobs.application"

// EventApplyLimit is published to every administrator when the total limit
// of the form refused an application (at most once an hour). Data:
// {limit}: the number per hour, nothing about the client.
const EventApplyLimit events.Type = "jobs.apply_limit"

// ApplyInput is the body of POST /api/public/jobs/{slug}/apply. Website is
// a honeypot the form hides from people.
type ApplyInput struct {
	Name    string   `json:"name"`
	Email   string   `json:"email"`
	Links   []string `json:"links"`
	Message string   `json:"message"`
	Consent bool     `json:"consent"`
	Website string   `json:"website"`
}

// normalize trims the input and returns the refused fields, or nil.
func (in *ApplyInput) normalize() map[string]string {
	f := map[string]string{}
	in.Name = oneLine(in.Name)
	switch {
	case in.Name == "":
		f["name"] = "required"
	case utf8.RuneCountInString(in.Name) > MaxName:
		f["name"] = "too_long"
	}
	in.Email = strings.TrimSpace(in.Email) // kept as typed; compared ignoring case
	switch {
	case in.Email == "":
		f["email"] = "required"
	case !validEmail(in.Email):
		f["email"] = "invalid"
	}
	links := make([]string, 0, len(in.Links))
	for _, l := range in.Links {
		if l = strings.TrimSpace(l); l == "" {
			continue // an empty row of the form
		}
		if !validLink(l) {
			f["links"] = "invalid"
		}
		links = append(links, l)
	}
	if len(links) > MaxLinks {
		f["links"] = "too_many"
	}
	in.Links = links
	in.Message = strings.TrimSpace(strings.ReplaceAll(in.Message, "\r\n", "\n"))
	switch {
	case in.Message == "":
		f["message"] = "required"
	case utf8.RuneCountInString(in.Message) > MaxMessage:
		f["message"] = "too_long"
	}
	if len(f) == 0 {
		return nil
	}
	return f
}

// validEmail accepts a plain address the team can write to: no spaces or
// control characters anywhere, and nothing in the local part that would
// change a mailto: link built from it (? & % /).
func validEmail(a string) bool {
	if len(a) > MaxEmail || strings.ContainsAny(a, "<>\"(),;:[]\\") || strings.Count(a, "@") != 1 {
		return false
	}
	for _, c := range a {
		if unicode.IsSpace(c) || unicode.IsControl(c) {
			return false
		}
	}
	local, domain, err := store.SplitAddress(a)
	return err == nil && !strings.ContainsAny(local, "?&%/") && strings.Contains(domain, ".")
}

// validLink accepts an absolute https URL with a host and no credentials.
func validLink(l string) bool {
	if len(l) > MaxLink || strings.ContainsAny(l, " \t\r\n") {
		return false
	}
	u, err := url.Parse(l)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Hostname() != ""
}

// apply is POST /api/public/jobs/{slug}/apply.
//
// The per-client limit comes first, so every attempt counts against it,
// whatever it holds. An address that already applied for the posting is
// answered like a new application (201, nothing stored, no alert, no
// confirmation mail): the form must not tell who applied.
func (s *service) apply(w http.ResponseWriter, r *http.Request) error {
	undo, allowed := s.a.Auth.Take("jobs:apply:"+auth.ClientKey(s.a.API.ClientIP(r)), limitApply)
	if !allowed {
		return &auth.RateLimitedError{RetryAfter: limitApply.Window}
	}
	var in ApplyInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	ok := func() error {
		httpapi.JSON(w, http.StatusCreated, map[string]any{"ok": true})
		return nil
	}
	if strings.TrimSpace(in.Website) != "" {
		return ok() // a bot filled in the hidden field: it learns nothing
	}
	ctx := r.Context()
	p, err := s.openPosting(ctx, r.PathValue("slug"))
	if err != nil {
		return err
	}
	if !in.Consent {
		return httpapi.BadRequest("consent_required", "Please agree to the processing of your application")
	}
	if f := in.normalize(); f != nil {
		return invalid(f)
	}
	global := auth.Limit{Max: s.applyPerHour(ctx), Window: time.Hour}
	undoAll, allowed := s.a.Auth.Take("jobs:apply_global", global)
	if !allowed {
		undo()
		s.limitReached(ctx, global.Max)
		return &auth.RateLimitedError{RetryAfter: global.Window}
	}
	links, _ := json.Marshal(in.Links)
	var id int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_applications WHERE posting_id = ? AND email = ? COLLATE NOCASE`, p.ID, in.Email).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil // already applied: nothing stored, id stays 0
		}
		now := tx.Now()
		res, err := tx.ExecContext(ctx, `INSERT INTO job_applications (posting_id, name, email, links, message, status, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 'new', ?, ?)`, p.ID, in.Name, in.Email, string(links), in.Message, now, now)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		undo()
		undoAll()
		return err
	}
	if id != 0 {
		s.toAdmins(ctx, EventApplication, map[string]any{"postingId": p.ID, "applicationId": id, "title": p.Title})
		s.confirm(ctx, in.Email, in.Name, p.Title)
	}
	// A repeat counts against both limits, like a new application.
	return ok()
}

// applyPerHour is the total limit of the form (SettingApplyPerHour).
func (s *service) applyPerHour(ctx context.Context) int {
	if v, ok, err := s.st.GetSetting(ctx, SettingApplyPerHour); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			return n
		}
	}
	return defaultApplyPerHour
}

// limitReached tells the administrators that the total limit refused an
// application, at most once per limitAlert window.
func (s *service) limitReached(ctx context.Context, limit int) {
	s.log.Warn("jobs: application limit reached", "perHour", limit)
	if _, first := s.a.Auth.Take("jobs:apply_global_alert", limitAlert); first {
		s.toAdmins(ctx, EventApplyLimit, map[string]any{"limit": limit})
	}
}

// toAdmins publishes typ to every active administrator; the copies collapse
// into one alert in internal/notify.
func (s *service) toAdmins(ctx context.Context, typ events.Type, data map[string]any) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id FROM users WHERE is_admin = 1 AND status = 'active'`)
	if err != nil {
		s.log.Warn("jobs: cannot list admins", "err", err)
		return
	}
	defer rows.Close()
	var evs []events.Event
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			evs = append(evs, events.Event{Type: typ, UserID: id, Data: data})
		}
	}
	if len(evs) > 0 {
		s.a.Bus.Publish(evs...)
	}
}

// ---------------------------------------------------------------- admin

// ApplicationDTO is one application in the admin panel.
type ApplicationDTO struct {
	ID        int64    `json:"id"`
	PostingID int64    `json:"postingId"`
	Name      string   `json:"name"`
	Email     string   `json:"email"`
	Links     []string `json:"links"`
	Message   string   `json:"message"`
	Status    string   `json:"status"`
	Note      string   `json:"note"`
	CreatedAt int64    `json:"createdAt"`
	UpdatedAt int64    `json:"updatedAt"`
}

const appCols = `id, posting_id, name, email, links, message, status, note, created_at, updated_at`

func scanApplication(sc interface{ Scan(...any) error }) (*ApplicationDTO, error) {
	var a ApplicationDTO
	var links string
	err := sc.Scan(&a.ID, &a.PostingID, &a.Name, &a.Email, &links, &a.Message, &a.Status, &a.Note, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal([]byte(links), &a.Links) != nil || a.Links == nil {
		a.Links = []string{}
	}
	return &a, nil
}

func (s *service) application(ctx context.Context, id int64) (*ApplicationDTO, error) {
	return scanApplication(s.st.Reader().QueryRowContext(ctx, `SELECT `+appCols+` FROM job_applications WHERE id = ?`, id))
}

func (s *service) listApplications(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.postingByID(ctx, id); err != nil {
		return err
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+appCols+` FROM job_applications WHERE posting_id = ?
		ORDER BY created_at DESC, id DESC`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []*ApplicationDTO{}
	for rows.Next() {
		a, err := scanApplication(rows)
		if err != nil {
			return err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"applications": out})
	return nil
}

type patchInput struct {
	Status *string `json:"status"`
	Note   *string `json:"note"`
}

func (s *service) patchApplication(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in patchInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	f := map[string]string{}
	if in.Status != nil && !slices.Contains(appStatuses, *in.Status) {
		f["status"] = "invalid"
	}
	if in.Note != nil {
		n := strings.TrimSpace(strings.ReplaceAll(*in.Note, "\r\n", "\n"))
		in.Note = &n
		if utf8.RuneCountInString(n) > MaxNote {
			f["note"] = "too_long"
		}
	}
	if len(f) > 0 {
		return invalid(f)
	}
	ctx := r.Context()
	var from string
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT status FROM job_applications WHERE id = ?`, id).Scan(&from); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return err
		}
		if in.Status == nil && in.Note == nil {
			return nil
		}
		_, err := tx.ExecContext(ctx, `UPDATE job_applications SET status = COALESCE(?, status), note = COALESCE(?, note), updated_at = ?
			WHERE id = ?`, in.Status, in.Note, tx.Now(), id)
		return err
	})
	if err != nil {
		return err
	}
	a, err := s.application(ctx, id)
	if err != nil {
		return err
	}
	// Status and whether the note changed: never the note or message text.
	detail := map[string]any{"postingId": a.PostingID, "status": a.Status, "note": in.Note != nil}
	if from != a.Status {
		detail["from"] = from
	}
	s.audit(r, "jobs.application.update", "jobs:application", id, detail)
	httpapi.JSON(w, http.StatusOK, a)
	return nil
}

func (s *service) deleteApplication(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var postingID int64
	var status string
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT posting_id, status FROM job_applications WHERE id = ?`, id).Scan(&postingID, &status); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM job_applications WHERE id = ?`, id)
		return err
	})
	if err != nil {
		return err
	}
	s.audit(r, "jobs.application.delete", "jobs:application", id, map[string]any{"postingId": postingID, "status": status})
	httpapi.NoContent(w)
	return nil
}

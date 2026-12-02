package jobs

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Limits of a posting (runes).
const (
	MaxTitle    = 200
	MaxTeam     = 100
	MaxLocation = 100
	MaxSummary  = 300
	MaxBody     = 20000
	MaxSlug     = 80
)

// Statuses of a posting: only open ones are public.
const (
	StatusDraft  = "draft"
	StatusOpen   = "open"
	StatusClosed = "closed"
)

var (
	postingStatuses = []string{StatusDraft, StatusOpen, StatusClosed}
	employmentTypes = []string{"full_time", "part_time", "contract", "internship", "volunteer"}
	workplaces      = []string{"onsite", "hybrid", "remote"}
	slugRE          = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

// PostingInput is the body of POST and PUT /api/admin/jobs.
type PostingInput struct {
	Title          string `json:"title"`
	Slug           string `json:"slug"`
	Team           string `json:"team"`
	Location       string `json:"location"`
	EmploymentType string `json:"employmentType"`
	Workplace      string `json:"workplace"`
	Summary        string `json:"summary"`
	Body           string `json:"body"`
	Status         string `json:"status"`
}

// normalize trims the input and returns the refused fields, or nil.
func (in *PostingInput) normalize() map[string]string {
	f := map[string]string{}
	line := func(name string, v *string, max int, required bool) {
		*v = oneLine(*v)
		switch {
		case *v == "" && required:
			f[name] = "required"
		case utf8.RuneCountInString(*v) > max:
			f[name] = "too_long"
		}
	}
	line("title", &in.Title, MaxTitle, true)
	line("team", &in.Team, MaxTeam, false)
	line("location", &in.Location, MaxLocation, false)
	line("summary", &in.Summary, MaxSummary, false)
	in.Slug = strings.TrimSpace(in.Slug)
	if in.Slug != "" && (len(in.Slug) > MaxSlug || !slugRE.MatchString(in.Slug)) {
		f["slug"] = "invalid"
	}
	if !slices.Contains(employmentTypes, in.EmploymentType) {
		f["employmentType"] = "invalid"
	}
	if !slices.Contains(workplaces, in.Workplace) {
		f["workplace"] = "invalid"
	}
	if in.Status == "" {
		in.Status = StatusDraft
	}
	if !slices.Contains(postingStatuses, in.Status) {
		f["status"] = "invalid"
	}
	in.Body = strings.TrimSpace(strings.ReplaceAll(in.Body, "\r\n", "\n"))
	switch {
	case utf8.RuneCountInString(in.Body) > MaxBody:
		f["body"] = "too_long"
	case in.Body == "" && in.Status == StatusOpen:
		f["body"] = "required" // a public posting says what the job is
	}
	if len(f) == 0 {
		return nil
	}
	return f
}

// oneLine collapses whitespace (newlines included) into single spaces.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// slugify makes a slug from a title: lower case ASCII letters and digits,
// German umlauts spelled out, everything else a single hyphen.
func slugify(title string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(title) {
		var add string
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			add = string(r)
		case r == 'ä':
			add = "ae"
		case r == 'ö':
			add = "oe"
		case r == 'ü':
			add = "ue"
		case r == 'ß':
			add = "ss"
		default:
			dash = b.Len() > 0
			continue
		}
		if dash {
			b.WriteByte('-')
			dash = false
		}
		b.WriteString(add)
	}
	s := b.String()
	if len(s) > MaxSlug-4 { // room for a "-NNN" suffix
		s = strings.TrimRight(s[:MaxSlug-4], "-")
	}
	if s == "" {
		s = "job"
	}
	return s
}

// ---------------------------------------------------------------- rows

type posting struct {
	ID             int64
	Slug           string
	Title          string
	Team           string
	Location       string
	EmploymentType string
	Workplace      string
	Summary        string
	Body           string
	Status         string
	Created        int64
	Updated        int64
	Published      sql.NullInt64
	Total, New     int64
}

const postingCols = `p.id, p.slug, p.title, p.team, p.location, p.employment_type, p.workplace, p.summary, p.body, p.status,
	p.created_at, p.updated_at, p.published_at,
	(SELECT COUNT(*) FROM job_applications a WHERE a.posting_id = p.id),
	(SELECT COUNT(*) FROM job_applications a WHERE a.posting_id = p.id AND a.status = 'new')`

func scanPosting(sc interface{ Scan(...any) error }) (*posting, error) {
	var p posting
	err := sc.Scan(&p.ID, &p.Slug, &p.Title, &p.Team, &p.Location, &p.EmploymentType, &p.Workplace, &p.Summary, &p.Body,
		&p.Status, &p.Created, &p.Updated, &p.Published, &p.Total, &p.New)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return &p, err
}

func (s *service) listPostings(ctx context.Context, where string, args ...any) ([]*posting, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+postingCols+` FROM job_postings p`+where+
		` ORDER BY COALESCE(p.published_at, p.created_at) DESC, p.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*posting{}
	for rows.Next() {
		p, err := scanPosting(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *service) postingByID(ctx context.Context, id int64) (*posting, error) {
	return scanPosting(s.st.Reader().QueryRowContext(ctx, `SELECT `+postingCols+` FROM job_postings p WHERE p.id = ?`, id))
}

// openPosting is the open posting with this slug, or ErrNotFound.
func (s *service) openPosting(ctx context.Context, slug string) (*posting, error) {
	return scanPosting(s.st.Reader().QueryRowContext(ctx, `SELECT `+postingCols+` FROM job_postings p
		WHERE p.slug = ? AND p.status = 'open'`, slug))
}

// ---------------------------------------------------------------- DTOs

// PublicListItem is one posting on /jobs.
type PublicListItem struct {
	Slug           string `json:"slug"`
	Title          string `json:"title"`
	Team           string `json:"team"`
	Location       string `json:"location"`
	EmploymentType string `json:"employmentType"`
	Workplace      string `json:"workplace"`
	Summary        string `json:"summary"`
	PublishedAt    int64  `json:"publishedAt"`
}

// PublicPosting is one open posting with its text.
type PublicPosting struct {
	PublicListItem
	Body string `json:"body"`
}

// AppCounts are a posting's applications: all of them, and those not yet looked at.
type AppCounts struct {
	Total int64 `json:"total"`
	New   int64 `json:"new"`
}

// AdminPosting is a posting as the admin panel sees it. PublishedAt is
// null until the posting was first opened.
type AdminPosting struct {
	ID             int64     `json:"id"`
	Slug           string    `json:"slug"`
	Title          string    `json:"title"`
	Team           string    `json:"team"`
	Location       string    `json:"location"`
	EmploymentType string    `json:"employmentType"`
	Workplace      string    `json:"workplace"`
	Summary        string    `json:"summary"`
	Body           string    `json:"body"`
	Status         string    `json:"status"`
	PublishedAt    *int64    `json:"publishedAt"`
	CreatedAt      int64     `json:"createdAt"`
	UpdatedAt      int64     `json:"updatedAt"`
	Applications   AppCounts `json:"applications"`
}

func (p *posting) publicItem() PublicListItem {
	return PublicListItem{Slug: p.Slug, Title: p.Title, Team: p.Team, Location: p.Location, EmploymentType: p.EmploymentType,
		Workplace: p.Workplace, Summary: p.Summary, PublishedAt: p.Published.Int64}
}

func (p *posting) admin() AdminPosting {
	d := AdminPosting{ID: p.ID, Slug: p.Slug, Title: p.Title, Team: p.Team, Location: p.Location, EmploymentType: p.EmploymentType,
		Workplace: p.Workplace, Summary: p.Summary, Body: p.Body, Status: p.Status, CreatedAt: p.Created, UpdatedAt: p.Updated,
		Applications: AppCounts{Total: p.Total, New: p.New}}
	if p.Published.Valid {
		v := p.Published.Int64
		d.PublishedAt = &v
	}
	return d
}

// ---------------------------------------------------------------- public

func (s *service) publicList(w http.ResponseWriter, r *http.Request) error {
	if err := s.publicAllowed(r); err != nil {
		return err
	}
	ps, err := s.listPostings(r.Context(), ` WHERE p.status = 'open'`)
	if err != nil {
		return err
	}
	out := make([]PublicListItem, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.publicItem())
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"jobs": out})
	return nil
}

func (s *service) publicGet(w http.ResponseWriter, r *http.Request) error {
	if err := s.publicAllowed(r); err != nil {
		return err
	}
	p, err := s.openPosting(r.Context(), r.PathValue("slug"))
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, PublicPosting{PublicListItem: p.publicItem(), Body: p.Body})
	return nil
}

// ---------------------------------------------------------------- admin

func (s *service) adminList(w http.ResponseWriter, r *http.Request) error {
	ps, err := s.listPostings(r.Context(), "")
	if err != nil {
		return err
	}
	out := make([]AdminPosting, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.admin())
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"jobs": out})
	return nil
}

func (s *service) adminGet(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	p, err := s.postingByID(r.Context(), id)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, p.admin())
	return nil
}

var errSlugTaken = httpapi.Conflict("slug_taken", "Another posting already uses this address")

// slugFree reports whether no posting other than self (0 = none) uses slug.
func slugFree(ctx context.Context, tx *store.Tx, slug string, self int64) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_postings WHERE slug = ? AND id <> ?`, slug, self).Scan(&n)
	return n == 0, err
}

// generateSlug finds a free slug for the title: base, base-2, base-3, ...
func generateSlug(ctx context.Context, tx *store.Tx, title string) (string, error) {
	base := slugify(title)
	for i := 1; i < 1000; i++ {
		slug := base
		if i > 1 {
			slug += "-" + strconv.Itoa(i)
		}
		free, err := slugFree(ctx, tx, slug, 0)
		if err != nil || free {
			return slug, err
		}
	}
	return "", errSlugTaken
}

func (s *service) create(w http.ResponseWriter, r *http.Request) error {
	var in PostingInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if f := in.normalize(); f != nil {
		return invalid(f)
	}
	ctx := r.Context()
	var id int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		slug := in.Slug
		if slug == "" {
			var err error
			if slug, err = generateSlug(ctx, tx, in.Title); err != nil {
				return err
			}
		} else if free, err := slugFree(ctx, tx, slug, 0); err != nil {
			return err
		} else if !free {
			return errSlugTaken
		}
		now := tx.Now()
		var published any
		if in.Status == StatusOpen {
			published = now
		}
		var author any
		if uid := userID(r); uid > 0 {
			author = uid
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO job_postings (slug, title, team, location, employment_type, workplace, summary, body,
			status, author_id, created_at, updated_at, published_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			slug, in.Title, in.Team, in.Location, in.EmploymentType, in.Workplace, in.Summary, in.Body, in.Status, author, now, now, published)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return err
	}
	p, err := s.postingByID(ctx, id)
	if err != nil {
		return err
	}
	s.audit(r, "jobs.create", "jobs:posting", id, map[string]any{"slug": p.Slug, "status": p.Status})
	httpapi.JSON(w, http.StatusCreated, p.admin())
	return nil
}

func (s *service) update(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in PostingInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if f := in.normalize(); f != nil {
		return invalid(f)
	}
	ctx := r.Context()
	var from string
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		var slug string
		if err := tx.QueryRowContext(ctx, `SELECT slug, status FROM job_postings WHERE id = ?`, id).Scan(&slug, &from); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return err
		}
		// An empty slug keeps the current one: a posting's address stays
		// stable however its title changes.
		if in.Slug != "" && in.Slug != slug {
			if free, err := slugFree(ctx, tx, in.Slug, id); err != nil {
				return err
			} else if !free {
				return errSlugTaken
			}
			slug = in.Slug
		}
		now := tx.Now()
		var openedAt any
		if in.Status == StatusOpen {
			openedAt = now
		}
		_, err := tx.ExecContext(ctx, `UPDATE job_postings SET slug = ?, title = ?, team = ?, location = ?, employment_type = ?, workplace = ?,
			summary = ?, body = ?, status = ?, updated_at = ?, published_at = COALESCE(published_at, ?) WHERE id = ?`,
			slug, in.Title, in.Team, in.Location, in.EmploymentType, in.Workplace, in.Summary, in.Body, in.Status, now, openedAt, id)
		return err
	})
	if err != nil {
		return err
	}
	p, err := s.postingByID(ctx, id)
	if err != nil {
		return err
	}
	detail := map[string]any{"slug": p.Slug, "status": p.Status}
	if from != p.Status {
		detail["from"] = from
	}
	s.audit(r, "jobs.edit", "jobs:posting", id, detail)
	httpapi.JSON(w, http.StatusOK, p.admin())
	return nil
}

func (s *service) remove(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var slug string
	var apps int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT slug, (SELECT COUNT(*) FROM job_applications WHERE posting_id = ?)
			FROM job_postings WHERE id = ?`, id, id).Scan(&slug, &apps); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return err
		}
		// Explicit, not only ON DELETE CASCADE: the applications must go
		// even where foreign keys were off.
		if _, err := tx.ExecContext(ctx, `DELETE FROM job_applications WHERE posting_id = ?`, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM job_postings WHERE id = ?`, id)
		return err
	})
	if err != nil {
		return err
	}
	s.audit(r, "jobs.delete", "jobs:posting", id, map[string]any{"slug": slug, "applications": apps})
	httpapi.NoContent(w)
	return nil
}

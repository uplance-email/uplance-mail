package books

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// ErrNotConfigured answers every route but the state while the key is missing.
var ErrNotConfigured = &httpapi.Error{Status: http.StatusNotFound, Code: "books_not_configured",
	Message: "Bookkeeping is not set up (" + EnvStripeKey + ")."}

var errPeriod = httpapi.BadRequest("invalid_period", "period is a month (YYYY-MM) or a year (YYYY) that has begun.")

// The owner's alone: the account's turnover is the operator's business,
// not the team's (docs/TEAM.md). GETs only, each refused from another site.
func (s *service) routes() {
	api := s.a.API
	api.Staff(store.PermOwner, "GET /api/admin/books", sameOrigin(s.state))
	api.Staff(store.PermOwner, "GET /api/admin/books/report", sameOrigin(s.on(s.report)))
	api.Staff(store.PermOwner, "GET /api/admin/books/journal.csv", sameOrigin(s.on(s.download(true))))
	api.Staff(store.PermOwner, "GET /api/admin/books/summary.csv", sameOrigin(s.on(s.download(false))))
}

var errCrossSite = httpapi.Forbidden("cross_site", "Bookkeeping is only served to the mail app itself.")

// sameOrigin refuses a request another site started (a link or form on
// another page: the session cookie would go along with a top-level GET).
// Browsers without Fetch Metadata send no header; a typed URL sends "none";
// the page's own <a download> sends "same-origin".
func sameOrigin(h httpapi.HandlerFunc) httpapi.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		switch r.Header.Get("Sec-Fetch-Site") {
		case "cross-site", "same-site":
			return errCrossSite
		}
		return h(w, r)
	}
}

func (s *service) on(h httpapi.HandlerFunc) httpapi.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if !s.enabled() {
			return ErrNotConfigured
		}
		return h(w, r)
	}
}

// StateDTO is GET /api/admin/books (web: features/admin/books/types.ts).
type StateDTO struct {
	Configured     bool     `json:"configured"`
	Mode           string   `json:"mode"` // test | live
	Env            string   `json:"env"`
	Problems       []string `json:"problems"` // why it is off, and warnings
	SupportProduct string   `json:"supportProduct"`
	Months         []string `json:"months"` // stored reports of this mode, newest first
	LastRun        string   `json:"lastRun"`
	Current        string   `json:"current"`       // this month, YYYY-MM (Berlin)
	OtherModeRows  int      `json:"otherModeRows"` // stored reports of the other mode (ignored)
	ReportsStored  bool     `json:"reportsStored"` // the monthly job runs (live keys only)
}

func (s *service) state(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	now := s.now().In(berlin)
	out := StateDTO{Configured: s.enabled(), Mode: s.cfg.mode, Env: EnvStripeKey,
		Problems:       append(append([]string{}, s.cfg.problems...), s.cfg.warnings...),
		SupportProduct: s.cfg.supportProduct, Months: []string{}, Current: monthKey(now.Year(), int(now.Month())),
		ReportsStored: s.enabled() && s.cfg.live()}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT month FROM books_reports WHERE mode = ? ORDER BY month DESC LIMIT 240`, s.mode())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return err
		}
		out.Months = append(out.Months, m)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_ = s.st.Reader().QueryRowContext(ctx, `SELECT month FROM books_runs WHERE mode = ? ORDER BY month DESC LIMIT 1`, s.mode()).Scan(&out.LastRun)
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM books_reports WHERE mode <> ?`, s.mode()).Scan(&out.OtherModeRows); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

var (
	monthRe = regexp.MustCompile(`^(\d{4})-(\d{2})$`)
	yearRe  = regexp.MustCompile(`^(\d{4})$`)
)

// period reads ?period=YYYY-MM or YYYY: the year, the first and last
// month; last is the current month for the running year.
func (s *service) period(r *http.Request) (year, first, last int, isYear bool, err error) {
	p := r.URL.Query().Get("period")
	now := s.now().In(berlin)
	if m := monthRe.FindStringSubmatch(p); m != nil {
		year, _ = strconv.Atoi(m[1])
		first, _ = strconv.Atoi(m[2])
		last = first
	} else if m := yearRe.FindStringSubmatch(p); m != nil {
		year, _ = strconv.Atoi(m[1])
		first, last, isYear = 1, 12, true
		if year == now.Year() {
			last = int(now.Month())
		}
	} else {
		return 0, 0, 0, false, errPeriod
	}
	if year < 2000 || first < 1 || first > 12 || monthStart(year, first).After(now) {
		return 0, 0, 0, false, errPeriod
	}
	return year, first, last, isYear, nil
}

// ReportDTO is GET /api/admin/books/report.
type ReportDTO struct {
	Period    string   `json:"period"`
	Year      bool     `json:"year"`
	Complete  bool     `json:"complete"` // the period is over
	Stored    bool     `json:"stored"`   // a month the monthly job reported
	Summary   *Summary `json:"summary"`
	YTD       *Summary `json:"ytd"`
	Status    *Status  `json:"status"`
	NoteCash  string   `json:"noteCash"`
	NoteFees  string   `json:"noteFees"`
	Currency  string   `json:"currency"`
	Threshold []string `json:"thresholds"` // reported this year
}

func (s *service) build(ctx context.Context, year, first, last int, isYear bool) (*ReportDTO, []byte, []byte, error) {
	out := &ReportDTO{Year: isYear, Currency: "eur", NoteCash: NoteCash, NoteFees: NoteFees, Threshold: []string{}}
	// One read of the months (January..last) for the period, the year to
	// date and the status.
	f, err := s.figuresOf(ctx, s.newResolver(), year, last)
	if err != nil {
		return nil, nil, nil, err
	}
	var journal []byte
	if isYear {
		sum := sumOf(year, 1, last, f.months)
		sum.Period = fmt.Sprintf("%04d", year)
		out.Summary, journal = sum, yearJournal(f.months)
	} else {
		d := f.months[first-1]
		out.Summary, out.Stored, journal = d.Summary, d.Stored, d.Journal
	}
	out.Period = out.Summary.Period
	out.Complete = !monthStart(year, last).AddDate(0, 1, 0).After(s.now())
	out.Status, out.YTD = f.status, f.ytd
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT threshold FROM books_alerts WHERE year = ? AND mode = ? ORDER BY threshold`, year, s.mode())
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t string
		if rows.Scan(&t) == nil {
			out.Threshold = append(out.Threshold, t)
		}
	}
	return out, journal, summaryCSV(out.Summary, f.ytd, f.status), rows.Err()
}

// errStripe: Stripe could not be read (nothing half is shown).
var errStripe = &httpapi.Error{Status: http.StatusBadGateway, Code: "stripe_unavailable",
	Message: "Stripe could not be read right now. Try again later."}

func (s *service) report(w http.ResponseWriter, r *http.Request) error {
	year, first, last, isYear, err := s.period(r)
	if err != nil {
		return err
	}
	out, _, _, err := s.build(r.Context(), year, first, last, isYear)
	if err != nil {
		s.log.Warn("books: report", "err", err)
		return errStripe
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// download sends the journal or the summary as CSV, audited "books.export".
func (s *service) download(journal bool) httpapi.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		year, first, last, isYear, err := s.period(r)
		if err != nil {
			return err
		}
		out, j, sum, err := s.build(r.Context(), year, first, last, isYear)
		if err != nil {
			s.log.Warn("books: export", "err", err)
			return errStripe
		}
		what, body := "summary", sum
		name := "zusammenfassung-" + out.Period + ".csv"
		if journal {
			what, body, name = "journal", j, "buchungsjournal-"+out.Period+".csv"
		}
		e := store.AuditEntry{Actor: "web", Action: "books.export", Target: out.Period, Detail: map[string]any{"file": what}}
		if u := httpapi.UserFrom(r.Context()); u != nil {
			e.UserID = u.ID
		}
		if err := s.st.Audit(r.Context(), e); err != nil {
			// The export is the operator's own data, but every one is recorded.
			return err
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return nil
	}
}

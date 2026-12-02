package books

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"uplancemail/internal/store"
)

// monthData is a month's journal (CSV with BOM and header) and figures.
type monthData struct {
	Journal []byte
	Summary *Summary
	Stored  bool      // from books_reports (the monthly job made it)
	read    time.Time // when it was read from Stripe (the running month expires)
}

// monthStart is the first instant of the month in Berlin.
func monthStart(year, month int) time.Time {
	return time.Date(year, time.Month(month), 1, 0, 0, 0, 0, berlin)
}

func emptySummary(period string, from, to time.Time) *Summary {
	return &Summary{Period: period, From: from.Format("2006-01-02"), To: to.AddDate(0, 0, -1).Format("2006-01-02")}
}

// errNotLive: the monthly job, the stored reports and the owner's mails are
// for the live account only; a test key computes pages live.
var errNotLive = errors.New("books: the key is not a live key: no reports are stored or sent")

// month reads a month: the stored report of this key's mode if the job made
// one, else from Stripe (finished months cached for good, the running one
// for runningTTL; one read per month at a time; a month not begun is empty).
func (s *service) month(ctx context.Context, r *resolver, year, month int) (*monthData, error) {
	key := monthKey(year, month)
	from, to := monthStart(year, month), monthStart(year, month).AddDate(0, 1, 0)
	if d, err := s.stored(ctx, key); err != nil || d != nil {
		return d, err
	}
	now := s.now()
	if !from.Before(now) {
		return &monthData{Journal: journalCSV(nil), Summary: emptySummary(key, from, to)}, nil
	}
	finished := !to.After(now)
	fresh := func() *monthData {
		s.monthsMu.Lock()
		defer s.monthsMu.Unlock()
		d := s.months[key]
		switch {
		case d == nil:
		case finished && !d.read.Before(to):
			return d // read after the month ended: final
		case !finished && now.Sub(d.read) < runningTTL:
			return d
		}
		return nil
	}
	if d := fresh(); d != nil {
		return d, nil
	}
	return s.flight.do(key, func() (*monthData, error) {
		if d := fresh(); d != nil {
			return d, nil
		}
		entries, err := s.transactions(ctx, r, from, to)
		if err != nil {
			return nil, err
		}
		sum := emptySummary(key, from, to)
		for _, e := range entries {
			sum.add(e)
		}
		sum.finish()
		d := &monthData{Journal: journalCSV(entries), Summary: sum, read: now}
		s.monthsMu.Lock()
		s.months[key] = d
		s.monthsMu.Unlock()
		return d, nil
	})
}

// stored reads the job's report of the month, only if it was made with a
// key of this mode.
func (s *service) stored(ctx context.Context, key string) (*monthData, error) {
	var gz []byte
	var sum string
	err := s.st.Reader().QueryRowContext(ctx, `SELECT journal, summary FROM books_reports WHERE month = ? AND mode = ?`, key, s.mode()).
		Scan(&gz, &sum)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	j, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	d := &monthData{Journal: j, Summary: &Summary{}, Stored: true}
	if err := json.Unmarshal([]byte(sum), d.Summary); err != nil {
		return nil, err
	}
	return d, nil
}

// mode is the key's mode; without a key the stored live rows are listed.
func (s *service) mode() string {
	if s.cfg.mode == "" {
		return "live"
	}
	return s.cfg.mode
}

// monthsOf reads the months 1..last of a year.
func (s *service) monthsOf(ctx context.Context, r *resolver, year, last int) ([]*monthData, error) {
	out := make([]*monthData, 0, last)
	for m := 1; m <= last; m++ {
		d, err := s.month(ctx, r, year, m)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// sumOf adds the months first..last of ds (ds[0] = January).
func sumOf(year, first, last int, ds []*monthData) *Summary {
	period := fmt.Sprintf("%04d", year)
	if first != 1 || last != 12 {
		period = fmt.Sprintf("%04d-%02d..%02d", year, first, last)
	}
	sum := emptySummary(period, monthStart(year, first), monthStart(year, last).AddDate(0, 1, 0))
	for m := first; m <= last; m++ {
		sum.plus(ds[m-1].Summary)
	}
	return sum
}

// yearJournal joins the months' journals under one header.
func yearJournal(ds []*monthData) []byte {
	var b bytes.Buffer
	b.Write(journalCSV(nil))
	for _, d := range ds {
		b.Write(journalBody(d.Journal))
	}
	return b.Bytes()
}

// figures is a year to date (as of month) with its Kleinunternehmer status.
type figures struct {
	months []*monthData // January..month
	ytd    *Summary
	status *Status
}

func (s *service) figuresOf(ctx context.Context, r *resolver, year, month int) (*figures, error) {
	ds, err := s.monthsOf(ctx, r, year, month)
	if err != nil {
		return nil, err
	}
	prev, err := s.monthsOf(ctx, r, year-1, 12)
	if err != nil {
		return nil, err
	}
	f := &figures{months: ds, ytd: sumOf(year, 1, month, ds)}
	f.status = kleinunternehmer(year, f.ytd.NetRevenue, sumOf(year-1, 1, 12, prev).NetRevenue)
	return f, nil
}

// Thresholds the owner is told about, once per year each.
var thresholds = []struct {
	Name  string
	Reach func(ytd int64) bool
	Text  string
}{
	{"100k_80", func(v int64) bool { return v*100 >= LimitCurrentYear*approachPercent }, "80 % der 100.000-€-Grenze erreicht"},
	{"100k_100", func(v int64) bool { return v > LimitCurrentYear },
		"die 100.000-€-Grenze überschritten: ab dem Umsatz, mit dem die Grenze überschritten wurde, ist Umsatzsteuer fällig"},
	{"25k_100", func(v int64) bool { return v > LimitPrevYear }, "die 25.000-€-Grenze überschritten (im nächsten Jahr keine Kleinunternehmerregelung mehr)"},
}

// ThresholdSubject is the subject of the owner's note on a threshold.
const ThresholdSubject = "Buchhaltung: Hinweis zur Kleinunternehmergrenze"

// thresholdsTx records the thresholds the year to date has reached and, if
// one is new, puts a short note with the figures into the owner's mailbox
// (inside tx). Nothing goes to the other admins.
func (s *service) thresholdsTx(ctx context.Context, tx *store.Tx, owner *store.User, year int, f *figures) error {
	var crossed []string
	for _, th := range thresholds {
		if !th.Reach(f.ytd.NetRevenue) {
			continue
		}
		// A row of another mode is taken over (and counts as new).
		res, err := tx.ExecContext(ctx, `INSERT INTO books_alerts (year, threshold, created_at, mode) VALUES (?, ?, ?, ?)
			ON CONFLICT (year, threshold) DO UPDATE SET mode = excluded.mode, created_at = excluded.created_at
			WHERE books_alerts.mode <> excluded.mode`, year, th.Name, tx.Now(), s.cfg.mode)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k > 0 {
			crossed = append(crossed, th.Text)
		}
	}
	if len(crossed) == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Der Umsatz des Stripe-Kontos hat %d %s.\n\n", year, strings.Join(crossed, "; "))
	fmt.Fprintf(&b, "Gesamtumsatz %d bis dato: %s (Umsatzerlöse netto, ohne freiwillige Unterstützung)\n", year, euro(f.status.YTD))
	fmt.Fprintf(&b, "Gesamtumsatz %d: %s\n\n", year-1, euro(f.status.PrevYear))
	for _, c := range f.status.Checks {
		fmt.Fprintf(&b, "- %s (%d %% von %s)\n", c.Text, c.Percent, euro(c.Limit))
	}
	fmt.Fprintf(&b, "\n%s\n\nDie Zahlen stehen im Admin-Bereich unter Buchhaltung (nur für den Owner).\n", f.status.Note)
	return s.mailTx(ctx, tx, owner, ThresholdSubject, b.String(), nil)
}

// checkDaily compares the running year (the running month included) with
// the limits once a day: from 100,000 € on, VAT is due from the sale that
// crosses it, so month end is too late. Cheap: past months are stored or
// cached, the running month is read at most once per runningTTL.
func (s *service) checkDaily(ctx context.Context) error {
	if !s.enabled() || !s.cfg.live() {
		return nil
	}
	now := s.now().In(berlin)
	today := now.Format("2006-01-02")
	s.runMu.Lock()
	if s.lastCheck == today {
		s.runMu.Unlock()
		return nil
	}
	s.lastCheck = today
	s.runMu.Unlock()
	owner, err := s.st.Owner(ctx)
	if err != nil {
		return fmt.Errorf("books: no owner: %w", err)
	}
	f, err := s.figuresOf(ctx, s.newResolver(), now.Year(), int(now.Month()))
	if err != nil {
		return err
	}
	return s.st.Write(ctx, func(tx *store.Tx) error { return s.thresholdsTx(ctx, tx, owner, now.Year(), f) })
}

// catchUp bounds the months made after a gap.
const catchUp = 12

// runDue makes the reports of the months since the last run (at most the
// last catchUp; without any run, last month only), oldest first. After a
// failure it waits for the next day (Berlin); after failingDays failing days
// in a row the owner is told, without figures.
func (s *service) runDue(ctx context.Context) error {
	if !s.enabled() || !s.cfg.live() {
		return nil
	}
	now := s.now().In(berlin)
	prev := monthStart(now.Year(), int(now.Month())).AddDate(0, -1, 0)
	first := prev
	var last sql.NullString
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT max(month) FROM books_runs WHERE mode = 'live'`).Scan(&last); err != nil {
		return err
	}
	if last.Valid {
		var y, m int
		if _, err := fmt.Sscanf(last.String, "%d-%d", &y, &m); err == nil {
			first = monthStart(y, m).AddDate(0, 1, 0)
		}
		if oldest := prev.AddDate(0, -(catchUp - 1), 0); first.Before(oldest) {
			first = oldest
		}
	}
	if first.After(prev) {
		return nil
	}
	today := now.Format("2006-01-02")
	s.runMu.Lock()
	tried := s.lastTry == today
	s.runMu.Unlock()
	if tried {
		return nil
	}
	for m := first; !m.After(prev); m = m.AddDate(0, 1, 0) {
		if _, err := s.runMonth(ctx, m.Year(), int(m.Month())); err != nil {
			s.runMu.Lock()
			s.lastTry = today
			s.runMu.Unlock()
			s.failed(ctx, today, monthKey(m.Year(), int(m.Month())))
			return err
		}
	}
	return s.st.SetSetting(ctx, failuresKey, "{}")
}

// The failure streak of the monthly job (setting books.failures).
const (
	failuresKey = "books.failures"
	failingDays = 3
	// FailureSubject is the subject of the owner's note on a failing report.
	FailureSubject = "Buchhaltung: Bericht fehlgeschlagen"
)

type failures struct {
	Day    string `json:"day"`  // the last failing day, YYYY-MM-DD (Berlin)
	Days   int    `json:"days"` // failing days in a row
	Mailed bool   `json:"mailed"`
}

// failed counts a failing day and tells the owner once the streak is
// failingDays long: no figures, only that the report is missing.
func (s *service) failed(ctx context.Context, today, month string) {
	var f failures
	if v, ok, err := s.st.GetSetting(ctx, failuresKey); err == nil && ok {
		_ = json.Unmarshal([]byte(v), &f)
	}
	if f.Day == today {
		return
	}
	t, _ := time.ParseInLocation("2006-01-02", today, berlin)
	if f.Day != t.AddDate(0, 0, -1).Format("2006-01-02") {
		f = failures{}
	}
	f.Day, f.Days = today, f.Days+1
	if f.Days >= failingDays && !f.Mailed {
		if owner, err := s.st.Owner(ctx); err == nil {
			body := fmt.Sprintf("Der monatliche Buchhaltungsbericht (%s) konnte an %d Tagen in Folge nicht erstellt werden: Stripe war nicht "+
				"lesbar oder dem Schlüssel fehlen Rechte (docs/BOOKS.md). Der Server versucht es jeden Tag erneut; Einzelheiten stehen "+
				"im Server-Log.\n", month, f.Days)
			if err := s.mailNow(ctx, owner, FailureSubject, body); err == nil {
				f.Mailed = true
			} else {
				s.log.Warn("books: failure mail", "err", err)
			}
		}
	}
	b, _ := json.Marshal(f)
	if err := s.st.SetSetting(ctx, failuresKey, string(b)); err != nil {
		s.log.Warn("books: failure streak", "err", err)
	}
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// runMonth makes the report of a finished month once (live keys only):
// everything is read from Stripe first, then in one transaction the journal
// is stored, the run recorded and the mails queued (so there is never half a
// report). It reports whether it made the report now (false: made before).
func (s *service) runMonth(ctx context.Context, year, month int) (bool, error) {
	if !s.enabled() {
		return false, ErrNotConfigured
	}
	if !s.cfg.live() {
		return false, errNotLive
	}
	s.runMu.Lock()
	defer s.runMu.Unlock()
	key := monthKey(year, month)
	if monthStart(year, month).AddDate(0, 1, 0).After(s.now()) {
		return false, fmt.Errorf("books: %s is not over yet", key)
	}
	done := func(q rowQuerier) (bool, error) {
		var n int
		err := q.QueryRowContext(ctx, `SELECT count(*) FROM books_runs WHERE month = ? AND mode = ?`, key, s.cfg.mode).Scan(&n)
		return n > 0, err
	}
	if ok, err := done(s.st.Reader()); err != nil || ok {
		return false, err
	}
	owner, err := s.st.Owner(ctx)
	if err != nil {
		return false, fmt.Errorf("books: no owner to send the report to: %w", err)
	}
	f, err := s.figuresOf(ctx, s.newResolver(), year, month)
	if err != nil {
		return false, err
	}
	d := f.months[month-1]
	title := monthTitle(year, month)
	sumJSON, _ := json.Marshal(d.Summary)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(d.Journal)
	if err := zw.Close(); err != nil {
		return false, err
	}
	atts := []attachment{
		{Name: "buchungsjournal-" + key + ".csv", Data: d.Journal},
		{Name: fmt.Sprintf("zusammenfassung-%04d-01-bis-%02d.csv", year, month), Data: summaryCSV(d.Summary, f.ytd, f.status)},
	}
	made := false
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		made = false
		if ok, err := done(tx); err != nil || ok {
			return err
		}
		now := tx.Now()
		// A row of another mode for the month (an old test run) is replaced.
		if _, err := tx.ExecContext(ctx, `INSERT INTO books_reports (month, journal, summary, created_at, mode) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (month) DO UPDATE SET journal = excluded.journal, summary = excluded.summary, created_at = excluded.created_at,
			mode = excluded.mode`, key, gz.Bytes(), string(sumJSON), now, s.cfg.mode); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO books_runs (month, created_at, summary, mode) VALUES (?, ?, ?, ?)
			ON CONFLICT (month) DO UPDATE SET created_at = excluded.created_at, summary = excluded.summary, mode = excluded.mode`,
			key, now, string(sumJSON), s.cfg.mode); err != nil {
			return err
		}
		if err := s.mailTx(ctx, tx, owner, "Buchhaltung "+title, summaryText(title, d.Summary, f.ytd, f.status), atts); err != nil {
			return err
		}
		if err := s.thresholdsTx(ctx, tx, owner, year, f); err != nil {
			return err
		}
		made = true
		return tx.Audit(ctx, store.AuditEntry{Actor: "system", Action: "books.report", Target: key})
	})
	if err != nil || !made {
		return false, err
	}
	s.log.Info("books: monthly report sent", "month", key)
	return true, nil
}

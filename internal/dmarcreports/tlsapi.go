package dmarcreports

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// TLS-RPT storage and API (/api/dmarc/tls/*). The reports table is queried
// with the alias rep, so filter() and domainFilter() apply unchanged.

func (s *service) tlsRoutes() {
	api := s.a.API
	api.User("GET /api/dmarc/tls/overview", s.tlsOverview)
	api.User("GET /api/dmarc/tls/reports", s.tlsListReports)
	api.User("GET /api/dmarc/tls/reports/{id}", s.tlsGetReport)
}

// TLSFailureDTO is one stored failure-details entry (no IP addresses).
type TLSFailureDTO struct {
	ResultType     string `json:"resultType"`
	MXHostname     string `json:"receivingMxHostname"`
	MXHelo         string `json:"receivingMxHelo"`
	Sessions       int64  `json:"failedSessions"`
	AdditionalInfo string `json:"additionalInformation"`
	ReasonCode     string `json:"failureReasonCode"`
}

// insertTLSReport stores one TLS report and its policies inside tx. It
// returns false (and stores nothing) when the report (org + report id) is
// already known.
func insertTLSReport(ctx context.Context, tx *store.Tx, r *TLSReport, mailbox, subject, sender string) (bool, error) {
	success, failure := r.Totals()
	res, err := tx.ExecContext(ctx, `INSERT INTO dmarcreports_tls_reports (org_name, contact_info, report_id, domain,
		date_begin, date_end, success_count, failure_count, policy_count, policy_types, mailbox, subject, received_at, sender)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_name, report_id) DO NOTHING`,
		r.OrganizationName, r.ContactInfo, scopedReportID(sender, r.ReportID), r.Domain, r.Begin.UnixMilli(), r.End.UnixMilli(),
		success, failure, len(r.Policies), strings.Join(r.PolicyTypes(), ","), mailbox, subject, tx.Now(), sender)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	id, err := res.LastInsertId()
	if err != nil {
		return false, err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO dmarcreports_tls_policies (report_id, policy_type, policy_domain,
		policy_strings, mx_hosts, success_count, failure_count, failures) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	for i := range r.Policies {
		p := &r.Policies[i]
		fails := make([]TLSFailureDTO, 0, len(p.Failures))
		for _, f := range p.Failures {
			fails = append(fails, TLSFailureDTO{ResultType: f.ResultType, MXHostname: f.MXHostname, MXHelo: f.MXHelo,
				Sessions: int64(f.Sessions), AdditionalInfo: f.AdditionalInfo, ReasonCode: f.ReasonCode})
		}
		if _, err := stmt.ExecContext(ctx, id, p.Policy.Type, p.Policy.Domain, jsonList(p.Policy.Strings), jsonList(p.Policy.MXHosts),
			int64(p.Summary.Success), int64(p.Summary.Failure), jsonList(fails)); err != nil {
			return false, err
		}
	}
	return true, nil
}

// ---------------------------------------------------------------- overview

type TLSDayDTO struct {
	Day     string `json:"day"` // YYYY-MM-DD (UTC, by report start)
	Success int64  `json:"success"`
	Failure int64  `json:"failure"`
}

type TLSPolicyTypeDTO struct {
	Type     string `json:"type"`
	Policies int64  `json:"policies"`
	Success  int64  `json:"success"`
	Failure  int64  `json:"failure"`
}

type TLSResultTypeDTO struct {
	ResultType string `json:"resultType"`
	Sessions   int64  `json:"sessions"`
	Reports    int64  `json:"reports"`
}

type TLSHostDTO struct {
	Host        string   `json:"host"`
	Sessions    int64    `json:"sessions"`
	ResultTypes []string `json:"resultTypes"`
}

type TLSReporterDTO struct {
	Org      string `json:"org"`
	Reports  int64  `json:"reports"`
	Sessions int64  `json:"sessions"`
}

type TLSOverviewDTO struct {
	Domain      string             `json:"domain"`
	Days        int                `json:"days"`
	Reports     int64              `json:"reports"`
	Sessions    int64              `json:"sessions"`
	Success     int64              `json:"success"`
	Failure     int64              `json:"failure"`
	Daily       []TLSDayDTO        `json:"daily"`
	PolicyTypes []TLSPolicyTypeDTO `json:"policyTypes"`
	ResultTypes []TLSResultTypeDTO `json:"resultTypes"` // failed sessions per result-type, most first
	FailingMX   []TLSHostDTO       `json:"failingMx"`   // receiving MX host names with failures, most first
	Reporters   []TLSReporterDTO   `json:"reporters"`
}

func (s *service) tlsOverview(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	days, err := daysParam(r)
	if err != nil {
		return err
	}
	where, args, err := s.filter(r)
	if err != nil {
		return err
	}
	since := sinceMS(days)
	db := s.st.Reader()
	out := &TLSOverviewDTO{Domain: strings.ToLower(r.URL.Query().Get("domain")), Days: days, Daily: []TLSDayDTO{},
		PolicyTypes: []TLSPolicyTypeDTO{}, ResultTypes: []TLSResultTypeDTO{}, FailingMX: []TLSHostDTO{}, Reporters: []TLSReporterDTO{}}
	wargs := append([]any{since}, args...)

	if err := db.QueryRowContext(ctx, `SELECT count(*), COALESCE(sum(success_count), 0), COALESCE(sum(failure_count), 0)
		FROM dmarcreports_tls_reports rep WHERE rep.date_end >= ? AND `+where, wargs...).Scan(&out.Reports, &out.Success, &out.Failure); err != nil {
		return err
	}
	out.Sessions = out.Success + out.Failure

	rows, err := db.QueryContext(ctx, `SELECT rep.date_begin / 86400000 AS d, sum(success_count), sum(failure_count)
		FROM dmarcreports_tls_reports rep WHERE rep.date_end >= ? AND `+where+` GROUP BY d ORDER BY d`, wargs...)
	if err != nil {
		return err
	}
	byDay := map[string]TLSDayDTO{}
	for rows.Next() {
		var d, ok, bad int64
		if err := rows.Scan(&d, &ok, &bad); err != nil {
			rows.Close()
			return err
		}
		k := time.UnixMilli(d * 86400000).UTC().Format(time.DateOnly)
		byDay[k] = TLSDayDTO{Day: k, Success: ok, Failure: bad}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	start := time.UnixMilli(since).UTC()
	for d := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC); !d.After(time.Now().UTC()); d = d.AddDate(0, 0, 1) {
		k := d.Format(time.DateOnly)
		if x, ok := byDay[k]; ok {
			out.Daily = append(out.Daily, x)
		} else {
			out.Daily = append(out.Daily, TLSDayDTO{Day: k})
		}
	}

	rows, err = db.QueryContext(ctx, `SELECT org_name, count(*), sum(success_count + failure_count) FROM dmarcreports_tls_reports rep
		WHERE rep.date_end >= ? AND `+where+` GROUP BY org_name ORDER BY sum(success_count + failure_count) DESC LIMIT 20`, wargs...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x TLSReporterDTO
		if err := rows.Scan(&x.Org, &x.Reports, &x.Sessions); err != nil {
			rows.Close()
			return err
		}
		out.Reporters = append(out.Reporters, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	// Per policy: types, failure details (aggregated here; reports are few).
	rows, err = db.QueryContext(ctx, `SELECT pol.report_id, pol.policy_type, pol.success_count, pol.failure_count, pol.failures
		FROM dmarcreports_tls_policies pol JOIN dmarcreports_tls_reports rep ON rep.id = pol.report_id
		WHERE rep.date_end >= ? AND `+where+` LIMIT 100000`, wargs...)
	if err != nil {
		return err
	}
	types := map[string]*TLSPolicyTypeDTO{}
	results := map[string]*TLSResultTypeDTO{}
	resultReports := map[string]map[int64]bool{}
	hosts := map[string]*TLSHostDTO{}
	hostTypes := map[string]map[string]bool{}
	for rows.Next() {
		var repID, ok, bad int64
		var typ, fjs string
		if err := rows.Scan(&repID, &typ, &ok, &bad, &fjs); err != nil {
			rows.Close()
			return err
		}
		t := types[typ]
		if t == nil {
			t = &TLSPolicyTypeDTO{Type: typ}
			types[typ] = t
		}
		t.Policies++
		t.Success += ok
		t.Failure += bad
		for _, f := range parseList[TLSFailureDTO](fjs) {
			x := results[f.ResultType]
			if x == nil {
				x = &TLSResultTypeDTO{ResultType: f.ResultType}
				results[f.ResultType], resultReports[f.ResultType] = x, map[int64]bool{}
			}
			x.Sessions += f.Sessions
			resultReports[f.ResultType][repID] = true
			if h := f.MXHostname; h != "" {
				y := hosts[h]
				if y == nil {
					y = &TLSHostDTO{Host: h}
					hosts[h], hostTypes[h] = y, map[string]bool{}
				}
				y.Sessions += f.Sessions
				hostTypes[h][f.ResultType] = true
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, t := range types {
		out.PolicyTypes = append(out.PolicyTypes, *t)
	}
	sort.Slice(out.PolicyTypes, func(i, j int) bool { return out.PolicyTypes[i].Type < out.PolicyTypes[j].Type })
	for k, x := range results {
		x.Reports = int64(len(resultReports[k]))
		out.ResultTypes = append(out.ResultTypes, *x)
	}
	sort.Slice(out.ResultTypes, func(i, j int) bool {
		a, b := out.ResultTypes[i], out.ResultTypes[j]
		if a.Sessions != b.Sessions {
			return a.Sessions > b.Sessions
		}
		return a.ResultType < b.ResultType
	})
	for k, y := range hosts {
		y.ResultTypes = sortedKeys(hostTypes[k], 10)
		out.FailingMX = append(out.FailingMX, *y)
	}
	sort.Slice(out.FailingMX, func(i, j int) bool {
		a, b := out.FailingMX[i], out.FailingMX[j]
		if a.Sessions != b.Sessions {
			return a.Sessions > b.Sessions
		}
		return a.Host < b.Host
	})
	if len(out.FailingMX) > 20 {
		out.FailingMX = out.FailingMX[:20]
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// ---------------------------------------------------------------- reports

type TLSReportDTO struct {
	ID          int64     `json:"id"`
	OrgName     string    `json:"orgName"`
	ContactInfo string    `json:"contactInfo"`
	ReportID    string    `json:"reportId"`
	Sender      string    `json:"sender"` // the domain the report mail was authenticated for ("" = not checked)
	Domain      string    `json:"domain"`
	Begin       time.Time `json:"begin"`
	End         time.Time `json:"end"`
	Success     int64     `json:"success"`
	Failure     int64     `json:"failure"`
	Policies    int64     `json:"policies"`
	PolicyTypes []string  `json:"policyTypes"`
	Mailbox     string    `json:"mailbox"`
	Subject     string    `json:"subject"`
	ReceivedAt  time.Time `json:"receivedAt"`
}

type TLSPolicyDTO struct {
	Type          string          `json:"type"`
	Domain        string          `json:"domain"`
	PolicyStrings []string        `json:"policyStrings"`
	MXHosts       []string        `json:"mxHosts"`
	Success       int64           `json:"success"`
	Failure       int64           `json:"failure"`
	Failures      []TLSFailureDTO `json:"failures"`
}

const tlsReportCols = `rep.id, rep.org_name, rep.contact_info, rep.report_id, rep.domain, rep.date_begin, rep.date_end,
	rep.success_count, rep.failure_count, rep.policy_count, rep.policy_types, rep.mailbox, rep.subject, rep.received_at, rep.sender`

func scanTLSReport(row interface{ Scan(...any) error }) (*TLSReportDTO, error) {
	var d TLSReportDTO
	var begin, end, recv int64
	var types string
	err := row.Scan(&d.ID, &d.OrgName, &d.ContactInfo, &d.ReportID, &d.Domain, &begin, &end,
		&d.Success, &d.Failure, &d.Policies, &types, &d.Mailbox, &d.Subject, &recv, &d.Sender)
	if err != nil {
		return nil, err
	}
	d.ReportID = shownReportID(d.Sender, d.ReportID)
	d.Begin, d.End, d.ReceivedAt = msTime(begin), msTime(end), msTime(recv)
	d.PolicyTypes = []string{}
	if types != "" {
		d.PolicyTypes = strings.Split(types, ",")
	}
	return &d, nil
}

func (s *service) tlsListReports(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	where, args, err := s.filter(r)
	if err != nil {
		return err
	}
	if cursor != "" {
		e, i, ok := strings.Cut(cursor, "_")
		end, err1 := strconv.ParseInt(e, 10, 64)
		id, err2 := strconv.ParseInt(i, 10, 64)
		if !ok || err1 != nil || err2 != nil {
			return httpapi.ErrInvalidCursor
		}
		where += ` AND (rep.date_end, rep.id) < (?, ?)`
		args = append(args, end, id)
	}
	if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("org"))); q != "" {
		where += ` AND lower(rep.org_name) = ?`
		args = append(args, q)
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+tlsReportCols+` FROM dmarcreports_tls_reports rep WHERE `+where+`
		ORDER BY rep.date_end DESC, rep.id DESC LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []*TLSReportDTO
	for rows.Next() {
		d, err := scanTLSReport(rows)
		if err != nil {
			return err
		}
		list = append(list, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(d *TLSReportDTO) *TLSReportDTO { return d },
		func(d *TLSReportDTO) string { return fmt.Sprintf("%d_%d", d.End.UnixMilli(), d.ID) }))
	return nil
}

func (s *service) tlsGetReport(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	sc, err := s.scopeOf(ctx, httpapi.UserFrom(ctx))
	if err != nil {
		return err
	}
	db := s.st.Reader()
	rep, err := scanTLSReport(db.QueryRowContext(ctx, `SELECT `+tlsReportCols+` FROM dmarcreports_tls_reports rep WHERE rep.id = ?`, id))
	if err != nil || !sc.allows(rep.Domain) {
		return httpapi.ErrNotFound
	}
	rows, err := db.QueryContext(ctx, `SELECT policy_type, policy_domain, policy_strings, mx_hosts, success_count, failure_count, failures
		FROM dmarcreports_tls_policies WHERE report_id = ? ORDER BY id LIMIT 1000`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	pols := []TLSPolicyDTO{}
	for rows.Next() {
		var x TLSPolicyDTO
		var ps, mx, fs string
		if err := rows.Scan(&x.Type, &x.Domain, &ps, &mx, &x.Success, &x.Failure, &fs); err != nil {
			return err
		}
		x.PolicyStrings, x.MXHosts, x.Failures = parseList[string](ps), parseList[string](mx), parseList[TLSFailureDTO](fs)
		pols = append(pols, x)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"report": rep, "policies": pols})
	return nil
}

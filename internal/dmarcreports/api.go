package dmarcreports

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func (s *service) routes() {
	api := s.a.API
	api.Admin("GET /api/admin/dmarc/settings", s.getSettings)
	api.Admin("PUT /api/admin/dmarc/settings", s.putSettings)
	api.Admin("POST /api/admin/dmarc/run", s.runNow)
	api.User("GET /api/dmarc/domains", s.listDomains)
	api.User("GET /api/dmarc/overview", s.overview)
	api.User("GET /api/dmarc/sources", s.sources)
	api.User("GET /api/dmarc/reports", s.listReports)
	api.User("GET /api/dmarc/reports/{id}", s.getReport)
	s.tlsRoutes()
}

// ---------------------------------------------------------------- access

// scope says which reports the caller may see: everything (admins) or the
// reports of their verified own domains and subdomains.
type scope struct {
	all     bool
	domains []string
}

func (s *service) scopeOf(ctx context.Context, u *store.User) (scope, error) {
	if u.IsAdmin {
		return scope{all: true}, nil
	}
	ds, err := s.st.ListDomains(ctx, u.ID)
	if err != nil {
		return scope{}, err
	}
	var sc scope
	for _, d := range ds {
		if d.Kind == store.DomainUser && d.OwnerUserID == u.ID && d.Verified() {
			sc.domains = append(sc.domains, d.Name)
		}
	}
	return sc, nil
}

func (sc scope) allows(domain string) bool {
	if sc.all {
		return true
	}
	for _, d := range sc.domains {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	return false
}

// filter returns a WHERE fragment on dmarcreports_reports (alias rep) for
// the ?domain= parameter within the caller's scope. An unknown or foreign
// domain is a 404.
func (s *service) filter(r *http.Request) (string, []any, error) {
	ctx := r.Context()
	sc, err := s.scopeOf(ctx, httpapi.UserFrom(ctx))
	if err != nil {
		return "", nil, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))), ".")
	if domain != "" {
		if !sc.allows(domain) {
			return "", nil, httpapi.ErrNotFound
		}
		w, args := domainFilter(domain)
		return w, args, nil
	}
	if sc.all {
		return "1 = 1", nil, nil
	}
	if len(sc.domains) == 0 {
		return "0 = 1", nil, nil
	}
	var parts []string
	var args []any
	for _, d := range sc.domains {
		w, a := domainFilter(d)
		parts = append(parts, w)
		args = append(args, a...)
	}
	return "(" + strings.Join(parts, " OR ") + ")", args, nil
}

func daysParam(r *http.Request) (int, error) {
	v := r.URL.Query().Get("days")
	if v == "" {
		return 30, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 366 {
		return 0, httpapi.BadRequest("invalid_days", "days must be between 1 and 366")
	}
	return n, nil
}

func sinceMS(days int) int64 {
	return time.Now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
}

func msTime(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

// ---------------------------------------------------------------- settings

type MailboxDTO struct {
	Address string `json:"address"`
	Exists  bool   `json:"exists"`
}

type AuthRecordDTO struct {
	Domain string `json:"domain"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

type SettingsDTO struct {
	Mailboxes []MailboxDTO `json:"mailboxes"`
	// Rua is the value for rua= in the DMARC records ("" without mailboxes).
	Rua string `json:"rua"`
	// Example is a complete DMARC TXT value using Rua.
	Example string `json:"example"`
	// Authorization lists the TXT records a report mailbox's domain must
	// publish so receivers send reports about other domains to it (RFC 7489 7.1).
	Authorization []AuthRecordDTO `json:"authorization"`
	// Wildcard authorizes every domain at once, per mailbox domain.
	Wildcard []AuthRecordDTO `json:"wildcard"`
	Status   Status          `json:"status"`
	Interval string          `json:"interval"` // "" = background job off
	Keyword  string          `json:"keyword"`
}

func (s *service) settingsDTO(ctx context.Context) (*SettingsDTO, error) {
	addrs, err := s.mailboxes(ctx)
	if err != nil {
		return nil, err
	}
	out := &SettingsDTO{Mailboxes: []MailboxDTO{}, Authorization: []AuthRecordDTO{}, Wildcard: []AuthRecordDTO{},
		Status: s.snapshot(), Keyword: Keyword}
	if s.interval > 0 {
		out.Interval = s.interval.String()
	}
	var rua []string
	mbDomains := map[string]bool{}
	for _, a := range addrs {
		_, err := s.st.UserByEmail(ctx, a)
		out.Mailboxes = append(out.Mailboxes, MailboxDTO{Address: a, Exists: err == nil})
		rua = append(rua, "mailto:"+a)
		if _, d, ok := strings.Cut(a, "@"); ok && !mbDomains[d] {
			mbDomains[d] = true
			out.Wildcard = append(out.Wildcard, AuthRecordDTO{Domain: "*", Name: "*._report._dmarc." + d, Value: "v=DMARC1"})
		}
	}
	out.Rua = strings.Join(rua, ",")
	if out.Rua != "" {
		out.Example = "v=DMARC1; p=quarantine; adkim=r; aspf=r; rua=" + out.Rua
	}
	ds, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		return nil, err
	}
	for _, d := range ds {
		if !d.Verified() {
			continue
		}
		for md := range mbDomains {
			if d.Name == md || strings.HasSuffix(d.Name, "."+md) || strings.HasSuffix(md, "."+d.Name) {
				continue
			}
			if len(out.Authorization) < 200 {
				out.Authorization = append(out.Authorization, AuthRecordDTO{Domain: d.Name, Name: d.Name + "._report._dmarc." + md, Value: "v=DMARC1"})
			}
		}
	}
	sort.Slice(out.Authorization, func(i, j int) bool { return out.Authorization[i].Name < out.Authorization[j].Name })
	return out, nil
}

func (s *service) getSettings(w http.ResponseWriter, r *http.Request) error {
	dto, err := s.settingsDTO(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

func (s *service) putSettings(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Mailboxes []string `json:"mailboxes"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if len(in.Mailboxes) > 10 {
		return httpapi.Invalid(map[string]string{"mailboxes": "At most 10 report mailboxes."})
	}
	clean := []string{}
	seen := map[string]bool{}
	for _, a := range in.Mailboxes {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || seen[a] {
			continue
		}
		local, domain, err := store.SplitAddress(a)
		if err != nil {
			return httpapi.Invalid(map[string]string{"mailboxes": fmt.Sprintf("%q is not an email address.", a)})
		}
		a = local + "@" + domain
		if _, err := s.st.UserByEmail(ctx, a); err != nil {
			return httpapi.Invalid(map[string]string{"mailboxes": fmt.Sprintf("%s is not a mailbox on this server.", a)})
		}
		seen[a] = true
		clean = append(clean, a)
	}
	b, _ := json.Marshal(clean)
	if err := s.st.SetSetting(ctx, SettingMailboxes, string(b)); err != nil {
		return err
	}
	u := httpapi.UserFrom(ctx)
	_ = s.st.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "dmarcreports.settings",
		Detail: map[string]any{"mailboxes": clean}})
	s.Kick()
	return s.getSettings(w, r)
}

func (s *service) runNow(w http.ResponseWriter, r *http.Request) error {
	if s.interval <= 0 {
		// No background loop: scan synchronously (bounded by the request).
		s.RunOnce(r.Context())
	} else {
		s.Kick()
	}
	httpapi.JSON(w, http.StatusAccepted, s.snapshot())
	return nil
}

// ---------------------------------------------------------------- domains

type DomainDTO struct {
	Domain       string     `json:"domain"`
	Reports      int64      `json:"reports"`
	LastReportAt *time.Time `json:"lastReportAt"`
	Messages30d  int64      `json:"messages30d"`
	Pass30d      int64      `json:"pass30d"`
	// TLSReports counts the domain's TLS-RPT reports (a domain may have
	// TLS reports only).
	TLSReports      int64      `json:"tlsReports"`
	LastTLSReportAt *time.Time `json:"lastTlsReportAt"`
}

func (s *service) listDomains(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	sc, err := s.scopeOf(ctx, httpapi.UserFrom(ctx))
	if err != nil {
		return err
	}
	where, args, err := s.filter(r)
	if err != nil {
		return err
	}
	since := sinceMS(30)
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT rep.domain, count(*), max(rep.date_end),
		COALESCE(sum(CASE WHEN rep.date_end >= ? THEN rep.total_count ELSE 0 END), 0),
		COALESCE(sum(CASE WHEN rep.date_end >= ? THEN rep.pass_count ELSE 0 END), 0)
		FROM dmarcreports_reports rep WHERE `+where+` GROUP BY rep.domain ORDER BY rep.domain`,
		append([]any{since, since}, args...)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []DomainDTO{}
	have := map[string]int{} // domain -> index in out
	for rows.Next() {
		var d DomainDTO
		var last int64
		if err := rows.Scan(&d.Domain, &d.Reports, &last, &d.Messages30d, &d.Pass30d); err != nil {
			return err
		}
		t := msTime(last)
		d.LastReportAt = &t
		have[d.Domain] = len(out)
		out = append(out, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	tlsRows, err := s.st.Reader().QueryContext(ctx, `SELECT rep.domain, count(*), max(rep.date_end)
		FROM dmarcreports_tls_reports rep WHERE `+where+` GROUP BY rep.domain`, args...)
	if err != nil {
		return err
	}
	defer tlsRows.Close()
	for tlsRows.Next() {
		var dom string
		var n, last int64
		if err := tlsRows.Scan(&dom, &n, &last); err != nil {
			return err
		}
		i, ok := have[dom]
		if !ok {
			i = len(out)
			have[dom] = i
			out = append(out, DomainDTO{Domain: dom})
		}
		t := msTime(last)
		out[i].TLSReports, out[i].LastTLSReportAt = n, &t
	}
	if err := tlsRows.Err(); err != nil {
		return err
	}
	// Domains without reports yet, so owners see where to start.
	var names []string
	if sc.all {
		ds, err := s.st.ListDomains(ctx, 0)
		if err != nil {
			return err
		}
		for _, d := range ds {
			if d.Verified() {
				names = append(names, d.Name)
			}
		}
	} else {
		names = sc.domains
	}
	for _, n := range names {
		if _, ok := have[n]; !ok {
			out = append(out, DomainDTO{Domain: n})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// ---------------------------------------------------------------- sources

type SourceDTO struct {
	IP          string   `json:"ip"`
	RDNS        string   `json:"rdns"`
	Reporters   []string `json:"reporters"`
	HeaderFrom  []string `json:"headerFrom"`
	Count       int64    `json:"count"`
	Pass        int64    `json:"pass"`
	Fail        int64    `json:"fail"`
	DKIMAligned int64    `json:"dkimAligned"` // messages with aligned, passing DKIM
	SPFAligned  int64    `json:"spfAligned"`
	Quarantined int64    `json:"quarantined"`
	Rejected    int64    `json:"rejected"`
	// Kind classifies the failing part of the traffic: "pass" (nothing
	// failed), "own" (our own server: usually DKIM signing missing),
	// "forwarder" (SPF passed for another domain: forwarding or a third-party
	// sender), "unknown" (no authentication at all: possibly spoofing).
	Kind string `json:"kind"`
}

type srcAcc struct {
	SourceDTO
	reporters, from map[string]bool
	ownFail         int64
	fwdFail         int64
}

// sourcesFor aggregates the records per source IP.
func (s *service) sourcesFor(ctx context.Context, where string, args []any, since int64) ([]SourceDTO, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT r.source_ip, r.count, r.disposition, r.dkim_aligned, r.spf_aligned,
		r.header_from, r.spf, rep.org_name, COALESCE(n.name, '')
		FROM dmarcreports_records r JOIN dmarcreports_reports rep ON rep.id = r.report_id
		LEFT JOIN dmarcreports_rdns n ON n.ip = r.source_ip
		WHERE rep.date_end >= ? AND `+where+` LIMIT 200000`, append([]any{since}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	own := s.ownHosts()
	acc := map[string]*srcAcc{}
	for rows.Next() {
		var ip, disp, dkim, spf, from, spfJSON, org, rdns string
		var n int64
		if err := rows.Scan(&ip, &n, &disp, &dkim, &spf, &from, &spfJSON, &org, &rdns); err != nil {
			return nil, err
		}
		a := acc[ip]
		if a == nil {
			a = &srcAcc{SourceDTO: SourceDTO{IP: ip, RDNS: rdns}, reporters: map[string]bool{}, from: map[string]bool{}}
			acc[ip] = a
		}
		a.reporters[org] = true
		if from != "" {
			a.from[from] = true
		}
		a.Count += n
		if dkim == "pass" {
			a.DKIMAligned += n
		}
		if spf == "pass" {
			a.SPFAligned += n
		}
		switch disp {
		case "quarantine":
			a.Quarantined += n
		case "reject":
			a.Rejected += n
		}
		if dkim == "pass" || spf == "pass" {
			a.Pass += n
			continue
		}
		a.Fail += n
		switch {
		case own(rdns):
			a.ownFail += n
		case spfPassedAnywhere(spfJSON):
			a.fwdFail += n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]SourceDTO, 0, len(acc))
	for _, a := range acc {
		a.Reporters, a.HeaderFrom = sortedKeys(a.reporters, 5), sortedKeys(a.from, 5)
		switch {
		case a.Fail == 0:
			a.Kind = "pass"
		case a.ownFail > 0:
			a.Kind = "own"
		case a.fwdFail*2 >= a.Fail:
			a.Kind = "forwarder"
		default:
			a.Kind = "unknown"
		}
		out = append(out, a.SourceDTO)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].IP < out[j].IP
	})
	return out, nil
}

// ownHosts matches reverse DNS names of this server.
func (s *service) ownHosts() func(string) bool {
	hosts := map[string]bool{}
	for _, h := range []string{s.a.Cfg.Hostname, s.a.Cfg.Getenv("UPLANCEMAIL_DOMAINS_MX_HOST")} {
		if h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), "."); h != "" && h != "localhost" {
			hosts[h] = true
		}
	}
	return func(rdns string) bool { return rdns != "" && hosts[strings.ToLower(rdns)] }
}

func spfPassedAnywhere(js string) bool {
	for _, r := range parseList[SPFResult](js) {
		if r.Result == "pass" {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool, max int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func (s *service) sources(w http.ResponseWriter, r *http.Request) error {
	days, err := daysParam(r)
	if err != nil {
		return err
	}
	where, args, err := s.filter(r)
	if err != nil {
		return err
	}
	src, err := s.sourcesFor(r.Context(), where, args, sinceMS(days))
	if err != nil {
		return err
	}
	if r.URL.Query().Get("failing") == "1" {
		kept := src[:0]
		for _, x := range src {
			if x.Fail > 0 {
				kept = append(kept, x)
			}
		}
		src = kept
	}
	if len(src) > 1000 {
		src = src[:1000]
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": src, "days": days})
	return nil
}

// ---------------------------------------------------------------- overview

type DayDTO struct {
	Day  string `json:"day"` // YYYY-MM-DD (UTC, by report start)
	Pass int64  `json:"pass"`
	Fail int64  `json:"fail"`
}

type ReporterDTO struct {
	Org      string `json:"org"`
	Reports  int64  `json:"reports"`
	Messages int64  `json:"messages"`
}

type PolicyDTO struct {
	P     string `json:"p"`
	SP    string `json:"sp"`
	Pct   int    `json:"pct"`
	ADKIM string `json:"adkim"`
	ASPF  string `json:"aspf"`
	Fo    string `json:"fo"`
}

type OverviewDTO struct {
	Domain      string        `json:"domain"`
	Days        int           `json:"days"`
	Reports     int64         `json:"reports"`
	Messages    int64         `json:"messages"`
	Pass        int64         `json:"pass"`
	Fail        int64         `json:"fail"`
	DKIMAligned int64         `json:"dkimAligned"`
	SPFAligned  int64         `json:"spfAligned"`
	Quarantined int64         `json:"quarantined"`
	Rejected    int64         `json:"rejected"`
	Sources     int           `json:"sources"`
	Policy      *PolicyDTO    `json:"policy"` // as published in the newest report
	Daily       []DayDTO      `json:"daily"`
	Reporters   []ReporterDTO `json:"reporters"`
	TopFailing  []SourceDTO   `json:"topFailing"`
}

func (s *service) overview(w http.ResponseWriter, r *http.Request) error {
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
	out := &OverviewDTO{Domain: strings.ToLower(r.URL.Query().Get("domain")), Days: days, Daily: []DayDTO{}, Reporters: []ReporterDTO{}, TopFailing: []SourceDTO{}}
	wargs := append([]any{since}, args...)

	if err := db.QueryRowContext(ctx, `SELECT count(*), COALESCE(sum(total_count), 0), COALESCE(sum(pass_count), 0)
		FROM dmarcreports_reports rep WHERE rep.date_end >= ? AND `+where, wargs...).Scan(&out.Reports, &out.Messages, &out.Pass); err != nil {
		return err
	}
	out.Fail = out.Messages - out.Pass

	var pol PolicyDTO
	err = db.QueryRowContext(ctx, `SELECT p, sp, pct, adkim, aspf, fo FROM dmarcreports_reports rep WHERE `+where+`
		ORDER BY date_end DESC, id DESC LIMIT 1`, args...).Scan(&pol.P, &pol.SP, &pol.Pct, &pol.ADKIM, &pol.ASPF, &pol.Fo)
	if err == nil {
		out.Policy = &pol
	}

	rows, err := db.QueryContext(ctx, `SELECT rep.date_begin / 86400000 AS d, sum(pass_count), sum(total_count - pass_count)
		FROM dmarcreports_reports rep WHERE rep.date_end >= ? AND `+where+` GROUP BY d ORDER BY d`, wargs...)
	if err != nil {
		return err
	}
	byDay := map[string]DayDTO{}
	for rows.Next() {
		var d, p, f int64
		if err := rows.Scan(&d, &p, &f); err != nil {
			rows.Close()
			return err
		}
		k := time.UnixMilli(d * 86400000).UTC().Format(time.DateOnly)
		byDay[k] = DayDTO{Day: k, Pass: p, Fail: f}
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
			out.Daily = append(out.Daily, DayDTO{Day: k})
		}
	}

	rows, err = db.QueryContext(ctx, `SELECT org_name, count(*), sum(total_count) FROM dmarcreports_reports rep
		WHERE rep.date_end >= ? AND `+where+` GROUP BY org_name ORDER BY sum(total_count) DESC LIMIT 20`, wargs...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x ReporterDTO
		if err := rows.Scan(&x.Org, &x.Reports, &x.Messages); err != nil {
			rows.Close()
			return err
		}
		out.Reporters = append(out.Reporters, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	src, err := s.sourcesFor(ctx, where, args, since)
	if err != nil {
		return err
	}
	out.Sources = len(src)
	for _, x := range src {
		out.DKIMAligned += x.DKIMAligned
		out.SPFAligned += x.SPFAligned
		out.Quarantined += x.Quarantined
		out.Rejected += x.Rejected
	}
	sort.SliceStable(src, func(i, j int) bool { return src[i].Fail > src[j].Fail })
	for _, x := range src {
		if x.Fail == 0 || len(out.TopFailing) >= 10 {
			break
		}
		out.TopFailing = append(out.TopFailing, x)
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// ---------------------------------------------------------------- reports

type ReportDTO struct {
	ID         int64     `json:"id"`
	OrgName    string    `json:"orgName"`
	OrgEmail   string    `json:"orgEmail"`
	Extra      string    `json:"extraContact"`
	ReportID   string    `json:"reportId"`
	Sender     string    `json:"sender"` // the domain the report mail was authenticated for ("" = not checked)
	Domain     string    `json:"domain"`
	Begin      time.Time `json:"begin"`
	End        time.Time `json:"end"`
	Policy     PolicyDTO `json:"policy"`
	Messages   int64     `json:"messages"`
	Pass       int64     `json:"pass"`
	Records    int64     `json:"records"`
	Errors     []string  `json:"errors"`
	Mailbox    string    `json:"mailbox"`
	Subject    string    `json:"subject"`
	ReceivedAt time.Time `json:"receivedAt"`
}

type RecordDTO struct {
	IP           string       `json:"ip"`
	RDNS         string       `json:"rdns"`
	Count        int64        `json:"count"`
	Disposition  string       `json:"disposition"`
	DKIMAligned  string       `json:"dkimAligned"`
	SPFAligned   string       `json:"spfAligned"`
	Pass         bool         `json:"pass"`
	HeaderFrom   string       `json:"headerFrom"`
	EnvelopeFrom string       `json:"envelopeFrom"`
	EnvelopeTo   string       `json:"envelopeTo"`
	DKIM         []DKIMResult `json:"dkim"`
	SPF          []SPFResult  `json:"spf"`
	Reasons      []Reason     `json:"reasons"`
}

const reportCols = `rep.id, rep.org_name, rep.org_email, rep.extra_contact, rep.report_id, rep.domain, rep.date_begin, rep.date_end,
	rep.p, rep.sp, rep.pct, rep.adkim, rep.aspf, rep.fo, rep.total_count, rep.pass_count, rep.record_count, rep.errors,
	rep.mailbox, rep.subject, rep.received_at, rep.sender`

func scanReport(row interface{ Scan(...any) error }) (*ReportDTO, error) {
	var d ReportDTO
	var begin, end, recv int64
	var errs string
	err := row.Scan(&d.ID, &d.OrgName, &d.OrgEmail, &d.Extra, &d.ReportID, &d.Domain, &begin, &end,
		&d.Policy.P, &d.Policy.SP, &d.Policy.Pct, &d.Policy.ADKIM, &d.Policy.ASPF, &d.Policy.Fo,
		&d.Messages, &d.Pass, &d.Records, &errs, &d.Mailbox, &d.Subject, &recv, &d.Sender)
	if err != nil {
		return nil, err
	}
	d.ReportID = shownReportID(d.Sender, d.ReportID)
	d.Begin, d.End, d.ReceivedAt = msTime(begin), msTime(end), msTime(recv)
	d.Errors = []string{}
	if errs != "" {
		d.Errors = strings.Split(errs, "\n")
	}
	return &d, nil
}

func (s *service) listReports(w http.ResponseWriter, r *http.Request) error {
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
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+reportCols+` FROM dmarcreports_reports rep WHERE `+where+`
		ORDER BY rep.date_end DESC, rep.id DESC LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []*ReportDTO
	for rows.Next() {
		d, err := scanReport(rows)
		if err != nil {
			return err
		}
		list = append(list, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(d *ReportDTO) *ReportDTO { return d },
		func(d *ReportDTO) string { return fmt.Sprintf("%d_%d", d.End.UnixMilli(), d.ID) }))
	return nil
}

func (s *service) getReport(w http.ResponseWriter, r *http.Request) error {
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
	rep, err := scanReport(db.QueryRowContext(ctx, `SELECT `+reportCols+` FROM dmarcreports_reports rep WHERE rep.id = ?`, id))
	if err != nil || !sc.allows(rep.Domain) {
		return httpapi.ErrNotFound
	}
	rows, err := db.QueryContext(ctx, `SELECT r.source_ip, COALESCE(n.name, ''), r.count, r.disposition, r.dkim_aligned, r.spf_aligned,
		r.header_from, r.envelope_from, r.envelope_to, r.dkim, r.spf, r.reasons
		FROM dmarcreports_records r LEFT JOIN dmarcreports_rdns n ON n.ip = r.source_ip
		WHERE r.report_id = ? ORDER BY r.count DESC, r.id LIMIT 5000`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	recs := []RecordDTO{}
	for rows.Next() {
		var x RecordDTO
		var dk, sp, rs string
		if err := rows.Scan(&x.IP, &x.RDNS, &x.Count, &x.Disposition, &x.DKIMAligned, &x.SPFAligned,
			&x.HeaderFrom, &x.EnvelopeFrom, &x.EnvelopeTo, &dk, &sp, &rs); err != nil {
			return err
		}
		x.DKIM, x.SPF, x.Reasons = parseList[DKIMResult](dk), parseList[SPFResult](sp), parseList[Reason](rs)
		x.Pass = x.DKIMAligned == "pass" || x.SPFAligned == "pass"
		recs = append(recs, x)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"report": rep, "records": recs})
	return nil
}

package outbound

// Outbound spam block, part 1: settings and the scanner. Every KindUser
// submission (webmail, SMTP submission) and every forward is scored before
// it may leave for a remote MX; spamflow.go acts on the verdict (allow /
// hold for an admin / reject) and suspends repeat offenders. With open
// signup this is what keeps the server's IP off the block lists.
//
// Heuristics (reason prefixes in the score breakdown):
//
//	virus=<name>           clamd found something: always rejected
//	uribl=<zone>:<domain>  a link's registered domain is on a domain block list (DBL/SURBL/URIBL)
//	url=*, body=*, attach= the inbound content heuristics (inbound.ContentScores)
//	phish=*                credential-harvest wording, brand name + such wording
//	from=brand-impersonation  a big provider's name in the display name of a sender outside its domain
//	bulk=*                 many recipients; the same body to many recipients (one user) or from many users within an hour
//	account=*              account younger than NewAccountHours sending links and/or to many recipients
//	attach=archive-*       archives carrying executables, encrypted or uninspectable archives

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/inbound"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// spamSettingsKey holds the admin-edited SpamSettings as JSON. Fields
// missing from the stored JSON keep their defaults.
const spamSettingsKey = "outbound.spam"

// What to do when the virus scanner is configured but fails.
const (
	VirusErrorAccept   = "accept"   // send unscanned, log a warning (default)
	VirusErrorHold     = "hold"     // hold for an admin
	VirusErrorTempFail = "tempfail" // refuse temporarily (SMTP 451, HTTP 503)
)

// SpamSettings is the admin-editable configuration of the outbound scan.
// Defaults come from UPLANCEMAIL_OUTBOUND_SPAM_* (see defaultSpamSettings).
type SpamSettings struct {
	Enabled      bool    `json:"enabled"`
	HoldScore    float64 `json:"holdScore"`    // hold for review at or above
	RejectScore  float64 `json:"rejectScore"`  // refuse at or above; 0 = never on score (viruses still are)
	ScanForwards bool    `json:"scanForwards"` // also scan alias/user forwards (in the background)

	VirusScan    bool   `json:"virusScan"`
	ClamdAddr    string `json:"clamdAddr"`    // "" = the inbound clamd address
	VirusOnError string `json:"virusOnError"` // VirusError*

	DomainLists []inbound.DomainList `json:"domainLists"` // queried through the inbound resolver

	BulkRcpts       int `json:"bulkRcpts"`       // recipients of one message that count as bulk
	CampaignRcpts   int `json:"campaignRcpts"`   // same body, same user, recipients per hour
	CampaignUsers   int `json:"campaignUsers"`   // same body, distinct users per hour
	NewAccountHours int `json:"newAccountHours"` // accounts younger than this are "new"; 0 = off
	NewAccountRcpts int `json:"newAccountRcpts"` // recipients that count as many for a new account

	BlockLimit       int `json:"blockLimit"`       // holds+rejects in the window that suspend sending; 0 = never
	BlockWindowHours int `json:"blockWindowHours"` // window for BlockLimit

	ScanTimeoutMs int  `json:"scanTimeoutMs"` // bound of one scan (DNS + clamd)
	RejectDSN     bool `json:"rejectDsn"`     // default of "send a DSN" when an admin rejects a held message
	// ConsentHours is how long the sender of a held message may allow a
	// review of its content or withdraw it before moderators decide on the
	// traffic data alone (docs/TEAM.md "Held mail").
	ConsentHours int `json:"consentHours"`
	// HeldMaxDays is how long held mail waits for a moderator: then it is
	// rejected automatically, its sender told (heldexpiry.go). Never
	// before the sender's consent window has passed by a day.
	HeldMaxDays int `json:"heldMaxDays"`
}

func defaultSpamSettings(getenv func(string) string) *SpamSettings {
	s := &SpamSettings{
		Enabled: true, HoldScore: 6, RejectScore: 12, ScanForwards: true,
		VirusScan: true, VirusOnError: VirusErrorAccept,
		DomainLists: append([]inbound.DomainList(nil), inbound.DefaultDomainLists...),
		BulkRcpts:   50, CampaignRcpts: 100, CampaignUsers: 4, NewAccountHours: 24, NewAccountRcpts: 10,
		BlockLimit: 3, BlockWindowHours: 24, ScanTimeoutMs: 10000, RejectDSN: true, ConsentHours: defaultConsentHours,
		HeldMaxDays: defaultHeldMaxDays,
	}
	if getenv == nil {
		return s
	}
	get := func(n string) string { return strings.TrimSpace(getenv("UPLANCEMAIL_OUTBOUND_SPAM_" + n)) }
	if v, err := strconv.ParseBool(get("ENABLED")); err == nil {
		s.Enabled = v
	}
	if v, err := strconv.ParseFloat(get("HOLD_SCORE"), 64); err == nil && v > 0 {
		s.HoldScore = v
	}
	if v, err := strconv.ParseFloat(get("REJECT_SCORE"), 64); err == nil && v >= 0 {
		s.RejectScore = v
	}
	if v := get("CLAMD_ADDR"); v != "" {
		s.ClamdAddr = v
	}
	if v := strings.ToLower(get("VIRUS_ON_ERROR")); v != "" {
		s.VirusOnError = v
	}
	if v, err := strconv.Atoi(get("BLOCK_LIMIT")); err == nil && v >= 0 {
		s.BlockLimit = v
	}
	if v, err := strconv.Atoi(get("HELD_MAX_DAYS")); err == nil && v >= 1 && v <= maxHeldDays {
		s.HeldMaxDays = v
	}
	if v, err := time.ParseDuration(get("SCAN_TIMEOUT")); err == nil && v > 0 {
		s.ScanTimeoutMs = int(v.Milliseconds())
	}
	if v := get("DOMAIN_LISTS"); v != "" {
		if l, err := parseDomainLists(v); err == nil {
			s.DomainLists = l
		}
	}
	return s
}

// parseDomainLists parses "zone[:weight],..." ("none" = no lists).
func parseDomainLists(v string) ([]inbound.DomainList, error) {
	out := []inbound.DomainList{}
	if strings.EqualFold(strings.TrimSpace(v), "none") {
		return out, nil
	}
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		zone, w, _ := strings.Cut(item, ":")
		l := inbound.DomainList{Zone: zone, Weight: 5}
		if w != "" {
			f, err := strconv.ParseFloat(w, 64)
			if err != nil {
				return nil, fmt.Errorf("domain list %q: bad weight", item)
			}
			l.Weight = f
		}
		out = append(out, l)
	}
	return out, nil
}

// normalize validates s; it returns field errors keyed by JSON name.
func (s *SpamSettings) normalize() map[string]string {
	errs := map[string]string{}
	if s.HoldScore <= 0 || s.HoldScore > 1000 {
		errs["holdScore"] = "must be greater than 0"
	}
	if s.RejectScore < 0 || (s.RejectScore > 0 && s.RejectScore <= s.HoldScore) {
		errs["rejectScore"] = "must be 0 (off) or greater than holdScore"
	}
	s.ClamdAddr = strings.TrimSpace(s.ClamdAddr)
	if s.ClamdAddr != "" && !strings.Contains(s.ClamdAddr, ":") {
		errs["clamdAddr"] = "must be host:port"
	}
	switch s.VirusOnError {
	case VirusErrorAccept, VirusErrorHold, VirusErrorTempFail:
	default:
		errs["virusOnError"] = `must be "accept", "hold" or "tempfail"`
	}
	if s.DomainLists == nil {
		s.DomainLists = []inbound.DomainList{}
	}
	if len(s.DomainLists) > 10 {
		errs["domainLists"] = "at most 10 lists"
	}
	for i := range s.DomainLists {
		z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.DomainLists[i].Zone)), ".")
		if n, err := store.NormalizeDomain(z); err != nil || !strings.Contains(n, ".") {
			errs["domainLists"] = "invalid zone " + strconv.Quote(s.DomainLists[i].Zone)
		} else {
			s.DomainLists[i].Zone = n
		}
		if s.DomainLists[i].Weight < 0 || s.DomainLists[i].Weight > 100 {
			errs["domainLists"] = "weight must be 0-100"
		}
	}
	intRange := func(name string, v, lo, hi int) {
		if v < lo || v > hi {
			errs[name] = fmt.Sprintf("must be %d-%d", lo, hi)
		}
	}
	intRange("bulkRcpts", s.BulkRcpts, 2, 1000)
	intRange("campaignRcpts", s.CampaignRcpts, 2, 100000)
	intRange("campaignUsers", s.CampaignUsers, 2, 1000)
	intRange("newAccountHours", s.NewAccountHours, 0, 24*90)
	intRange("newAccountRcpts", s.NewAccountRcpts, 1, 1000)
	intRange("blockLimit", s.BlockLimit, 0, 1000)
	intRange("blockWindowHours", s.BlockWindowHours, 1, 24*30)
	intRange("scanTimeoutMs", s.ScanTimeoutMs, 500, 120000)
	if s.ConsentHours == 0 {
		s.ConsentHours = defaultConsentHours
	}
	intRange("consentHours", s.ConsentHours, 1, 24*14)
	if s.HeldMaxDays == 0 {
		s.HeldMaxDays = defaultHeldMaxDays // settings stored before the field
	}
	intRange("heldMaxDays", s.HeldMaxDays, 1, maxHeldDays)
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// spamGuard holds the scanner's settings and network dependencies.
type spamGuard struct {
	st     *store.Store
	getenv func(string) string
	log    *slog.Logger

	mu     sync.RWMutex
	cur    *SpamSettings // nil until loaded from the store
	res    inbound.Resolver
	clamd  func(ctx context.Context, addr string, r io.Reader) (string, error)
	inAddr string // cached inbound clamd address
	inAt   time.Time

	pending sync.Map // queue ids being scanned in the background
	sem     chan struct{}
}

func newSpamGuard(st *store.Store, cfg *config.Config, log *slog.Logger) *spamGuard {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	g := &spamGuard{st: st, log: log, clamd: inbound.ClamdScan, sem: make(chan struct{}, 4)}
	if cfg != nil {
		g.getenv = cfg.Getenv
		g.res = inbound.NewResolver(cfg)
	}
	return g
}

// settings returns the current settings, loading them on first use.
func (g *spamGuard) settings(ctx context.Context) *SpamSettings {
	g.mu.RLock()
	cur := g.cur
	g.mu.RUnlock()
	if cur != nil {
		return cur
	}
	s, err := g.load(ctx)
	if err != nil {
		g.log.Error("loading outbound spam settings; using defaults", "err", err)
	}
	g.mu.Lock()
	if g.cur == nil {
		g.cur = s
	}
	cur = g.cur
	g.mu.Unlock()
	return cur
}

func (g *spamGuard) load(ctx context.Context) (*SpamSettings, error) {
	def := func() *SpamSettings { s := defaultSpamSettings(g.getenv); s.normalize(); return s }
	s := defaultSpamSettings(g.getenv)
	v, ok, err := g.st.GetSetting(ctx, spamSettingsKey)
	if err != nil {
		return def(), err
	}
	if ok && v != "" {
		if err := json.Unmarshal([]byte(v), s); err != nil {
			return def(), fmt.Errorf("outbound: stored spam settings unreadable: %w", err)
		}
	}
	if errs := s.normalize(); errs != nil {
		return def(), fmt.Errorf("outbound: stored spam settings invalid: %v", errs)
	}
	return s, nil
}

func (g *spamGuard) setSettings(s *SpamSettings) {
	g.mu.Lock()
	g.cur = s
	g.mu.Unlock()
}

func (g *spamGuard) resolver() inbound.Resolver {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.res
}

// setResolver replaces the DNS resolver (tests).
func (g *spamGuard) setResolver(r inbound.Resolver) {
	g.mu.Lock()
	g.res = r
	g.mu.Unlock()
}

// setClamd replaces the clamd client (tests).
func (g *spamGuard) setClamd(fn func(ctx context.Context, addr string, r io.Reader) (string, error)) {
	g.mu.Lock()
	g.clamd = fn
	g.mu.Unlock()
}

// clamdAddr is the configured scanner address: ours, else inbound's
// (cached for a minute).
func (g *spamGuard) clamdAddr(ctx context.Context, set *SpamSettings) string {
	if !set.VirusScan {
		return ""
	}
	if set.ClamdAddr != "" || g.st == nil {
		return set.ClamdAddr
	}
	g.mu.RLock()
	addr, at := g.inAddr, g.inAt
	g.mu.RUnlock()
	if !at.IsZero() && time.Since(at) < time.Minute {
		return addr
	}
	addr = inbound.ClamdAddr(ctx, g.st, g.getenv)
	g.mu.Lock()
	g.inAddr, g.inAt = addr, time.Now()
	g.mu.Unlock()
	return addr
}

// ---------------------------------------------------------------- scanner

// Verdicts of a scan.
const (
	verdictAllow    = "allow"
	verdictHold     = "hold"
	verdictReject   = "reject"
	verdictTempFail = "tempfail"
)

// scanInput is what the scanner looks at.
type scanInput struct {
	Kind       submit.Kind
	User       *store.User // the authenticated sender (KindUser); may be nil
	Meta       *mailmsg.Meta
	Rcpts      int
	Size       int64
	Open       func() (io.ReadCloser, error)
	HashCounts func(hash string) (sameUserRcpts, otherUsers int) // campaign lookups; nil = skip
	Now        time.Time
	// Trusted: a trusted sender (store.SendPolicy, set by an admin): the
	// bulk, campaign and new-account scores do not apply; content scores,
	// holds, rejects and suspensions do.
	Trusted bool
}

// scanResult is the outcome with its breakdown.
type scanResult struct {
	Verdict string
	Score   float64
	Reasons []inbound.Score
	Virus   string
	Hash    string // body fingerprint ("" if too short to compare)
	Links   int
	Elapsed time.Duration
}

func (r *scanResult) add(points float64, reason string) {
	r.Score += points
	r.Reasons = append(r.Reasons, inbound.Score{Points: points, Reason: reason})
}

// maxSpamParse bounds the bytes parsed for content heuristics.
const maxSpamParse = 20 << 20

// contentWeights override inbound weights where outbound sees things
// differently (our own users send these for legitimate reasons more often).
var contentWeights = map[string]float64{
	"attach=executable": 5,
	"attach=macro":      2.5,
	"url=text-mismatch": 3,
	"body=html-only":    0.5,
}

var (
	phishPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\b(verify|confirm|validate|update|re-?activate|unlock|restore)\s+(your|the)\s+(account|password|identity|login|credentials|mailbox|e-?mail|billing|payment)`),
		regexp.MustCompile(`\byour\s+(account|mailbox|password|card|apple id|payment)\s+(has been|was|will be|is)\s+(suspended|locked|disabled|limited|closed|deactivated|compromised|expired|on hold)`),
		regexp.MustCompile(`\b(unusual|suspicious|unauthori[sz]ed)\s+(sign[- ]?in|login|activity|access|transaction)`),
		regexp.MustCompile(`\b(enter|provide|re-?enter|submit)\s+your\s+(password|credentials|login details|card details|pin|bank details|social security)`),
		regexp.MustCompile(`\b(mailbox|storage|e-?mail)\s+(is\s+)?(full|quota|almost full|exceeded)`),
		regexp.MustCompile(`\b(click|tap)\s+(here|below|the link)\s+(to\s+)?(verify|confirm|login|log in|sign in|avoid|keep|restore|unlock)`),
		regexp.MustCompile(`\b(within|in)\s+(24|48|72)\s+hours?\b.{0,60}\b(suspend|clos|terminat|delet|lock)`),
		regexp.MustCompile(`\b(konto|zugang|karte)\s+(wurde|wird)\s+(gesperrt|eingeschränkt|deaktiviert|gelöscht)`),
		regexp.MustCompile(`\b(bestätigen|verifizieren|aktualisieren)\s+sie\s+(ihr|ihre|ihren)\s+(konto|passwort|zugangsdaten|daten|identität|zahlungs)`),
		regexp.MustCompile(`\b(ungewöhnliche|verdächtige)\s+(anmeldung|aktivität|aktivitäten|zugriff)`),
		regexp.MustCompile(`\b(geben\s+sie\s+ihr\s+passwort|passwort\s+eingeben|tan\s+eingeben)`),
	}
	// brands maps names that phishers put into display names to the
	// organizational domains that legitimately use them.
	brands = map[string][]string{
		"paypal": {"paypal.com", "paypal.de"}, "apple": {"apple.com"}, "icloud": {"icloud.com", "apple.com"},
		"microsoft": {"microsoft.com", "office.com", "outlook.com", "live.com"}, "office 365": {"microsoft.com", "office.com"},
		"office365": {"microsoft.com", "office.com"}, "outlook": {"outlook.com", "microsoft.com"}, "onedrive": {"microsoft.com"},
		"google": {"google.com"}, "gmail": {"gmail.com", "google.com"}, "amazon": {"amazon.com", "amazon.de"},
		"netflix": {"netflix.com"}, "dhl": {"dhl.com", "dhl.de"}, "fedex": {"fedex.com"}, "docusign": {"docusign.com", "docusign.net"},
		"dropbox": {"dropbox.com"}, "facebook": {"facebook.com", "facebookmail.com"}, "instagram": {"instagram.com"},
		"whatsapp": {"whatsapp.com"}, "linkedin": {"linkedin.com"}, "ebay": {"ebay.com", "ebay.de"}, "adobe": {"adobe.com"},
		"coinbase": {"coinbase.com"}, "binance": {"binance.com"}, "sparkasse": {"sparkasse.de"}, "volksbank": {"volksbank.de"},
		"postbank": {"postbank.de"}, "deutsche bank": {"db.com", "deutsche-bank.de"}, "commerzbank": {"commerzbank.de", "commerzbank.com"},
		"n26": {"n26.com"}, "telekom": {"telekom.de", "t-online.de"}, "vodafone": {"vodafone.de", "vodafone.com"},
		"spotify": {"spotify.com"}, "steam": {"steampowered.com", "steamcommunity.com"}, "wells fargo": {"wellsfargo.com"},
		"chase": {"chase.com"}, "bank of america": {"bankofamerica.com"}, "american express": {"americanexpress.com"},
	}
	brandRe = func() *regexp.Regexp {
		names := make([]string, 0, len(brands))
		for b := range brands {
			names = append(names, regexp.QuoteMeta(b))
		}
		sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
		return regexp.MustCompile(`\b(` + strings.Join(names, "|") + `)\b`)
	}()
	spaceRe   = regexp.MustCompile(`\s+`)
	opaqueExt = map[string]bool{".rar": true, ".7z": true, ".ace": true, ".arj": true, ".cab": true, ".lzh": true, ".z": true}
)

// scan scores one message. It never fails: parts that cannot be checked
// simply add nothing (a broken virus scanner is handled by VirusOnError).
// The whole scan is bounded by ScanTimeoutMs.
func (g *spamGuard) scan(ctx context.Context, set *SpamSettings, in scanInput) *scanResult {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(set.ScanTimeoutMs)*time.Millisecond)
	defer cancel()
	res := &scanResult{Verdict: verdictAllow, Reasons: []inbound.Score{}}

	var body *mailmsg.Body
	if in.Size <= maxSpamParse && in.Open != nil {
		if r, err := in.Open(); err == nil {
			body, _ = mailmsg.ParseBody(r)
			r.Close()
		}
	}

	// Network checks run concurrently with the local heuristics.
	var hosts []string
	if body != nil {
		hosts = inbound.LinkHosts(body, 30)
	}
	res.Links = len(hosts)
	type virusOut struct {
		name string
		err  error
		ran  bool
	}
	vch := make(chan virusOut, 1)
	if addr := g.clamdAddr(ctx, set); addr != "" && in.Open != nil {
		g.mu.RLock()
		clamd := g.clamd
		g.mu.RUnlock()
		go func() {
			r, err := in.Open()
			if err != nil {
				vch <- virusOut{err: err, ran: true}
				return
			}
			defer r.Close()
			name, err := clamd(ctx, addr, r)
			vch <- virusOut{name: name, err: err, ran: true}
		}()
	} else {
		vch <- virusOut{}
	}
	hch := make(chan []inbound.DomainListHit, 1)
	if r := g.resolver(); r != nil && len(hosts) > 0 && len(set.DomainLists) > 0 {
		go func() {
			hch <- inbound.LookupDomainLists(ctx, r, hosts, set.DomainLists, func(zone, answer string) {
				g.log.Warn("domain block list refused the query (public resolver? set UPLANCEMAIL_INBOUND_DNS_SERVER)", "zone", zone, "answer", answer)
			})
		}()
	} else {
		hch <- nil
	}

	if body != nil {
		for _, s := range inbound.ContentScores(body) {
			if w, ok := contentWeights[s.Reason]; ok {
				s.Points = w
			}
			if s.Points != 0 {
				res.add(s.Points, s.Reason)
			}
		}
		g.archiveScores(res, body, in.Open)
		text := body.Text
		if strings.TrimSpace(text) == "" {
			text = mailmsg.HTMLToText(body.HTML)
		}
		phishScores(res, text, in.Meta, len(hosts) > 0)
		res.Hash = bodyHash(text)
	}
	brandScores(res, in.Meta)
	if in.Kind == submit.KindUser && !in.Trusted {
		g.bulkScores(res, set, in)
	}

	if hits := <-hch; len(hits) > 0 {
		for _, h := range hits {
			res.add(h.Weight, "uribl="+h.Zone+":"+h.Domain)
		}
	}
	v := <-vch
	res.Elapsed = time.Since(start)
	switch {
	case v.ran && v.err == nil && v.name != "":
		res.Virus = v.name
		res.add(100, "virus="+v.name)
		res.Verdict = verdictReject
		return res
	case v.ran && v.err != nil:
		g.log.Warn("outbound virus scan failed", "err", v.err, "on_error", set.VirusOnError)
		switch set.VirusOnError {
		case VirusErrorHold:
			res.add(0, "virus=scan-error")
			res.Verdict = verdictHold
		case VirusErrorTempFail:
			res.Verdict = verdictTempFail
			return res
		}
	}
	switch {
	case set.RejectScore > 0 && res.Score >= set.RejectScore:
		res.Verdict = verdictReject
	case res.Score >= set.HoldScore:
		res.Verdict = verdictHold
	}
	return res
}

// phishScores looks for credential-harvest wording; it weighs much more
// when the message also carries links (where the credentials would go).
func phishScores(res *scanResult, text string, meta *mailmsg.Meta, links bool) {
	if len(text) > 200<<10 {
		text = text[:200<<10]
	}
	subject := ""
	if meta != nil {
		subject = meta.Subject
	}
	t := spaceRe.ReplaceAllString(strings.ToLower(subject+"\n"+text), " ")
	n := 0
	for _, re := range phishPatterns {
		if re.MatchString(t) {
			n++
		}
	}
	switch {
	case n == 0:
		return
	case !links:
		res.add(float64(min(n, 3))*0.5, "phish=credential-wording-no-link")
	case n == 1:
		res.add(2.5, "phish=credential-wording")
	default:
		res.add(5, "phish=credential-wording")
	}
}

// brandScores flags display names that carry a big provider's name while
// the address is outside that provider's domains ("PayPal Security"
// <x@ourdomain>). Each author is checked; one hit counts once.
func brandScores(res *scanResult, meta *mailmsg.Meta) {
	if meta == nil {
		return
	}
	for _, a := range append(append([]mailmsg.Address(nil), meta.From...), meta.Sender...) {
		name := strings.ToLower(a.Name)
		if name == "" {
			continue
		}
		m := brandRe.FindString(name)
		if m == "" {
			continue
		}
		org := inbound.OrgDomain(domainOf(a.Email))
		own := false
		for _, d := range brands[m] {
			if org == d {
				own = true
			}
		}
		if !own {
			res.add(3.5, "from=brand-impersonation")
			// phishScores ran before (on the body): add the combination here.
			for _, r := range res.Reasons {
				if strings.HasPrefix(r.Reason, "phish=credential-wording") && r.Reason != "phish=credential-wording-no-link" {
					res.add(2, "phish=brand-and-credential-wording")
					break
				}
			}
			return
		}
	}
}

// bulkScores: many recipients, campaigns, new accounts.
func (g *spamGuard) bulkScores(res *scanResult, set *SpamSettings, in scanInput) {
	switch {
	case in.Rcpts >= 4*set.BulkRcpts:
		res.add(3.5, "bulk=many-recipients")
	case in.Rcpts >= set.BulkRcpts:
		res.add(2, "bulk=many-recipients")
	}
	if res.Hash != "" && in.HashCounts != nil {
		same, others := in.HashCounts(res.Hash)
		if same+in.Rcpts >= set.CampaignRcpts {
			res.add(4, fmt.Sprintf("bulk=campaign-same-body:%d-recipients-1h", same+in.Rcpts))
		}
		if others+1 >= set.CampaignUsers {
			res.add(6, fmt.Sprintf("bulk=campaign-many-users:%d-users-1h", others+1))
		}
	}
	if set.NewAccountHours > 0 && in.User != nil && !in.User.CreatedAt.IsZero() &&
		in.Now.Sub(in.User.CreatedAt) < time.Duration(set.NewAccountHours)*time.Hour {
		many := in.Rcpts >= set.NewAccountRcpts
		switch {
		case many && res.Links > 0:
			res.add(4, "account=new-bulk-links")
		case many:
			res.add(1.5, "account=new-bulk")
		case res.Links > 0:
			res.add(0.5, "account=new-links")
		}
	}
}

// archiveScores looks into ZIP attachments for executables and encryption;
// other archive formats cannot be inspected and score a little.
func (g *spamGuard) archiveScores(res *scanResult, body *mailmsg.Body, open func() (io.ReadCloser, error)) {
	var exe, enc, opaque bool
	for _, a := range body.Attachments {
		name := strings.ToLower(strings.TrimSpace(a.Filename))
		ext := path.Ext(name)
		switch {
		case ext == ".zip" || a.ContentType == "application/zip" || a.ContentType == "application/x-zip-compressed":
			if open == nil || a.Size > 10<<20 {
				opaque = true
				continue
			}
			r, err := open()
			if err != nil {
				continue
			}
			_ = mailmsg.ReadPart(r, a.ID, func(_ mailmsg.Part, part io.Reader) error {
				b, err := io.ReadAll(io.LimitReader(part, 10<<20+1))
				if err != nil || len(b) > 10<<20 {
					return nil
				}
				zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
				if err != nil {
					return nil
				}
				for i, f := range zr.File {
					if i >= 1000 {
						break
					}
					if f.Flags&0x1 != 0 {
						enc = true
					}
					if inbound.IsDangerousAttachment(path.Base(f.Name), "") || inbound.IsMacroAttachment(path.Base(f.Name)) {
						exe = true
					}
				}
				return nil
			})
			r.Close()
		case opaqueExt[ext]:
			opaque = true
		}
	}
	if exe {
		res.add(6, "attach=archive-executable")
	}
	if enc {
		res.add(2.5, "attach=encrypted-archive")
	}
	if opaque {
		res.add(1, "attach=opaque-archive")
	}
}

// bodyHash fingerprints the readable body (lowercased, whitespace
// collapsed). Short bodies ("thanks!") are too common to compare.
func bodyHash(text string) string {
	t := strings.TrimSpace(spaceRe.ReplaceAllString(strings.ToLower(text), " "))
	if len(t) < 120 {
		return ""
	}
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:16])
}

// humanReason turns the breakdown into a sentence for the sender: the
// categories, never the exact weights.
func humanReason(res *scanResult) string {
	if res.Virus != "" {
		return "Message rejected: an attachment contains malware (" + res.Virus + ")."
	}
	seen := map[string]bool{}
	var parts []string
	addPart := func(s string) {
		if !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	reasons := append([]inbound.Score(nil), res.Reasons...)
	sort.SliceStable(reasons, func(i, j int) bool { return reasons[i].Points > reasons[j].Points })
	for _, r := range reasons {
		if r.Points <= 0 {
			continue
		}
		switch p := r.Reason; {
		case strings.HasPrefix(p, "uribl="):
			addPart("it links to a domain on a spam block list")
		case strings.HasPrefix(p, "phish="), p == "url=text-mismatch", p == "url=userinfo", p == "url=ip-address":
			addPart("it looks like phishing")
		case p == "from=brand-impersonation":
			addPart("the sender name impersonates a well-known company")
		case strings.HasPrefix(p, "bulk="), strings.HasPrefix(p, "account="):
			addPart("it looks like bulk mail")
		case strings.HasPrefix(p, "attach="):
			addPart("it carries a dangerous attachment")
		}
	}
	if len(parts) == 0 {
		return "Message rejected as spam."
	}
	return "Message rejected as spam: " + strings.Join(parts, ", ") + "."
}

// trafficReasons is a breakdown without what a reason took from the message
// itself: a domain-list hit names the list only, not the domain linked in
// the body. Moderators see this form unless the sender allowed a review
// (the full form is in the audited content view, heldconsent.go); the audit
// log and the server log get this form too (docs/TEAM.md, held mail).
func trafficReasons(rs []inbound.Score) []inbound.Score {
	out := make([]inbound.Score, len(rs))
	for i, r := range rs {
		if strings.HasPrefix(r.Reason, "uribl=") {
			r.Reason, _, _ = strings.Cut(r.Reason, ":")
		}
		out[i] = r
	}
	return out
}

// reasonsJSON renders the breakdown for the outbound_spam row.
func reasonsJSON(rs []inbound.Score) string {
	if rs == nil {
		rs = []inbound.Score{}
	}
	b, _ := json.Marshal(rs)
	return string(b)
}

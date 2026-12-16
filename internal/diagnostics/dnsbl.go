package diagnostics

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
)

// DefaultIPLists and DefaultDomainLists are used until an admin saves a list.
var (
	DefaultIPLists = []string{"zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org", "psbl.surriel.com",
		"bl.mailspike.net", "dnsbl-1.uceprotect.net", "dnsbl-2.uceprotect.net", "dnsbl-3.uceprotect.net",
		"ix.dnsbl.manitu.net", "all.s5h.net"}
	DefaultDomainLists = []string{"dbl.spamhaus.org", "multi.surbl.org", "multi.uribl.com"}
)

// settingsKey holds BlocklistSettings as JSON.
const settingsKey = "diagnostics.dnsbl"

// EventBlocklisted is published to every admin when a new listing appears.
const EventBlocklisted events.Type = "diagnostics.blocklisted"

// BlocklistSettings are the admin-editable lists.
type BlocklistSettings struct {
	IPLists     []string `json:"ipLists"`
	DomainLists []string `json:"domainLists"`
}

// Blocklist result statuses.
const (
	Listed = "listed"
	Clean  = "clean"
	// Unknown (shared with checks): the list refused or could not answer.
)

// ListResult is one target looked up in one list.
type ListResult struct {
	Target    string   `json:"target"`
	Kind      string   `json:"kind"` // ip, domain
	Zone      string   `json:"zone"`
	Status    string   `json:"status"` // listed, clean, unknown
	Answer    []string `json:"answer"`
	Reason    string   `json:"reason"`
	DelistURL string   `json:"delistUrl"`
}

// BlocklistRun is one complete check.
type BlocklistRun struct {
	ID         int64        `json:"id"`
	CheckedAt  time.Time    `json:"checkedAt"`
	DurationMs int64        `json:"durationMs"`
	Listed     int          `json:"listed"`
	Unknown    int          `json:"unknown"`
	Clean      int          `json:"clean"`
	Targets    []string     `json:"targets"`
	Results    []ListResult `json:"results"`
}

// interpret maps the A answers of a DNSBL query to a status and meaning.
// Return codes that signal a refused query are "unknown", never "listed":
// Spamhaus 127.255.255.x (typo, public resolver, rate limit) and
// 127.0.0.1 (URIBL / SURBL "query blocked"; never a listing per RFC 5782).
func interpret(zone string, answers []string) (status, reason string) {
	if len(answers) == 0 {
		return Clean, ""
	}
	status = Unknown
	for _, a := range answers {
		ip, err := netip.ParseAddr(a)
		if err != nil || !ip.Is4() || ip.As4()[0] != 127 {
			reason = "Answer " + a + " is outside 127.0.0.0/8: the resolver rewrites NXDOMAIN or the list is dead."
			continue
		}
		v := ip.As4()
		if v[1] == 255 && v[2] == 255 {
			switch v[3] {
			case 252:
				reason = "127.255.255.252: typo in the list name."
			case 254:
				reason = "127.255.255.254: the list refuses queries from public/open resolvers. Use your own recursive resolver."
			case 255:
				reason = "127.255.255.255: too many queries from this resolver (rate limited)."
			default:
				reason = a + ": error code, the query was not answered."
			}
			continue
		}
		if v == [4]byte{127, 0, 0, 1} {
			reason = "127.0.0.1: the list blocked this query (public resolver or over the free query limit)."
			continue
		}
		return Listed, listingMeaning(zone, v)
	}
	return status, reason
}

func listingMeaning(zone string, v [4]byte) string {
	code := fmt.Sprintf("127.%d.%d.%d", v[1], v[2], v[3])
	z := strings.ToLower(zone)
	switch {
	case strings.HasSuffix(z, "zen.spamhaus.org"):
		switch {
		case v[3] == 2:
			return code + ": Spamhaus SBL (spam source)"
		case v[3] == 3:
			return code + ": Spamhaus SBL CSS (snowshoe spam)"
		case v[3] >= 4 && v[3] <= 7:
			return code + ": Spamhaus XBL (exploited / infected host)"
		case v[3] == 9:
			return code + ": Spamhaus DROP (hijacked network)"
		case v[3] == 10 || v[3] == 11:
			return code + ": Spamhaus PBL (address not meant to send mail directly)"
		}
	case strings.HasSuffix(z, "dbl.spamhaus.org"):
		switch {
		case v[2] == 1 && v[3] == 2:
			return code + ": Spamhaus DBL spam domain"
		case v[2] == 1 && v[3] == 4:
			return code + ": Spamhaus DBL phishing domain"
		case v[2] == 1 && v[3] == 5:
			return code + ": Spamhaus DBL malware domain"
		case v[2] == 1 && v[3] == 6:
			return code + ": Spamhaus DBL botnet C&C domain"
		case v[2] == 1 && v[3] >= 102:
			return code + ": Spamhaus DBL abused legitimate domain"
		}
	case strings.HasSuffix(z, "uribl.com"):
		var l []string
		for bit, n := range map[byte]string{2: "black", 4: "grey", 8: "red", 16: "multi"} {
			if v[3]&bit != 0 {
				l = append(l, n)
			}
		}
		slices.Sort(l)
		return code + ": URIBL " + strings.Join(l, "+")
	case strings.HasSuffix(z, "surbl.org"):
		var l []string
		for bit, n := range map[byte]string{8: "phishing", 16: "malware", 64: "abuse", 128: "cracked"} {
			if v[3]&bit != 0 {
				l = append(l, n)
			}
		}
		slices.Sort(l)
		return code + ": SURBL " + strings.Join(l, "+")
	}
	return code + ": listed"
}

// delistURL is where to look up / request removal of target from zone.
func delistURL(zone, target string) string {
	q := url.QueryEscape(target)
	switch z := strings.ToLower(zone); {
	case strings.HasSuffix(z, "spamhaus.org"):
		return "https://check.spamhaus.org/results/?query=" + q
	case z == "bl.spamcop.net":
		return "https://www.spamcop.net/bl.shtml?" + q
	case strings.HasSuffix(z, "barracudacentral.org"):
		return "https://www.barracudacentral.org/rbl/removal-request?ip=" + q
	case strings.HasSuffix(z, "surriel.com"):
		return "https://psbl.org/listing?ip=" + q
	case strings.HasSuffix(z, "mailspike.net"):
		return "https://mailspike.org/iplookup.html"
	case strings.HasSuffix(z, "uceprotect.net"):
		return "https://www.uceprotect.net/en/rblcheck.php?ipr=" + q
	case strings.HasSuffix(z, "manitu.net"):
		return "https://www.dnsbl.manitu.net/lookup.php?value=" + q
	case strings.HasSuffix(z, "surbl.org"):
		return "https://www.surbl.org/surbl-analysis"
	case strings.HasSuffix(z, "uribl.com"):
		return "https://admin.uribl.com/?section=lookup"
	}
	return "https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a" + q
}

// lookupList queries one target in one list.
func (s *service) lookupList(ctx context.Context, target, kind, zone string) ListResult {
	res := ListResult{Target: target, Kind: kind, Zone: zone, Answer: []string{}, DelistURL: delistURL(zone, target)}
	q := target + "." + zone
	if kind == "ip" {
		q = reverseName(netip.MustParseAddr(target), zone, zone)
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	a, err := s.net.DNS.Query(ctx, q, TypeA)
	if err != nil {
		res.Status, res.Reason = Unknown, "Lookup failed: "+err.Error()
		return res
	}
	for _, rr := range a.RRs {
		res.Answer = append(res.Answer, rr.Text)
	}
	res.Status, res.Reason = interpret(zone, res.Answer)
	if res.Status == Listed {
		if txt, err := (dnsx{s.net.DNS}).TXT(ctx, q); err == nil && len(txt) > 0 {
			res.Reason += " — " + strings.Join(txt, " ")
		}
	}
	return res
}

func (s *service) blocklistSettings(ctx context.Context) BlocklistSettings {
	set := BlocklistSettings{IPLists: DefaultIPLists, DomainLists: DefaultDomainLists}
	if v, ok, _ := s.st.GetSetting(ctx, settingsKey); ok {
		var x BlocklistSettings
		if json.Unmarshal([]byte(v), &x) == nil {
			if x.IPLists != nil {
				set.IPLists = x.IPLists
			}
			if x.DomainLists != nil {
				set.DomainLists = x.DomainLists
			}
		}
	}
	return set
}

// blocklistDomains are the platform domains and verified user domains,
// with the owning account of each user domain (0 for platform domains).
func (s *service) blocklistDomains(ctx context.Context) ([]string, map[string]int64) {
	ds, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		return nil, nil
	}
	var out []string
	owners := map[string]int64{}
	for _, d := range ds {
		if d.Kind == store.DomainPlatform || d.Verified() {
			out = append(out, d.Name)
			if d.Kind != store.DomainPlatform && d.OwnerUserID > 0 {
				owners[d.Name] = d.OwnerUserID
			}
		}
		if len(out) >= 200 {
			break
		}
	}
	return out, owners
}

// RunBlocklists checks all targets, stores the run and the listing history,
// and notifies admins about new listings.
func (s *service) RunBlocklists(ctx context.Context) (*BlocklistRun, error) {
	s.dnsblMu.Lock()
	defer s.dnsblMu.Unlock()
	start := s.net.Now()
	set := s.blocklistSettings(ctx)
	ips, _ := s.publicIPs(ctx)
	run := &BlocklistRun{CheckedAt: start.UTC(), Targets: []string{}, Results: []ListResult{}}
	type job struct{ target, kind, zone string }
	var jobs []job
	for _, ip := range ips {
		run.Targets = append(run.Targets, ip.String())
		for _, z := range set.IPLists {
			jobs = append(jobs, job{ip.String(), "ip", z})
		}
	}
	domains, owners := s.blocklistDomains(ctx)
	for _, d := range domains {
		run.Targets = append(run.Targets, d)
		for _, z := range set.DomainLists {
			jobs = append(jobs, job{d, "domain", z})
		}
	}
	results := make([]ListResult, len(jobs))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			results[i] = s.lookupList(ctx, j.target, j.kind, j.zone)
		}()
	}
	wg.Wait()
	run.Results = results
	for _, r := range results {
		switch r.Status {
		case Listed:
			run.Listed++
		case Clean:
			run.Clean++
		default:
			run.Unknown++
		}
	}
	run.DurationMs = s.net.Now().Sub(start).Milliseconds()
	fresh, err := s.saveRun(ctx, run)
	if err != nil {
		return run, err
	}
	if len(fresh) > 0 {
		s.notifyAdmins(ctx, fresh)
	}
	s.notifyOwners(ctx, run.Results, owners)
	return run, nil
}

// ownerNoticeEvery is how often the owner of a domain is told about
// listings of it at most: a domain that drops off a list and comes back,
// or is found on a second list a day later, does not flood the account.
const ownerNoticeEvery = 7 * 24 * time.Hour

// notifyOwners tells the owner of each listed user domain, with a notice in
// the app and a copy in the mailbox: which lists, what it means and how to
// get the domain removed (notices.KindDomainBlocklisted). Once per listing
// episode (since the earliest open listing of the domain was first seen,
// so a listing older than this feature is told too) and at most once per
// ownerNoticeEvery.
func (s *service) notifyOwners(ctx context.Context, results []ListResult, owners map[string]int64) {
	byDomain := map[string][]notices.Listing{}
	var order []string
	for _, f := range results {
		if f.Status != Listed || f.Kind != "domain" || owners[f.Target] == 0 {
			continue
		}
		if _, ok := byDomain[f.Target]; !ok {
			order = append(order, f.Target)
		}
		byDomain[f.Target] = append(byDomain[f.Target], notices.Listing{Zone: f.Zone, Meaning: ownerMeaning(f.Reason), DelistURL: f.DelistURL})
	}
	now := s.net.Now()
	for _, d := range order {
		uid, ref := owners[d], "blocklist:"+d
		err := s.st.Write(ctx, func(tx *store.Tx) error {
			since := now.Add(-ownerNoticeEvery)
			var first sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT MIN(first_seen) FROM diagnostics_dnsbl_listings WHERE target = ? AND kind = 'domain' AND cleared_at = 0`, d).Scan(&first); err != nil {
				return err
			}
			if first.Valid && time.UnixMilli(first.Int64).Before(since) {
				since = time.UnixMilli(first.Int64)
			}
			if seen, err := notices.Recent(ctx, tx, uid, notices.KindDomainBlocklisted, ref, since); err != nil || seen {
				return err
			}
			_, err := notices.Add(ctx, tx, notices.Notice{UserID: uid, Kind: notices.KindDomainBlocklisted, Ref: ref,
				Facts: notices.Facts{At: now, Domain: d, Listings: byDomain[d]}})
			return err
		})
		if err != nil && ctx.Err() == nil {
			s.log.Warn("cannot tell the domain owner about a blocklist listing", "domain", d, "err", err)
		}
	}
}

// ownerMeaning is the part of a listing's reason meant for the owner: the
// list's own category ("Spamhaus DBL spam domain"), without the answer code
// and without the list's TXT text.
func ownerMeaning(reason string) string {
	reason, _, _ = strings.Cut(reason, " — ")
	if _, m, ok := strings.Cut(reason, ": "); ok {
		reason = m
	}
	if reason == "listed" {
		return ""
	}
	return strings.TrimSpace(reason)
}

// notifyAdmins publishes EventBlocklisted to every admin user.
func (s *service) notifyAdmins(ctx context.Context, fresh []ListResult) {
	users, err := s.st.ListUsers(ctx)
	if err != nil {
		s.log.Warn("cannot list admins for blocklist notification", "err", err)
		return
	}
	type item struct {
		Target    string `json:"target"`
		Zone      string `json:"zone"`
		Reason    string `json:"reason"`
		DelistURL string `json:"delistUrl"`
	}
	data := struct {
		Listings []item `json:"listings"`
	}{}
	for _, f := range fresh {
		data.Listings = append(data.Listings, item{f.Target, f.Zone, f.Reason, f.DelistURL})
		s.log.Warn("new blocklist listing", "target", f.Target, "zone", f.Zone, "reason", f.Reason)
	}
	var evs []events.Event
	for _, u := range users {
		if u.IsAdmin {
			evs = append(evs, events.Event{Type: EventBlocklisted, UserID: u.ID, Data: data})
		}
	}
	if len(evs) > 0 {
		s.bus.Publish(evs...)
	}
}

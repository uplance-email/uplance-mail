package inbound

import (
	"context"
	"fmt"
	"mime"
	"net/mail"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-message/charset"
	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/mailmsg"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

var wordDecoder = &mime.WordDecoder{CharsetReader: charset.Reader}

// maxContentScan bounds the bytes parsed for content heuristics; larger
// messages are scored on headers and authentication only.
const maxContentScan = 20 << 20

// spamCheck turns header anomalies, content and the results of the earlier
// checks into score contributions. The verdict check decides.
type spamCheck struct{ svc *service }

func (*spamCheck) Name() string { return "spam" }

func (c *spamCheck) CheckData(ctx context.Context, m *smtpin.Message) smtpin.Decision {
	if c.svc.trusted(m.Session) {
		return smtpin.Continue()
	}
	s := m.Session
	var all []score
	if l, ok := s.Get(connScoresKey{}).([]score); ok {
		all = append(all, l...)
	}
	if hits, ok := s.Get(dnsblKey{}).([]dnsblHit); ok {
		for _, h := range hits {
			all = append(all, score{h.Weight, "dnsbl=" + h.Zone})
		}
	}
	if c.svc.dns != nil {
		all = append(all, authScores(spfOf(s), dkimOf(s), dmarcOf(s))...)
	}
	local := func(d string) bool { return c.svc.isLocalDomain(ctx, d) }
	all = append(all, headerScores(m.Header, c.svc.now(), local)...)
	if c.svc.dns != nil {
		all = append(all, ownDomainScores(m.Header, spfOf(s), dkimOf(s), local)...)
	}
	if m.Size <= maxContentScan {
		if r, err := m.Open(); err == nil {
			body, err := mailmsg.ParseBody(r)
			r.Close()
			if err == nil && body != nil {
				all = append(all, contentScores(body)...)
				s.Set(bodyKey{}, body) // for the Bayes check
			}
		}
	}
	for _, sc := range all {
		m.AddScore(sc.Points, sc.Reason)
	}
	return smtpin.Continue()
}

// authScores scores SPF/DKIM/DMARC outcomes. DMARC failures with a policy
// are handled (and scored) by the DMARC check itself.
func authScores(sp *spfOutcome, sigs []dkimSig, dm *dmarcOutcome) []score {
	var out []score
	switch sp.Result {
	case "fail":
		out = append(out, score{3, "spf=fail"})
	case "softfail":
		out = append(out, score{1, "spf=softfail"})
	case "permerror":
		out = append(out, score{0.5, "spf=permerror"})
	case "none":
		out = append(out, score{0.5, "spf=none"})
	}
	pass, failed := false, false
	for _, s := range sigs {
		switch s.Result {
		case "pass":
			pass = true
		case "fail", "permerror":
			failed = true
		}
	}
	if failed && !pass {
		out = append(out, score{1.5, "dkim=fail"})
	}
	if dm.Result == "pass" {
		out = append(out, score{-1, "dmarc=pass"})
	}
	return out
}

var (
	dangerousExt = map[string]bool{
		".exe": true, ".scr": true, ".pif": true, ".com": true, ".bat": true, ".cmd": true, ".cpl": true,
		".js": true, ".jse": true, ".vbs": true, ".vbe": true, ".wsf": true, ".wsh": true, ".hta": true,
		".jar": true, ".msi": true, ".msp": true, ".ps1": true, ".psm1": true, ".lnk": true, ".reg": true,
		".iso": true, ".img": true, ".vhd": true, ".vhdx": true, ".appx": true, ".msix": true, ".dll": true,
		".application": true, ".gadget": true, ".chm": true, ".url": true,
	}
	macroExt = map[string]bool{".docm": true, ".xlsm": true, ".pptm": true, ".xlam": true, ".dotm": true}
	anchorRe = regexp.MustCompile(`(?is)<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a\s*>`)
	tagRe    = regexp.MustCompile(`(?s)<[^>]*>`)
	domainRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\b`)
	urlRe    = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"']+`)
)

// headerScores flags structural anomalies of the top-level header.
func headerScores(h textproto.Header, now time.Time, local func(string) bool) []score {
	var out []score
	if date := h.Get("Date"); date == "" {
		out = append(out, score{1, "header=no-date"})
	} else if t, err := mail.ParseDate(date); err != nil {
		out = append(out, score{0.5, "header=bad-date"})
	} else if t.After(now.Add(24 * time.Hour)) {
		out = append(out, score{1, "header=future-date"})
	}
	if strings.TrimSpace(h.Get("Message-Id")) == "" {
		out = append(out, score{1, "header=no-message-id"})
	}
	froms := h.Values("From")
	if len(froms) != 1 {
		return append(out, score{2.5, "header=from-count"})
	}
	addrs, err := (&mail.AddressParser{WordDecoder: wordDecoder}).ParseList(froms[0])
	if err != nil || len(addrs) == 0 {
		return append(out, score{2.5, "header=bad-from"})
	}
	if len(addrs) > 1 {
		out = append(out, score{1, "header=multiple-authors"})
	}
	// Display-name spoofing: a name shows an address or one of our domains
	// that the actual sender address does not belong to. Every author is
	// checked: clients may show any of them.
	spoof, mismatch := false, false
	for _, a := range addrs {
		_, fromDomain, err := store.SplitAddress(a.Address)
		if err != nil {
			return append(out, score{2.5, "header=bad-from"})
		}
		name := strings.ToLower(a.Name)
		if name == "" {
			continue
		}
		for _, d := range domainRe.FindAllString(name, -1) {
			if local(d) && !local(fromDomain) {
				spoof = true
				break
			}
		}
		if strings.Contains(name, "@") {
			if m := domainRe.FindString(name[strings.IndexByte(name, '@'):]); m != "" && orgDomain(m) != orgDomain(fromDomain) {
				mismatch = true
			}
		}
	}
	if spoof {
		out = append(out, score{4, "from=display-name-spoofs-local"})
	} else if mismatch {
		out = append(out, score{2, "from=display-name-address-mismatch"})
	}
	return out
}

// ownDomainScores: mail claiming to come from one of our domains must be
// authenticated for it; local users' mail never arrives over port 25.
func ownDomainScores(h textproto.Header, sp *spfOutcome, sigs []dkimSig, local func(string) bool) []score {
	domains, err := fromDomains(h.Values("From"))
	if err != nil {
		return nil
	}
	for _, d := range domains { // every author, not just the first
		if local(d) && !authenticatedFor(d, sp, sigs) {
			return []score{{6, "from=local-domain-unauthenticated"}}
		}
	}
	return nil
}

// contentScores flags HTML-only mail, deceptive links and risky attachments.
func contentScores(b *mailmsg.Body) []score {
	var out []score
	if strings.TrimSpace(b.Text) == "" && strings.TrimSpace(b.HTML) != "" {
		out = append(out, score{1, "body=html-only"})
	}
	ipLink, mismatch, userinfo := false, false, false
	checkURL := func(raw string) *url.URL {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return nil
		}
		host := strings.Trim(u.Hostname(), "[]")
		if _, err := netip.ParseAddr(host); err == nil {
			ipLink = true
		} else if isNumericHost(host) {
			ipLink = true
		}
		if u.User != nil {
			userinfo = true
		}
		return u
	}
	for _, mm := range anchorRe.FindAllStringSubmatch(b.HTML, 200) {
		href := mm[1] + mm[2] + mm[3]
		u := checkURL(htmlUnescape(href))
		if u == nil {
			continue
		}
		text := strings.ToLower(htmlUnescape(tagRe.ReplaceAllString(mm[4], " ")))
		shown := ""
		if t := urlRe.FindString(text); t != "" {
			if tu, err := url.Parse(t); err == nil {
				shown = tu.Hostname()
			}
		} else if t := domainRe.FindString(text); t != "" && strings.Contains(strings.TrimSpace(text), ".") && len(strings.Fields(text)) <= 2 {
			shown = t
		}
		if shown != "" && orgDomain(shown) != orgDomain(u.Hostname()) {
			mismatch = true
		}
	}
	for _, raw := range urlRe.FindAllString(b.Text, 200) {
		checkURL(raw)
	}
	if ipLink {
		out = append(out, score{1.5, "url=ip-address"})
	}
	if mismatch {
		out = append(out, score{2.5, "url=text-mismatch"})
	}
	if userinfo {
		out = append(out, score{2, "url=userinfo"})
	}
	var dangerous, macro bool
	for _, a := range b.Attachments {
		name := strings.ToLower(strings.TrimRight(strings.TrimSpace(a.Filename), ". "))
		ext := path.Ext(name)
		if dangerousExt[ext] || a.ContentType == "application/x-msdownload" || a.ContentType == "application/x-ms-dos-executable" {
			dangerous = true
		}
		if macroExt[ext] {
			macro = true
		}
	}
	if dangerous {
		out = append(out, score{6, "attach=executable"})
	}
	if macro {
		out = append(out, score{2, "attach=macro"})
	}
	return out
}

// isNumericHost catches decimal/hex encoded IPv4 hosts like 3232235777.
func isNumericHost(h string) bool {
	if h == "" {
		return false
	}
	if _, err := strconv.ParseUint(h, 0, 32); err == nil {
		return true
	}
	return false
}

var htmlEntities = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&#x2F;", "/", "&#47;", "/")

func htmlUnescape(s string) string { return htmlEntities.Replace(s) }

// ---------------------------------------------------------------- verdict

// verdictCheck turns the accumulated score into Junk or a rejection, writes
// the X-Spam-* fields and counts the outcome.
type verdictCheck struct{ svc *service }

func (*verdictCheck) Name() string { return "verdict" }

func (c *verdictCheck) CheckData(_ context.Context, m *smtpin.Message) smtpin.Decision {
	set := c.svc.settings()
	if c.svc.trusted(m.Session) {
		c.svc.stats.inc(statAccepted)
		return smtpin.Continue()
	}
	sc := m.Spam.Score
	// Bayes may move mail to Junk but never alone get it rejected: users
	// train it, so a poisoned or mis-trained model must not bounce mail
	// at SMTP time. Its negative points still count.
	bayesPts, _ := m.Session.Get(bayesPointsKey{}).(float64)
	if set.RejectScore > 0 && sc-max(bayesPts, 0) >= set.RejectScore {
		return c.svc.reject(550, smtp.EnhancedCode{5, 7, 1}, "Message rejected as spam")
	}
	if sc >= set.JunkScore && !m.Spam.IsSpam {
		m.MarkSpam(0, "")
	}
	tests := append([]string(nil), m.Spam.Reasons...)
	sort.Strings(tests)
	flag := "No"
	if m.Spam.IsSpam {
		flag = "Yes"
		m.AddHeader("X-Spam-Flag", "YES")
		c.svc.stats.inc(statJunked)
	} else {
		c.svc.stats.inc(statAccepted)
	}
	m.AddHeader("X-Spam-Score", strconv.FormatFloat(sc, 'f', 1, 64))
	status := fmt.Sprintf("%s, score=%.1f required=%.1f", flag, sc, set.JunkScore)
	if len(tests) > 0 {
		status += "\n tests=" + strings.Join(tests, ",")
	}
	m.AddHeader("X-Spam-Status", status)
	return smtpin.Continue()
}

package dmarcreports

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// TLS-RPT limits (RFC 8460 reports are small; Google's are a few KB).
const (
	MaxTLSPolicies       = 100 // policies in one report; more is refused
	MaxTLSFailureDetails = 200 // failure-details kept per policy; the rest is dropped (the summary still counts them)
	MaxTLSPolicyStrings  = 50  // policy-string lines / mx-host entries kept per policy
)

// TLSReport is a parsed SMTP TLS report (RFC 8460 section 4). IP addresses
// in it (sending-mta-ip, receiving-ip) are never decoded: the struct has no
// fields for them, and Validate removes IP literals from every other string,
// so nothing derived from a TLSReport can carry an address to disk.
type TLSReport struct {
	OrganizationName string `json:"organization-name"`
	DateRange        struct {
		Start string `json:"start-datetime"`
		End   string `json:"end-datetime"`
	} `json:"date-range"`
	ContactInfo string      `json:"contact-info"`
	ReportID    string      `json:"report-id"`
	Policies    tlsPolicies `json:"policies"`

	// Filled by Validate.
	Begin, End time.Time `json:"-"`
	Domain     string    `json:"-"` // policy-domain of the first policy, lower case
}

// TLSPolicy is one entry of "policies": the policy that was applied and how
// the sessions under it went.
type TLSPolicy struct {
	Policy struct {
		Type    string     `json:"policy-type"` // sts | tlsa | no-policy-found
		Strings tlsStrings `json:"policy-string"`
		Domain  string     `json:"policy-domain"`
		MXHosts tlsStrings `json:"mx-host"`
	} `json:"policy"`
	Summary struct {
		Success flexCount `json:"total-successful-session-count"`
		Failure flexCount `json:"total-failure-session-count"`
	} `json:"summary"`
	Failures tlsFailures `json:"failure-details"`
}

// The lists of a report are limited while the JSON is decoded: a 20 MB
// document can hold millions of empty elements ("{},"), each of which would
// become a struct before Validate gets to count them.
type (
	tlsPolicies []TLSPolicy  // more than MaxTLSPolicies: the report is refused
	tlsFailures []TLSFailure // the first MaxTLSFailureDetails are kept
	tlsStrings  []string     // the first maxTLSRawStrings are decoded, Validate keeps MaxTLSPolicyStrings
)

// maxTLSRawStrings leaves Validate room to drop IP literals from mx-host
// before it keeps MaxTLSPolicyStrings.
const maxTLSRawStrings = 20 * MaxTLSPolicyStrings

func (l *tlsPolicies) UnmarshalJSON(b []byte) (err error) {
	*l, err = decodeList[TLSPolicy](b, MaxTLSPolicies, true)
	return err
}

func (l *tlsFailures) UnmarshalJSON(b []byte) (err error) {
	*l, err = decodeList[TLSFailure](b, MaxTLSFailureDetails, false)
	return err
}

func (l *tlsStrings) UnmarshalJSON(b []byte) (err error) {
	*l, err = decodeList[string](b, maxTLSRawStrings, false)
	return err
}

// decodeList decodes the first keep elements of the JSON array b (null
// gives nil). More elements are an error when strict and left unread
// otherwise; encoding/json has checked the syntax of all of b before.
func decodeList[T any](b []byte, keep int, strict bool) ([]T, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, errors.New("want a list")
	}
	var out []T
	for dec.More() {
		if len(out) >= keep {
			if strict {
				return nil, fmt.Errorf("more than %d list entries", keep)
			}
			break
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// TLSFailure is one failure-details entry without its IP addresses.
type TLSFailure struct {
	ResultType     string    `json:"result-type"`
	MXHostname     string    `json:"receiving-mx-hostname"`
	MXHelo         string    `json:"receiving-mx-helo"`
	Sessions       flexCount `json:"failed-session-count"`
	AdditionalInfo string    `json:"additional-information"`
	ReasonCode     string    `json:"failure-reason-code"`
}

// flexCount is a session count; some reporters send numbers as strings.
type flexCount int64

func (c *flexCount) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*c = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		if f, ferr := strconv.ParseFloat(s, 64); ferr == nil && f == float64(int64(f)) {
			n, err = int64(f), nil
		}
	}
	if err != nil || n < 0 || n > 1<<40 {
		return fmt.Errorf("invalid session count %q", s)
	}
	*c = flexCount(n)
	return nil
}

// Totals returns the successful and failed sessions of the whole report.
func (r *TLSReport) Totals() (success, failure int64) {
	for i := range r.Policies {
		success += int64(r.Policies[i].Summary.Success)
		failure += int64(r.Policies[i].Summary.Failure)
	}
	return
}

// PolicyTypes returns the distinct policy types in report order.
func (r *TLSReport) PolicyTypes() []string {
	var out []string
	seen := map[string]bool{}
	for i := range r.Policies {
		if t := r.Policies[i].Policy.Type; !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// redactIPs replaces every IPv4/IPv6 literal in free text by "[ip]", so
// reporter-supplied strings never put an address on disk.
func redactIPs(s string) string {
	isIPChar := func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '.' || c == ':'
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if !isIPChar(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && isIPChar(s[j]) {
			j++
		}
		b.WriteString(redactToken(s[i:j]))
		i = j
	}
	return b.String()
}

// redactToken handles one run of [0-9a-fA-F.:]: a whole address, or IPv4
// addresses inside it ("192.0.2.1:25").
func redactToken(tok string) string {
	core := strings.TrimRight(strings.TrimLeft(tok, ".:"), ".:")
	if !strings.ContainsAny(core, ".:") {
		return tok
	}
	if _, err := netip.ParseAddr(core); err == nil {
		start := strings.Index(tok, core)
		return tok[:start] + "[ip]" + tok[start+len(core):]
	}
	parts := strings.Split(tok, ":")
	for k, p := range parts {
		c := strings.Trim(p, ".")
		if a, err := netip.ParseAddr(c); err == nil && a.Is4() {
			parts[k] = strings.Replace(p, c, "[ip]", 1)
		}
	}
	return strings.Join(parts, ":")
}

// cleanText is clean plus IP redaction.
func cleanText(s string, max int) string { return clean(redactIPs(clean(s, max)), max) }

// cleanHost normalizes a host name; IP literals ("1.2.3.4", "[1.2.3.4]")
// become "".
func cleanHost(s string) string {
	s = strings.TrimSuffix(strings.ToLower(clean(s, 253)), ".")
	lit := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	lit = strings.TrimPrefix(lit, "ipv6:")
	if _, err := netip.ParseAddr(lit); err == nil {
		return ""
	}
	return redactIPs(s)
}

func validDomain(d string) bool {
	return d != "" && !strings.ContainsAny(d, " /\\@<>\"'[]")
}

// Validate normalizes the parsed values and refuses reports that lack what
// the store needs (organization, report id, date range, a policy domain).
func (r *TLSReport) Validate() error {
	r.OrganizationName = clean(r.OrganizationName, 200)
	r.ReportID = clean(r.ReportID, 200)
	r.ContactInfo = cleanText(r.ContactInfo, 300)
	if r.OrganizationName == "" || r.ReportID == "" {
		return errors.New("TLS report without organization-name or report-id")
	}
	begin, err1 := time.Parse(time.RFC3339, strings.TrimSpace(r.DateRange.Start))
	end, err2 := time.Parse(time.RFC3339, strings.TrimSpace(r.DateRange.End))
	if err1 != nil || err2 != nil || end.Before(begin) || begin.Year() < 2000 || end.Year() > 9999 {
		return errors.New("invalid date-range")
	}
	r.Begin, r.End = begin.UTC(), end.UTC()
	if len(r.Policies) == 0 {
		return errors.New("TLS report without policies")
	}
	if len(r.Policies) > MaxTLSPolicies {
		return fmt.Errorf("too many policies (%d)", len(r.Policies))
	}
	for i := range r.Policies {
		p := &r.Policies[i]
		p.Policy.Type = lowerWord(p.Policy.Type)
		if p.Policy.Type == "" {
			p.Policy.Type = "no-policy-found"
		}
		p.Policy.Domain = strings.TrimSuffix(strings.ToLower(clean(p.Policy.Domain, 253)), ".")
		if !validDomain(p.Policy.Domain) {
			return fmt.Errorf("policy %d: invalid policy-domain", i+1)
		}
		if len(p.Policy.Strings) > MaxTLSPolicyStrings {
			p.Policy.Strings = p.Policy.Strings[:MaxTLSPolicyStrings]
		}
		for j := range p.Policy.Strings {
			p.Policy.Strings[j] = cleanText(p.Policy.Strings[j], 300)
		}
		hosts := p.Policy.MXHosts[:0]
		for _, h := range p.Policy.MXHosts {
			if h = cleanHost(h); h != "" && len(hosts) < MaxTLSPolicyStrings {
				hosts = append(hosts, h)
			}
		}
		p.Policy.MXHosts = hosts
		if len(p.Failures) > MaxTLSFailureDetails {
			p.Failures = p.Failures[:MaxTLSFailureDetails]
		}
		for j := range p.Failures {
			f := &p.Failures[j]
			f.ResultType = strings.ToLower(clean(f.ResultType, 64))
			if f.ResultType == "" {
				f.ResultType = "unknown"
			}
			f.MXHostname, f.MXHelo = cleanHost(f.MXHostname), cleanHost(f.MXHelo)
			f.AdditionalInfo, f.ReasonCode = cleanText(f.AdditionalInfo, 500), cleanText(f.ReasonCode, 200)
		}
	}
	r.Domain = r.Policies[0].Policy.Domain
	return nil
}

// ParseTLSRPT parses one TLS-RPT JSON document (already decompressed).
func ParseTLSRPT(data []byte) (*TLSReport, error) {
	if len(data) > MaxXMLSize {
		return nil, errors.New("TLS report too large")
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !isJSON(data) {
		return nil, errors.New("not a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var r TLSReport
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

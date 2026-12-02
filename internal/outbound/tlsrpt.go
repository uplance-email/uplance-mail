package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// TLS results of remote delivery, collected the way an RFC 8460 (TLS-RPT)
// report counts them: per UTC day, recipient domain, policy (MTA-STS or
// none), receiving MX host and result type, the number of sessions. Every
// SMTP session that got as far as EHLO counts once: "success" when TLS was
// established (and, for a domain with an MTA-STS policy, the certificate
// was valid for the MX name and the MX matched the policy), else the result
// type of what went wrong. Policy-level failures (the MTA-STS policy could
// not be fetched, had an invalid certificate or syntax) count once per
// fetch attempt with no MX host.
//
// The table holds no IP addresses (privacy rule: nothing that identifies a
// connection's endpoints by address is stored), so these rows alone cannot
// produce the sending-mta-ip / receiving-ip fields of a full TLS-RPT
// report. Sending reports to other domains is not implemented; admins see
// the numbers at GET /api/admin/outbound/tls.

// RFC 8460 section 4.3 result types (plus "success").
const (
	resultSuccess          = "success"
	resultNoSTARTTLS       = "starttls-not-supported"
	resultHostMismatch     = "certificate-host-mismatch"
	resultCertExpired      = "certificate-expired"
	resultCertNotTrusted   = "certificate-not-trusted"
	resultValidation       = "validation-failure"
	resultSTSFetch         = "sts-policy-fetch-error"
	resultSTSInvalid       = "sts-policy-invalid"
	resultSTSWebPKI        = "sts-webpki-invalid"
	policyTypeSTS          = "sts"
	policyTypeNoPolicy     = "no-policy-found"
	tlsResultsKeepDays     = 60
	maxTLSSessionsPerWrite = 64
)

// tlsFailure maps a certificate verification error (nil = the handshake
// failed for another reason) to a result type.
func tlsFailure(err error) string {
	var host x509.HostnameError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case err == nil:
		return resultValidation
	case errors.As(err, &host):
		return resultHostMismatch
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return resultCertExpired
	case errors.As(err, &unknown):
		return resultCertNotTrusted
	}
	return resultValidation
}

// fetchFailure maps an MTA-STS policy download or parse error to a result type.
func fetchFailure(err error, parse bool) string {
	var cv *tls.CertificateVerificationError
	var host x509.HostnameError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case parse:
		return resultSTSInvalid
	case errors.As(err, &cv), errors.As(err, &host), errors.As(err, &unknown), errors.As(err, &invalid):
		return resultSTSWebPKI
	}
	return resultSTSFetch
}

// tlsSession is one counted session.
type tlsSession struct {
	policyType, policyID, mode, policy string
	mx, result                         string
}

// tlsLog collects the sessions of one delivery attempt.
type tlsLog struct {
	domain   string
	sessions []tlsSession
}

func (l *tlsLog) add(p *stsPolicy, mx, result string) {
	if len(l.sessions) >= maxTLSSessionsPerWrite {
		return
	}
	s := tlsSession{policyType: policyTypeNoPolicy, mx: strings.ToLower(strings.TrimSuffix(mx, ".")), result: result}
	if p != nil {
		s.policyType, s.policyID, s.mode = policyTypeSTS, p.ID, p.Mode
		s.policy = p.text()
	} else if strings.HasPrefix(result, "sts-") {
		s.policyType = policyTypeSTS // a policy was announced but could not be used
	}
	l.sessions = append(l.sessions, s)
}

// text renders the policy as RFC 8460 policy-string lines.
func (p *stsPolicy) text() string {
	var b strings.Builder
	b.WriteString("version: STSv1\nmode: " + p.Mode)
	for _, m := range p.MX {
		b.WriteString("\nmx: " + m)
	}
	b.WriteString("\nmax_age: ")
	b.WriteString(strconv.FormatInt(int64(p.MaxAge/time.Second), 10))
	return b.String()
}

// saveTLS adds the sessions of one attempt to outbound_tls_results. It runs
// after the attempt, also when the attempt's context is already cancelled.
func (q *Queue) saveTLS(ctx context.Context, l *tlsLog) {
	if len(l.sessions) == 0 {
		return
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	day := q.now().UTC().Format("2006-01-02")
	err := q.st.Write(wctx, func(tx *store.Tx) error {
		for _, s := range l.sessions {
			if _, err := tx.ExecContext(wctx, `INSERT INTO outbound_tls_results (day, domain, policy_type, policy_id, mode, policy, mx_host, result_type, sessions)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
				ON CONFLICT (day, domain, policy_type, policy_id, mx_host, result_type)
				DO UPDATE SET sessions = sessions + 1, mode = excluded.mode, policy = excluded.policy`,
				day, l.domain, s.policyType, s.policyID, s.mode, s.policy, s.mx, s.result); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && wctx.Err() == nil {
		q.log.Warn("recording TLS results failed", "domain", l.domain, "err", err)
	}
}

// ---------------------------------------------------------------- admin API

// TLSResultDTO is one row of GET /api/admin/outbound/tls.
type TLSResultDTO struct {
	Day        string `json:"day"`
	Domain     string `json:"domain"`
	PolicyType string `json:"policyType"` // sts | no-policy-found
	PolicyID   string `json:"policyId"`
	Mode       string `json:"mode"` // enforce | testing ("" without policy)
	MXHost     string `json:"mxHost"`
	ResultType string `json:"resultType"` // success or an RFC 8460 failure type
	Sessions   int64  `json:"sessions"`
}

// TLSSummaryDTO is GET /api/admin/outbound/tls?days=7&domain=.
type TLSSummaryDTO struct {
	Days     int            `json:"days"`
	Success  int64          `json:"success"`
	Failure  int64          `json:"failure"`
	Policies int64          `json:"stsDomains"` // recipient domains with an MTA-STS policy
	Rows     []TLSResultDTO `json:"rows"`       // failures first, then by sessions
}

func (q *Queue) handleTLSResults(w http.ResponseWriter, r *http.Request) error {
	days := 7
	switch r.URL.Query().Get("days") {
	case "1":
		days = 1
	case "30":
		days = 30
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	since := q.now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	where, args := `day >= ?`, []any{since}
	if domain != "" {
		where += ` AND domain = ?`
		args = append(args, domain)
	}
	rows, err := q.st.Reader().QueryContext(r.Context(), `SELECT day, domain, policy_type, policy_id, mode, mx_host, result_type, sessions
		FROM outbound_tls_results WHERE `+where+` ORDER BY (result_type = 'success'), sessions DESC, day DESC LIMIT 500`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := TLSSummaryDTO{Days: days, Rows: []TLSResultDTO{}}
	sts := map[string]bool{}
	for rows.Next() {
		var x TLSResultDTO
		if err := rows.Scan(&x.Day, &x.Domain, &x.PolicyType, &x.PolicyID, &x.Mode, &x.MXHost, &x.ResultType, &x.Sessions); err != nil {
			return err
		}
		out.Rows = append(out.Rows, x)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	err = q.st.Reader().QueryRowContext(r.Context(), `SELECT
		coalesce(sum(CASE WHEN result_type = 'success' THEN sessions END), 0),
		coalesce(sum(CASE WHEN result_type <> 'success' THEN sessions END), 0)
		FROM outbound_tls_results WHERE `+where, args...).Scan(&out.Success, &out.Failure)
	if err != nil {
		return err
	}
	for _, x := range out.Rows {
		if x.PolicyType == policyTypeSTS {
			sts[x.Domain] = true
		}
	}
	out.Policies = int64(len(sts))
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

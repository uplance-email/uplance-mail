package dmarcreports

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"uplancemail/internal/store"
)

// recordChunk is how many records one transaction writes: a large report
// is stored in several, so the single store writer is never held for long.
const recordChunk = 5000

// insertReport stores one report and its records, the report row with the
// first records in one transaction and the rest in further ones. It
// returns false (and stores nothing) when the report (org + report id,
// scoped by the authenticated sender) is already known. A known report
// with fewer records than it was stored with is one whose writing broke
// off: it is deleted and written again.
func (s *service) insertReport(ctx context.Context, f *Feedback, mailbox, subject, sender string) (bool, error) {
	var id int64
	first := min(len(f.Records), recordChunk)
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		id, err = insertReportRow(ctx, tx, f, mailbox, subject, sender)
		if err != nil || id == 0 {
			return err
		}
		return insertRecords(ctx, tx, id, f.Records[:first])
	})
	if err != nil || id == 0 {
		return false, err
	}
	for done := first; done < len(f.Records); done += recordChunk {
		chunk := f.Records[done:min(done+recordChunk, len(f.Records))]
		if err := s.st.Write(ctx, func(tx *store.Tx) error { return insertRecords(ctx, tx, id, chunk) }); err != nil {
			return false, err
		}
	}
	return true, nil
}

// insertReportRow stores the report row and returns its id, or 0 when the
// report is already known (and complete).
func insertReportRow(ctx context.Context, tx *store.Tx, f *Feedback, mailbox, subject, sender string) (int64, error) {
	total, pass := f.Totals()
	m, p := &f.Metadata, &f.Policy
	reportID := scopedReportID(sender, m.ReportID)
	var old, want, have int64
	err := tx.QueryRowContext(ctx, `SELECT id, record_count, (SELECT count(*) FROM dmarcreports_records WHERE report_id = rep.id)
		FROM dmarcreports_reports rep WHERE org_name = ? AND report_id = ?`, m.OrgName, reportID).Scan(&old, &want, &have)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return 0, err
	case have >= want:
		return 0, nil
	default:
		if _, err := tx.ExecContext(ctx, `DELETE FROM dmarcreports_reports WHERE id = ?`, old); err != nil {
			return 0, err
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO dmarcreports_reports (org_name, org_email, extra_contact, report_id, domain,
		date_begin, date_end, adkim, aspf, p, sp, pct, fo, errors, total_count, pass_count, record_count, mailbox, subject, received_at, sender)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_name, report_id) DO NOTHING`,
		m.OrgName, m.Email, m.ExtraContactInfo, reportID, p.Domain, f.Begin.UnixMilli(), f.End.UnixMilli(),
		p.ADKIM, p.ASPF, p.P, p.SP, f.Pct, p.Fo, strings.Join(m.Errors, "\n"), total, pass, len(f.Records),
		mailbox, subject, tx.Now(), sender)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, nil
	}
	return res.LastInsertId()
}

func insertRecords(ctx context.Context, tx *store.Tx, id int64, records []Record) error {
	if len(records) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO dmarcreports_records (report_id, source_ip, count, disposition,
		dkim_aligned, spf_aligned, header_from, envelope_from, envelope_to, dkim, spf, reasons)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for i := range records {
		r := &records[i]
		_, err := stmt.ExecContext(ctx, id, r.IP.String(), r.N, r.Row.Policy.Disposition, r.Row.Policy.DKIM, r.Row.Policy.SPF,
			r.Identifiers.HeaderFrom, r.Identifiers.EnvelopeFrom, r.Identifiers.EnvelopeTo,
			jsonList(r.Auth.DKIM), jsonList(r.Auth.SPF), jsonList(r.Row.Policy.Reasons))
		if err != nil {
			return err
		}
	}
	return nil
}

func jsonList[T any](xs []T) string {
	if len(xs) == 0 {
		return "[]"
	}
	b, err := json.Marshal(xs)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func parseList[T any](s string) []T {
	out := []T{}
	_ = json.Unmarshal([]byte(s), &out)
	if out == nil {
		out = []T{}
	}
	return out
}

// domainFilter is a WHERE fragment on dmarcreports_reports (alias rep)
// selecting one domain and its subdomains.
func domainFilter(domain string) (string, []any) {
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(domain)
	return `(rep.domain = ? OR rep.domain LIKE ? ESCAPE '\')`, []any{domain, "%." + esc}
}

// pendingRDNS returns up to limit source IPs without a (fresh) cache entry.
func pendingRDNS(ctx context.Context, db *sql.DB, staleBefore int64, limit int) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT r.source_ip FROM dmarcreports_records r
		LEFT JOIN dmarcreports_rdns n ON n.ip = r.source_ip
		WHERE n.ip IS NULL OR n.looked_up < ? LIMIT ?`, staleBefore, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

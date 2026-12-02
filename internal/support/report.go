package support

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // Europe/Berlin for the times in the mails, on every platform
	"unicode/utf8"

	"uplancemail/internal/auth"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Notices of illegal content (Reg. (EU) 2022/2065, DSA Art. 16): the public
// form on /melden (/report) files a ticket with CategoryIllegal and
// PriorityHigh, the notifier gets a receipt at once (Art. 16(4)), and the
// team sends the decision from the ticket (Art. 16(5), decideReport). The
// ticket is an ordinary one otherwise: readable for the team, no IP address,
// replies thread as usual. A CSAM notice may be anonymous (Art. 16(2)(c));
// such a ticket has no requester and nothing is mailed.

// ReportCategories are the kinds of illegal content the form offers. csam
// means the offences of Art. 3-7 of Directive 2011/93/EU.
var ReportCategories = []string{"csam", "terrorism", "hate_violence", "fraud_phishing", "malware_spam",
	"ip_infringement", "privacy_personal", "other"}

// Decisions on a notice (decideReport).
var ReportDecisions = []string{"action_taken", "no_action", "not_illegal", "insufficient"}

// Limits of the form.
const (
	MaxReportExplanation = 5000 // runes
	maxReportField       = 500  // runes of one location field, the name
	maxReportOther       = 2000 // runes of "other" and "url"
	maxReportEmail       = 254
	MaxDecisionText      = 10000
)

// In-memory limits of the public form (never stored): per client, and in
// all so that rotating addresses cannot bury the desk.
var (
	limitReport       = auth.Limit{Max: 5, Window: time.Hour}
	limitReportGlobal = auth.Limit{Max: 200, Window: time.Hour}
)

type reportReq struct {
	Category         string `json:"category"`
	Explanation      string `json:"explanation"`
	SenderAddress    string `json:"senderAddress"`
	RecipientAddress string `json:"recipientAddress"`
	DateTime         string `json:"dateTime"`
	MessageID        string `json:"messageId"`
	Alias            string `json:"alias"`
	URL              string `json:"url"`
	Other            string `json:"other"`
	Name             string `json:"name"`
	Email            string `json:"email"`
	GoodFaith        bool   `json:"goodFaith"`
	Lang             string `json:"lang"`
}

// postReport is POST /api/support/report (public).
func (s *service) postReport(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req reportReq
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	fields := map[string]string{}
	one := func(name string, v *string, max int) {
		*v = oneLine(*v)
		if utf8.RuneCountInString(*v) > max {
			fields[name] = "too_long"
		}
	}
	if !slices.Contains(ReportCategories, req.Category) {
		fields["category"] = "invalid"
	}
	req.Explanation = strings.TrimSpace(strings.ReplaceAll(req.Explanation, "\r\n", "\n"))
	if req.Explanation == "" {
		fields["explanation"] = "required"
	} else if utf8.RuneCountInString(req.Explanation) > MaxReportExplanation {
		fields["explanation"] = "too_long"
	}
	one("senderAddress", &req.SenderAddress, maxReportField)
	one("recipientAddress", &req.RecipientAddress, maxReportField)
	one("dateTime", &req.DateTime, 100)
	one("messageId", &req.MessageID, maxReportField)
	one("alias", &req.Alias, maxReportField)
	one("url", &req.URL, maxReportOther)
	req.Other = strings.TrimSpace(strings.ReplaceAll(req.Other, "\r\n", "\n"))
	if utf8.RuneCountInString(req.Other) > maxReportOther {
		fields["other"] = "too_long"
	}
	// Art. 16(2)(b): where exactly the content is. One clue is enough to
	// start; the team asks back when it does not find it.
	if req.SenderAddress == "" && req.RecipientAddress == "" && req.DateTime == "" && req.MessageID == "" &&
		req.Alias == "" && req.URL == "" && req.Other == "" {
		fields["location"] = "required"
	}
	one("name", &req.Name, maxReportField)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	// Art. 16(2)(c): name and address, except for CSAM, which may be reported anonymously.
	if req.Category != "csam" {
		if req.Name == "" {
			fields["name"] = "required"
		}
		if req.Email == "" {
			fields["email"] = "required"
		}
	}
	if req.Email != "" {
		if !reportAddress(req.Email) {
			fields["email"] = "invalid"
		} else if _, _, ours := s.isSupportAddress(ctx, req.Email); ours {
			fields["email"] = "invalid" // the receipt would loop
		}
	}
	if !req.GoodFaith { // Art. 16(2)(d)
		fields["goodFaith"] = "required"
	}
	switch req.Lang {
	case "":
		req.Lang = "de"
	case "de", "en":
	default:
		fields["lang"] = "invalid"
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	from := s.publicAddress(ctx)
	if from == "" {
		return errNoAddress
	}
	undo, ok := s.a.Auth.Take("support:report:"+auth.ClientKey(s.a.API.ClientIP(r)), limitReport)
	if !ok {
		return &auth.RateLimitedError{RetryAfter: limitReport.Window}
	}
	undoAll, ok := s.a.Auth.Take("support:report_global", limitReportGlobal)
	if !ok {
		undo()
		return &auth.RateLimitedError{RetryAfter: limitReportGlobal.Window}
	}
	at := s.now()
	subject := reportSubject(req.Lang, req.Category)
	var id int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		now := tx.Now()
		var err error
		id, err = insertTicket(ctx, tx, ticketRow{subject: subject, status: StatusOpen, category: CategoryIllegal,
			requesterEmail: req.Email, requesterName: req.Name, supportAddress: from, source: "app", now: now,
			priority: PriorityHigh, lang: req.Lang})
		if err != nil {
			return err
		}
		// Not verified: the address was typed into a public form, nobody
		// proved it is theirs (the team sees "sender not verified").
		_, err = insertMessage(ctx, tx, id, KindCustomer, 0, req.Email, req.Name, reportBody(&req, at), "", "", false, now)
		return err
	})
	if err != nil {
		undo()
		undoAll()
		return err
	}
	s.notify.send(notice{kind: noticeNew, ticket: id, subject: subject, category: CategoryIllegal})
	receipt := false
	if req.Email != "" {
		// The notice is filed whatever happens to the receipt; a failure is
		// logged (without the address) and the team sees no staff entry.
		if err := s.sendReceipt(ctx, id, req.Lang, req.Name, req.Category, at); err != nil {
			s.log.Warn("support: cannot queue the receipt of a notice", "ticket", id, "err", err)
		} else {
			receipt = true
		}
	}
	httpapi.JSON(w, http.StatusCreated, map[string]any{"id": id, "receipt": receipt})
	return nil
}

// reportAddress is a plain ASCII address the receipt can go to.
func reportAddress(a string) bool {
	if len(a) > maxReportEmail || strings.ContainsAny(a, " \t<>\"(),;:[]\\") || store.UTF8LocalPart(a) {
		return false
	}
	_, _, err := store.SplitAddress(a)
	return err == nil && strings.Count(a, "@") == 1
}

// sendReceipt mails the confirmation of Art. 16(4), threaded into the
// ticket (so the notifier can answer it) and kept as a staff entry by the
// desk. The ticket stays open and unread for the team.
func (s *service) sendReceipt(ctx context.Context, id int64, lang, name, category string, at time.Time) error {
	t, err := s.ticket(ctx, id)
	if err != nil {
		return err
	}
	text := receiptText(lang, name, category, id, at, s.fromName(ctx))
	return s.mailTicket(ctx, t, 0, text, func(tx *store.Tx, now int64) error {
		_, err := tx.ExecContext(ctx, `UPDATE support_tickets SET updated_at = ? WHERE id = ?`, now, id)
		return err
	})
}

type decisionReq struct {
	Decision  string `json:"decision"`
	Text      string `json:"text"`
	Automated bool   `json:"automated"`
	Status    string `json:"status"` // "" = solved
}

// decideReport is POST /api/admin/support/tickets/{id}/decision: the
// decision notice of Art. 16(5) to the notifier, as a team reply.
func (s *service) decideReport(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	t, err := s.ticket(ctx, id)
	if err != nil {
		return err
	}
	var req decisionReq
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	fields := map[string]string{}
	if !slices.Contains(ReportDecisions, req.Decision) {
		fields["decision"] = "invalid"
	}
	text := strings.TrimSpace(strings.ReplaceAll(req.Text, "\r\n", "\n"))
	if text == "" {
		fields["text"] = "required"
	} else if utf8.RuneCountInString(text) > MaxDecisionText {
		fields["text"] = "too_long"
	}
	switch req.Status {
	case "":
		req.Status = StatusSolved
	case StatusOpen, StatusWaiting, StatusSolved:
	default:
		fields["status"] = "invalid"
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	if t.Category != CategoryIllegal {
		return httpapi.Conflict("not_a_report", "This ticket is not a notice of illegal content")
	}
	if t.RequesterEmail == "" {
		return errNoRequester
	}
	body := decisionText(t.lang, t.RequesterName, reportCategoryOf(t.Subject), id, t.CreatedAt, req.Decision, text, req.Automated, s.fromName(ctx))
	err = s.mailTicket(ctx, t, me.ID, body, func(tx *store.Tx, now int64) error {
		if _, err := tx.ExecContext(ctx, `UPDATE support_tickets SET status = ?, user_unread = 1, staff_unread = 0, updated_at = ? WHERE id = ?`,
			req.Status, now, id); err != nil {
			return err
		}
		if t.UserID > 0 {
			tx.Emit(events.Event{Type: EventTicket, UserID: t.UserID, Data: map[string]any{"ticketId": id}})
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: me.ID, Actor: "web", Action: "support.report_decision",
			Target: fmt.Sprintf("ticket %d", id), Detail: map[string]any{"decision": req.Decision, "automated": req.Automated}})
	})
	if err != nil {
		return err
	}
	return s.writeTicket(w, r, id)
}

// ---------------------------------------------------------------- texts

var reportCategoryNames = map[string][2]string{ // de, en
	"csam":             {"Darstellungen sexuellen Missbrauchs von Kindern", "Child sexual abuse material"},
	"terrorism":        {"Terroristische Inhalte", "Terrorist content"},
	"hate_violence":    {"Hassrede, Aufrufe zu Gewalt oder Drohungen", "Hate speech, incitement to violence or threats"},
	"fraud_phishing":   {"Betrug oder Phishing", "Fraud or phishing"},
	"malware_spam":     {"Schadsoftware oder Spam", "Malware or spam"},
	"ip_infringement":  {"Verletzung geistigen Eigentums", "Intellectual property infringement"},
	"privacy_personal": {"Verletzung der Privatsphäre oder personenbezogener Daten", "Privacy or personal data violation"},
	"other":            {"Sonstige rechtswidrige Inhalte", "Other illegal content"},
}

func categoryName(lang, c string) string {
	n, ok := reportCategoryNames[c]
	if !ok {
		return c
	}
	if lang == "en" {
		return n[1]
	}
	return n[0]
}

const (
	reportSubjectDe = "Meldung rechtswidriger Inhalte: "
	reportSubjectEn = "Notice of illegal content: "
)

func reportSubject(lang, category string) string {
	if lang == "en" {
		return reportSubjectEn + categoryName(lang, category)
	}
	return reportSubjectDe + categoryName(lang, category)
}

// reportCategoryOf finds the report category back from the subject the form
// wrote (a user's own illegal_content ticket has none: "").
func reportCategoryOf(subject string) string {
	for c, n := range reportCategoryNames {
		if subject == reportSubjectDe+n[0] || subject == reportSubjectEn+n[1] {
			return c
		}
	}
	return ""
}

var berlin = func() *time.Location {
	if l, err := time.LoadLocation("Europe/Berlin"); err == nil {
		return l
	}
	return time.UTC
}()

func mailTime(lang string, t time.Time) string {
	t = t.In(berlin)
	if lang == "en" {
		return t.Format("2 January 2006, 15:04 MST")
	}
	return t.Format("02.01.2006, 15:04 MST")
}

// reportBody is the notice as the team reads it (German, like the desk).
func reportBody(r *reportReq, at time.Time) string {
	var b strings.Builder
	line := func(label, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s: %s\n", label, v)
		}
	}
	b.WriteString("Meldung nach Art. 16 DSA (Formular /melden)\n\n")
	line("Kategorie", categoryName("de", r.Category)+" ("+r.Category+")")
	line("Eingegangen", mailTime("de", at))
	if r.Name == "" && r.Email == "" {
		b.WriteString("Meldende Person: anonym\n")
	} else {
		line("Name", r.Name)
		line("E-Mail", r.Email)
	}
	b.WriteString("Erklärung in gutem Glauben (Art. 16 Abs. 2 lit. d): ja\n")
	line("Sprache", r.Lang)
	b.WriteString("\nFundstelle\n")
	line("Absender", r.SenderAddress)
	line("Empfänger", r.RecipientAddress)
	line("Datum/Uhrzeit", r.DateTime)
	line("Message-ID", r.MessageID)
	line("Alias", r.Alias)
	line("URL", r.URL)
	line("Sonstiges", r.Other)
	b.WriteString("\nBegründung\n")
	b.WriteString(r.Explanation)
	return b.String()
}

// greeting never quotes the typed name: anyone can send the form with
// someone else's address, and the receipt (from our support address) must
// not carry their text to that person.
func greeting(lang, _ string) string {
	if lang == "en" {
		return "Hello,"
	}
	return "Guten Tag,"
}

// receiptText is the confirmation of Art. 16(4).
func receiptText(lang, name, category string, id int64, at time.Time, sign string) string {
	if lang == "en" {
		return fmt.Sprintf(`%s

we have received your notice of %s about the following content: %s.

Your reference number is #%d. Please quote it if you contact us about this notice; you can also simply reply to this email.

We will review your notice diligently, objectively and without undue delay, and inform you of our decision. Notices are always decided by a person: we do not use automated decision-making for them.

Kind regards
%s`, greeting(lang, name), mailTime(lang, at), categoryName(lang, category), id, sign)
	}
	return fmt.Sprintf(`%s

wir haben Ihre Meldung vom %s zu folgendem Inhalt erhalten: %s.

Ihre Referenznummer lautet #%d. Bitte geben Sie sie an, wenn Sie uns zu dieser Meldung schreiben; Sie können auch einfach auf diese E-Mail antworten.

Wir prüfen Ihre Meldung sorgfältig, objektiv und ohne unangemessene Verzögerung und teilen Ihnen unsere Entscheidung mit. Über Meldungen entscheidet bei uns immer ein Mensch: Eine automatisierte Entscheidungsfindung setzen wir dafür nicht ein.

Mit freundlichen Grüßen
%s`, greeting(lang, name), mailTime(lang, at), categoryName(lang, category), id, sign)
}

var decisionNames = map[string][2]string{ // de, en
	"action_taken": {"Wir haben Maßnahmen gegen den gemeldeten Inhalt ergriffen.", "We have taken action against the reported content."},
	"no_action":    {"Wir ergreifen keine Maßnahmen gegen den gemeldeten Inhalt.", "We are not taking action against the reported content."},
	"not_illegal": {"Wir halten den gemeldeten Inhalt nach unserer Prüfung nicht für rechtswidrig und ergreifen keine Maßnahmen.",
		"Having reviewed the reported content, we do not consider it illegal and are not taking action."},
	"insufficient": {"Ihre Meldung enthält nicht genug Angaben, damit wir den Inhalt finden oder beurteilen können. Sie können die fehlenden Angaben ergänzen, indem Sie auf diese E-Mail antworten.",
		"Your notice does not contain enough information for us to locate or assess the content. You can add the missing details by replying to this email."},
}

// decisionText is the decision notice of Art. 16(5): the decision, the
// reasons, whether automated means were used, and the ways to contest it.
func decisionText(lang, name, category string, id int64, at time.Time, decision, reasons string, automated bool, sign string) string {
	if lang == "en" {
		about := ""
		if category != "" {
			about = " (" + categoryName(lang, category) + ")"
		}
		auto := "No automated means were used in processing your notice or in our decision; it was reviewed by a member of our team."
		if automated {
			auto = "Automated means were used in processing your notice. The decision itself was taken by a member of our team."
		}
		return fmt.Sprintf(`%s

we have reviewed your notice #%d of %s%s.

Decision: %s

Reasons:
%s

%s

If you disagree with this decision, you can tell us by replying to this email, and we will review it again. We do not offer out-of-court dispute settlement. Your right to take the matter to court is not affected.

Kind regards
%s`, greeting(lang, name), id, mailTime(lang, at), about, decisionNames[decision][1], reasons, auto, sign)
	}
	about := ""
	if category != "" {
		about = " (" + categoryName(lang, category) + ")"
	}
	auto := "Bei der Bearbeitung Ihrer Meldung und bei unserer Entscheidung wurden keine automatisierten Mittel eingesetzt; ein Mitglied unseres Teams hat die Meldung geprüft."
	if automated {
		auto = "Bei der Bearbeitung Ihrer Meldung wurden automatisierte Mittel eingesetzt. Die Entscheidung selbst hat ein Mitglied unseres Teams getroffen."
	}
	return fmt.Sprintf(`%s

wir haben Ihre Meldung #%d vom %s%s geprüft.

Entscheidung: %s

Begründung:
%s

%s

Wenn Sie mit dieser Entscheidung nicht einverstanden sind, können Sie uns das mitteilen, indem Sie auf diese E-Mail antworten; wir prüfen die Entscheidung dann erneut. Eine außergerichtliche Streitbeilegung bieten wir nicht an. Der Rechtsweg zu den Gerichten bleibt Ihnen unbenommen.

Mit freundlichen Grüßen
%s`, greeting(lang, name), id, mailTime(lang, at), about, decisionNames[decision][0], reasons, auto, sign)
}

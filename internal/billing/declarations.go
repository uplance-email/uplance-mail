package billing

// The public forms of the mail host, usable without signing in:
//
//	POST /api/billing/withdrawal    the withdrawal function (§ 356a BGB, "Vertrag widerrufen")
//	POST /api/billing/cancellation  the cancellation button (§ 312k BGB, "Verträge hier kündigen")
//
// Both answer the same way whether or not the named account or a contract
// exists (no enumeration): a reference, the time of receipt and the full
// declaration (to print or save). The declaration is kept as evidence
// (billing_declarations, 3 years). The confirmation of receipt goes to the
// account's own Uplance mailbox and, if given, to one more address
// (receipt and content only, nothing about the account).
//
// Who may act. Anyone can type an address, so only the signed-in account
// holder's declaration is processed at once (the answer tells the result).
// A declaration by anyone else is recorded with its time of receipt (which
// alone counts for every deadline) and the holder is asked in the mailbox
// to confirm or reject it under "Plan & Abrechnung" (PlanPage). A
// withdrawal (it ends the contract at once and refunds) waits for that
// confirmation, or for an admin who verified the holder another way ("Widerruf
// erfassen"); unconfirmed, it lapses after 30 days. A cancellation (it only
// ends the contract at the period end) goes through after 7 days unless the
// holder rejected it.
//
// States: pending (the holder's own, or no account: process now), arrived
// (someone else's: ask the holder), unconfirmed (waiting for the holder),
// confirmed (the holder or the 7 days said yes: process), done.
//
// Effects. Withdrawal: within the withdrawal period the subscription ends
// at once and is refunded minus the value of the time used
// (withdrawal.go); otherwise it is recorded and the admins are told.
// Cancellation: the subscription ends at the end of the current billing
// period (ordinary or extraordinary; an extraordinary one is also given to
// the admins with its reason).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v87"
	"golang.org/x/text/unicode/norm"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Limits of the public forms, in memory. The signed-in account holder's
// own declarations count only per account, never against anyone else's
// limit: nobody can lock the holder out of the forms. Everyone else counts
// per client (auth.ClientKey: an IPv6 /64, a Tor circuit with the shared
// onion bucket of 5 × 20) and together (above that onion share, so Tor
// alone cannot fill it). The extra confirmation e-mails to addresses the
// sender types (they leave the server) count per day for everyone and per
// address.
var (
	declarationLimit       = auth.Limit{Max: 5, Window: time.Hour}
	declarationHolderLimit = auth.Limit{Max: 10, Window: time.Hour}
	declarationGlobalLimit = auth.Limit{Max: 300, Window: time.Hour}
	extraMailsPerDay       = 200
	extraMailsPerAddress   = 1
	declarationsKept       = 3 * 365 * 24 * time.Hour
	// A cancellation by someone other than the signed-in holder goes through
	// after this unless the holder rejected it; a withdrawal lapses.
	cancellationConfirmAfter = 7 * 24 * time.Hour
	withdrawalConfirmLapse   = 30 * 24 * time.Hour
	// How long the signed-in holder's own declaration may take (it runs on
	// even if the browser goes away: a cancel without its refund must not happen).
	declarationTimeout = 2 * time.Minute
)

const (
	declWithdrawal   = "withdrawal"
	declCancellation = "cancellation"
)

// declFields are a declaration's form fields.
type declFields struct {
	Name     string `json:"name,omitempty"`
	Identity string `json:"identity"`
	Contract string `json:"contract"`
	Kind     string `json:"kind,omitempty"` // cancellation: ordinary | extraordinary
	Reason   string `json:"reason,omitempty"`
	When     string `json:"when,omitempty"` // cancellation: next_possible | YYYY-MM-DD
}

// DeclarationDTO is the answer of both forms.
type DeclarationDTO struct {
	Reference   string    `json:"reference"`
	ReceivedAt  time.Time `json:"receivedAt"`
	Declaration string    `json:"declaration"`
	// Only for the signed-in account holder, after processing:
	EndDate *time.Time `json:"endDate,omitempty"` // cancellation
	Refund  *PriceDTO  `json:"refund,omitempty"`  // withdrawal
}

func clean(v string, max int) (string, bool) {
	v = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(v, "\r", " "), "\x00", ""))
	return v, len([]rune(v)) <= max
}

// Free text that could carry someone's phishing into a receipt: a web link
// or a bare domain (mail programs turn "evil.example/verify" into a link)
// and a phone number. Checked on the NFKC form, so full-width or other
// look-alike characters do not slip through.
var (
	bareDomainRe = regexp.MustCompile(`(?i)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.[a-z]{2,}\b`)
	phoneRe      = regexp.MustCompile(`(?:\+|\b00)\d|\d(?:[\s/-]?\d){7,}`)
)

// hasLink reports a web link, a domain or a phone number in a free-text
// field. The receipts quote the fields (the law asks for the content), so
// they must not carry someone's phishing.
func hasLink(v string) bool {
	l := strings.ToLower(norm.NFKC.String(v))
	return strings.Contains(l, "://") || strings.Contains(l, "www.") || strings.Contains(l, "http") ||
		bareDomainRe.MatchString(l) || phoneRe.MatchString(l)
}

// noLinks is the field error for a link (the forms show their own sentence).
const noLinks = "no_links"

func validEmail(v string) bool {
	return v != "" && len(v) <= 254 && strings.Count(v, "@") == 1 && !strings.ContainsAny(v, " <>,;\"'\n\t") &&
		strings.Contains(v[strings.IndexByte(v, '@'):], ".")
}

// lookupAccount finds the account a form names: an account number or an
// address of this server.
func (s *service) lookupAccount(ctx context.Context, identity string) *store.User {
	if n, ok := accountnum.Normalize(identity); ok {
		if u, err := s.st.UserByAccountNumber(ctx, n); err == nil {
			return u
		}
	}
	if strings.Contains(identity, "@") {
		if u, err := s.st.UserByEmail(ctx, identity); err == nil {
			return u
		}
	}
	return nil
}

func (s *service) withdrawalForm(w http.ResponseWriter, r *http.Request) error {
	return s.declaration(w, r, declWithdrawal)
}

func (s *service) cancellationForm(w http.ResponseWriter, r *http.Request) error {
	return s.declaration(w, r, declCancellation)
}

func (s *service) declaration(w http.ResponseWriter, r *http.Request, kind string) error {
	ctx := r.Context()
	var in struct {
		declFields
		ConfirmTo string `json:"confirmTo"`
		Lang      string `json:"lang"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	f := in.declFields
	lang := langOf(in.Lang)
	fields := map[string]string{}
	var ok bool
	if f.Name, ok = clean(f.Name, 100); !ok {
		fields["name"] = "At most 100 characters."
	} else if hasLink(f.Name) {
		fields["name"] = noLinks
	}
	if f.Identity, ok = clean(f.Identity, 254); !ok || f.Identity == "" || !identityShape(f.Identity) {
		fields["identity"] = "Your account number or your Uplance address."
	}
	if f.Contract, ok = clean(f.Contract, 200); !ok {
		fields["contract"] = "At most 200 characters."
	} else if hasLink(f.Contract) {
		fields["contract"] = noLinks
	}
	if f.Contract == "" {
		f.Contract = map[string]string{"de": "Uplance-Mail-Abo", "en": "Uplance Mail subscription"}[lang]
	}
	if kind == declCancellation {
		switch f.Kind {
		case "", "ordinary":
			f.Kind, f.Reason = "ordinary", ""
		case "extraordinary":
			if f.Reason, ok = clean(f.Reason, 1000); !ok || f.Reason == "" {
				fields["reason"] = "Give the reason (at most 1000 characters)."
			} else if hasLink(f.Reason) {
				fields["reason"] = noLinks
			}
		default:
			fields["kind"] = `"ordinary" or "extraordinary".`
		}
		if f.When == "" {
			f.When = "next_possible"
		}
		if f.When != "next_possible" {
			if _, err := time.ParseInLocation("2006-01-02", f.When, berlin); err != nil {
				fields["when"] = `"next_possible" or a date (YYYY-MM-DD).`
			}
		}
	} else {
		f.Kind, f.Reason, f.When = "", "", ""
	}
	confirmTo := strings.ToLower(strings.TrimSpace(in.ConfirmTo))
	if confirmTo != "" && !validEmail(confirmTo) {
		fields["confirmTo"] = "Enter a valid e-mail address."
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	target := s.lookupAccount(ctx, f.Identity)
	me := httpapi.UserFrom(ctx)
	holder := target != nil && me != nil && me.ID == target.ID
	if holder {
		if _, ok := s.a.Auth.Take("billing:declaration_holder:"+strconv.FormatInt(me.ID, 10), declarationHolderLimit); !ok {
			return &auth.RateLimitedError{RetryAfter: declarationHolderLimit.Window}
		}
	} else {
		undo, ok := s.a.Auth.Take("billing:declaration:"+auth.ClientKey(s.a.API.ClientIP(r)), declarationLimit)
		if !ok {
			return &auth.RateLimitedError{RetryAfter: declarationLimit.Window}
		}
		if _, ok := s.a.Auth.Take("billing:declaration_global", declarationGlobalLimit); !ok {
			undo()
			return &auth.RateLimitedError{RetryAfter: declarationGlobalLimit.Window}
		}
	}
	now := s.now()
	ref := map[string]string{declWithdrawal: "W-", declCancellation: "K-"}[kind] + strings.ToUpper(newToken()[:10])
	text := declarationText(kind, lang, f, confirmTo, ref, now)
	raw, _ := json.Marshal(f)
	var uid any
	state := "pending" // the holder's own, or no account (nothing to act on)
	if target != nil {
		uid = target.ID
		if !holder {
			state = "arrived" // someone else's: the holder decides
		}
	}
	var id int64
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO billing_declarations (reference, kind, user_id, received_at, text, fields, confirm_to, lang, state)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, ref, kind, uid, now.UnixMilli(), text, string(raw), confirmTo, lang, state)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		action := map[string]string{declWithdrawal: "billing.withdrawal_declared", declCancellation: "billing.cancellation"}[kind]
		t := ""
		if target != nil {
			t = target.Email
		}
		// The reference only: the declaration itself is in billing_declarations.
		return tx.Audit(ctx, store.AuditEntry{Actor: "web", Action: action, Target: t, Detail: map[string]any{"reference": ref}})
	}); err != nil {
		return err
	}
	out := DeclarationDTO{Reference: ref, ReceivedAt: now.UTC(), Declaration: text}
	if holder {
		// The account holder: process now and tell the result. Not on the
		// request's context: a closed tab must not stop it halfway.
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), declarationTimeout)
		res := s.processDeclaration(pctx, id)
		cancel()
		out.EndDate, out.Refund = res.endDate, res.refund
	} else {
		// Everyone else waits for nothing: the same answer in the same time.
		s.kickDeclarations()
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func declarationText(kind, lang string, f declFields, confirmTo, ref string, at time.Time) string {
	var b strings.Builder
	name := f.Name
	if name == "" {
		name = "–"
	}
	if lang == "en" {
		if kind == declWithdrawal {
			b.WriteString("Withdrawal\n\nI hereby withdraw from the contract concluded by me for the provision of the following service: " + f.Contract + ".\n\n")
		} else {
			what := "Ordinary cancellation"
			if f.Kind == "extraordinary" {
				what = "Extraordinary cancellation"
			}
			b.WriteString(what + "\n\nI hereby cancel the following contract: " + f.Contract + ".\n")
			if f.When == "next_possible" {
				b.WriteString("End: at the earliest possible time.\n")
			} else {
				b.WriteString("End: " + f.When + " (at the earliest possible time if that is earlier).\n")
			}
			if f.Reason != "" {
				b.WriteString("Reason: " + f.Reason + "\n")
			}
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "Name: %s\nAccount: %s\nConfirmation to: the account's Uplance mailbox", name, f.Identity)
		if confirmTo != "" {
			b.WriteString(", " + confirmTo)
		}
		fmt.Fprintf(&b, "\nReceived: %s\nReference: %s\n", fmtTime(at, lang), ref)
		return b.String()
	}
	if kind == declWithdrawal {
		b.WriteString("Widerrufserklärung\n\nHiermit widerrufe ich den von mir abgeschlossenen Vertrag über die Erbringung der folgenden Dienstleistung: " + f.Contract + ".\n\n")
	} else {
		what := "Ordentliche Kündigung"
		if f.Kind == "extraordinary" {
			what = "Außerordentliche Kündigung"
		}
		b.WriteString(what + "\n\nHiermit kündige ich den folgenden Vertrag: " + f.Contract + ".\n")
		if f.When == "next_possible" {
			b.WriteString("Beendigung: zum nächstmöglichen Zeitpunkt.\n")
		} else {
			b.WriteString("Beendigung: zum " + f.When + " (zum nächstmöglichen Zeitpunkt, falls dieser früher liegt).\n")
		}
		if f.Reason != "" {
			b.WriteString("Grund: " + f.Reason + "\n")
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Name: %s\nKonto: %s\nBestätigung an: Uplance-Postfach des Kontos", name, f.Identity)
	if confirmTo != "" {
		b.WriteString(", " + confirmTo)
	}
	fmt.Fprintf(&b, "\nEingegangen am: %s\nReferenz: %s\n", fmtTime(at, lang), ref)
	return b.String()
}

// declResult is what processing found (for the account holder's answer).
type declResult struct {
	endDate *time.Time
	refund  *PriceDTO
}

// kickDeclarations processes pending declarations soon, without holding up
// the answer.
func (s *service) kickDeclarations() {
	select {
	case s.declKick <- struct{}{}:
	default:
	}
}

// processDeclarations handles every declaration that waits for the worker:
// new ones, confirmed ones, and the deadlines of unconfirmed ones.
func (s *service) processDeclarations(ctx context.Context) {
	now := s.now()
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE billing_declarations SET state = 'confirmed', outcome = ?
			WHERE state = 'unconfirmed' AND kind = ? AND received_at < ?`, autoConfirmed, declCancellation, now.Add(-cancellationConfirmAfter).UnixMilli()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE billing_declarations SET state = 'done', outcome = 'not confirmed by the account holder within 30 days'
			WHERE state = 'unconfirmed' AND kind = ? AND received_at < ?`, declWithdrawal, now.Add(-withdrawalConfirmLapse).UnixMilli())
		return err
	}); err != nil && ctx.Err() == nil {
		s.log.Warn("billing: declaration deadlines", "err", err)
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id FROM billing_declarations WHERE state IN ('pending', 'arrived', 'confirmed') ORDER BY id LIMIT 50`)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		s.processDeclaration(ctx, id)
	}
}

// processDeclaration acts on one declaration once and sends the
// confirmations of receipt.
func (s *service) processDeclaration(ctx context.Context, id int64) declResult {
	s.declMu.Lock()
	defer s.declMu.Unlock()
	var res declResult
	var kind, text, raw, confirmTo, lang, state, ref, prior string
	var uid sql.NullInt64
	var received int64
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT kind, user_id, received_at, text, fields, confirm_to, lang, state, reference, outcome
		FROM billing_declarations WHERE id = ?`, id).Scan(&kind, &uid, &received, &text, &raw, &confirmTo, &lang, &state, &ref, &prior); err != nil {
		return res
	}
	if state != "pending" && state != "arrived" && state != "confirmed" {
		return res
	}
	var f declFields
	_ = json.Unmarshal([]byte(raw), &f)
	at := time.UnixMilli(received)
	var u *store.User
	if uid.Valid {
		u, _ = s.st.UserByID(ctx, uid.Int64)
	}
	// The extra address gets the receipt once, when the declaration is
	// first handled: content and time only, and for a declaration made
	// without signing in as the holder the same note in every case (nothing
	// tells whether the account or a contract exists).
	if state != "confirmed" && confirmTo != "" && s.extraMailAllowed(ctx, confirmTo) {
		subject, body := receiptText(kind, lang, text, "")
		if state == "arrived" || u == nil {
			// Not the signed-in holder: a fixed text, nothing the sender
			// typed (the full content went to the sender's screen and goes
			// to the account's own mailbox).
			subject, body = fixedReceipt(kind, lang, ref, at)
		}
		if err := s.mail(ctx, 0, confirmTo, subject, body); err != nil {
			s.log.Warn("billing: confirmation to the extra address", "err", err)
		}
	}
	next, outcome := "done", "no account"
	switch {
	case u == nil:
	case state == "arrived":
		next, outcome = s.announceDeclaration(ctx, u, kind, ref, text, lang)
	case kind == declWithdrawal:
		outcome, res = s.processWithdrawal(ctx, u, at, text, confirmTo, lang)
	default:
		outcome, res = s.processCancellation(ctx, u, f, at, text, lang, prior == autoConfirmed)
	}
	if prior != "" && next == "done" {
		outcome = prior + "; " + outcome
	}
	// On a fresh context: the work above may have used up ctx's time, and a
	// row left behind would be processed (and its receipts sent) again.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := s.st.Write(wctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(wctx, `UPDATE billing_declarations SET state = ?, outcome = ? WHERE id = ?`, next, outcome, id)
		return err
	}); err != nil {
		s.log.Warn("billing: declaration state", "err", err)
	}
	return res
}

// autoConfirmed is the outcome note of a cancellation the holder neither
// confirmed nor rejected within 7 days.
const autoConfirmed = "not rejected within 7 days"

// identityShape: an account number or an e-mail address, nothing else (the
// field is quoted in the receipts).
func identityShape(v string) bool {
	if _, ok := accountnum.Normalize(v); ok {
		return true
	}
	return validEmail(strings.ToLower(v))
}

// fixedReceipt is the receipt for the extra address of a declaration made
// without signing in as the account holder: kind, reference and time, no
// text the sender typed.
func fixedReceipt(kind, lang, ref string, at time.Time) (string, string) {
	subject, _ := receiptText(kind, lang, "", "")
	if lang == "en" {
		what := map[string]string{declWithdrawal: "a declaration of withdrawal", declCancellation: "a cancellation"}[kind]
		return subject, "We acknowledge receipt of " + what + " sent through the form at uplance.email, which gave this address for the confirmation.\n\n" +
			"Reference: " + ref + "\nReceived: " + fmtTime(at, lang) + "\n\n" +
			"The full declaration was shown when it was sent (to print or save) and goes to the Uplance mailbox of the account it names.\n\n" + holderNote(kind, lang)
	}
	what := map[string]string{declWithdrawal: "einer Widerrufserklärung", declCancellation: "einer Kündigung"}[kind]
	return subject, "Wir bestätigen den Eingang " + what + " über das Formular auf uplance.email, in dem diese Adresse für die Bestätigung angegeben wurde.\n\n" +
		"Referenz: " + ref + "\nEingegangen am: " + fmtTime(at, lang) + "\n\n" +
		"Die vollständige Erklärung wurde beim Absenden angezeigt (zum Drucken oder Speichern) und geht an das Uplance-Postfach des genannten Kontos.\n\n" + holderNote(kind, lang)
}

// announceDeclaration handles a declaration someone made for an account
// without being signed in as it: the holder is asked to confirm or reject
// it. Nothing is changed at Stripe. It returns the next state.
func (s *service) announceDeclaration(ctx context.Context, u *store.User, kind, ref, text, lang string) (string, string) {
	subs, err := s.subscriptions(ctx, u.ID)
	if err != nil {
		return "arrived", "" // try again on the next round
	}
	if len(subs) == 0 || !entitles(subs[0].Status) {
		// Nothing to end: no mail into the mailbox (a stranger could fill
		// it). A former customer's withdrawal may concern an earlier
		// contract: the admins look.
		if kind == declWithdrawal && len(subs) > 0 {
			s.attention(ctx, u.ID, "A withdrawal ("+ref+") arrived through the withdrawal function, not from the signed-in account holder, "+
				"for an account without a running subscription. Check whether it concerns an earlier contract.")
		}
		return "done", "no running subscription (not from the signed-in account holder)"
	}
	var other string
	err = s.st.Reader().QueryRowContext(ctx, `SELECT reference FROM billing_declarations WHERE user_id = ? AND kind = ? AND state = 'unconfirmed'
		ORDER BY id LIMIT 1`, u.ID, kind).Scan(&other)
	if err == nil {
		return "done", "duplicate of " + other + " (waits for the account holder)"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "arrived", ""
	}
	subject, body := receiptText(kind, lang, text, confirmRequest(kind, lang))
	if err := s.mail(ctx, u.ID, u.Email, subject, body); err != nil {
		s.log.Warn("billing: declaration notice", "err", err)
	}
	if kind == declWithdrawal {
		s.attention(ctx, u.ID, "A withdrawal ("+ref+") arrived through the withdrawal function without the account holder being signed in. "+
			"It waits for the holder's confirmation under \"Plan & Abrechnung\" and lapses after 30 days. If the holder cannot sign in, "+
			"verify them another way (e.g. the billing e-mail at Stripe) and enter the withdrawal by hand (\"Widerruf erfassen\"); "+
			"the time of receipt counts for the deadline.")
	}
	return "unconfirmed", "waits for the account holder"
}

// holderNote is added to the receipt for the extra address of a
// declaration made without signing in as the account holder.
func holderNote(kind, lang string) string {
	if lang == "en" {
		return "Anyone can use this form, so we ask the account holder to confirm the declaration in Uplance Mail before we act on it. " +
			"The time of receipt above is what counts for every deadline. If you cannot sign in, write to our support and give the reference.\n"
	}
	return "Dieses Formular kann jeder nutzen. Deshalb bitten wir den Kontoinhaber, die Erklärung in Uplance Mail zu bestätigen, bevor wir sie umsetzen. " +
		"Für alle Fristen zählt der oben genannte Zeitpunkt des Eingangs. Können Sie sich nicht anmelden, schreiben Sie unter Angabe der Referenz an unseren Support.\n"
}

// confirmRequest asks the account holder to decide on a declaration that
// was made without signing in.
func confirmRequest(kind, lang string) string {
	switch {
	case lang == "en" && kind == declWithdrawal:
		return "This declaration was made without signing in to your account, so we have not acted on it yet. " +
			"If it is yours, confirm it in Uplance Mail under Settings → \"Plan & billing\": your subscription then ends and is refunded " +
			"as described in the withdrawal notice; the time of receipt above counts. If it is not yours, reject it there. " +
			"Without your confirmation nothing changes, and the declaration lapses after 30 days.\n"
	case lang == "en":
		return "This declaration was made without signing in to your account. If it is yours, confirm it in Uplance Mail under " +
			"Settings → \"Plan & billing\" and the subscription ends at the end of the current billing period. If it is not yours, reject it there: " +
			"unless you reject it within 7 days, we cancel the subscription at the end of the billing period.\n"
	case kind == declWithdrawal:
		return "Diese Erklärung wurde abgegeben, ohne bei Ihrem Konto angemeldet zu sein. Deshalb haben wir noch nichts umgesetzt. " +
			"Stammt sie von Ihnen, bestätigen Sie sie in Uplance Mail unter Einstellungen → „Plan & Abrechnung“: Ihr Abonnement endet dann und wird " +
			"wie in der Widerrufsbelehrung beschrieben erstattet; es zählt der oben genannte Zeitpunkt des Eingangs. Stammt sie nicht von Ihnen, " +
			"weisen Sie sie dort zurück. Ohne Ihre Bestätigung ändert sich nichts; nach 30 Tagen verfällt die Erklärung.\n"
	}
	return "Diese Erklärung wurde abgegeben, ohne bei Ihrem Konto angemeldet zu sein. Stammt sie von Ihnen, bestätigen Sie sie in Uplance Mail " +
		"unter Einstellungen → „Plan & Abrechnung“; das Abonnement endet dann zum Ende des laufenden Abrechnungszeitraums. Stammt sie nicht von Ihnen, " +
		"weisen Sie sie dort zurück: Ohne Zurückweisung innerhalb von 7 Tagen kündigen wir das Abonnement zum Ende des Abrechnungszeitraums.\n"
}

// extraMailAllowed bounds the receipts to addresses typed into the forms:
// per day for everyone, and per address (one a day).
func (s *service) extraMailAllowed(ctx context.Context, to string) bool {
	since := s.now().Add(-24 * time.Hour).UnixMilli()
	var all, mine int
	_ = s.st.Reader().QueryRowContext(ctx, `SELECT count(*), count(CASE WHEN confirm_to = ? THEN 1 END) FROM billing_declarations
		WHERE confirm_to <> '' AND received_at > ?`, to, since).Scan(&all, &mine)
	return all <= extraMailsPerDay && mine <= extraMailsPerAddress
}

// OpenDeclarationDTO is a declaration made for the account without signing
// in, waiting for the holder (GET /api/billing).
type OpenDeclarationDTO struct {
	Reference   string     `json:"reference"`
	Kind        string     `json:"kind"`
	ReceivedAt  time.Time  `json:"receivedAt"`
	Declaration string     `json:"declaration"`
	AutoAt      *time.Time `json:"autoAt,omitempty"` // cancellation: goes through then unless rejected
	LapsesAt    *time.Time `json:"lapsesAt,omitempty"`
}

func (s *service) openDeclarations(ctx context.Context, uid int64) ([]OpenDeclarationDTO, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT reference, kind, received_at, text FROM billing_declarations
		WHERE user_id = ? AND state = 'unconfirmed' ORDER BY id`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OpenDeclarationDTO{}
	for rows.Next() {
		var d OpenDeclarationDTO
		var at int64
		if err := rows.Scan(&d.Reference, &d.Kind, &at, &d.Declaration); err != nil {
			return nil, err
		}
		d.ReceivedAt = time.UnixMilli(at).UTC()
		if d.Kind == declCancellation {
			v := d.ReceivedAt.Add(cancellationConfirmAfter)
			d.AutoAt = &v
		} else {
			v := d.ReceivedAt.Add(withdrawalConfirmLapse)
			d.LapsesAt = &v
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// decideDeclaration is POST /api/billing/declarations/confirm|reject
// {reference}: the account holder decides on a declaration someone made
// for the account without signing in.
func (s *service) decideDeclaration(confirm bool) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		u := httpapi.UserFrom(ctx)
		var in struct {
			Reference string `json:"reference"`
		}
		if err := httpapi.Decode(w, r, &in); err != nil {
			return err
		}
		next, outcome, action := "done", "rejected by the account holder", "billing.declaration_rejected"
		if confirm {
			next, outcome, action = "confirmed", "confirmed by the account holder", "billing.declaration_confirmed"
		}
		var id int64
		err := s.st.Write(ctx, func(tx *store.Tx) error {
			err := tx.QueryRowContext(ctx, `SELECT id FROM billing_declarations WHERE reference = ? AND user_id = ? AND state = 'unconfirmed'`,
				in.Reference, u.ID).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				return httpapi.ErrNotFound
			} else if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE billing_declarations SET state = ?, outcome = ? WHERE id = ?`, next, outcome, id); err != nil {
				return err
			}
			return tx.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: action, Target: u.Email,
				Detail: map[string]any{"reference": in.Reference}})
		})
		if err != nil {
			return err
		}
		out := DeclarationDTO{Reference: in.Reference}
		if confirm {
			pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), declarationTimeout)
			res := s.processDeclaration(pctx, id)
			cancel()
			out.EndDate, out.Refund = res.endDate, res.refund
		}
		httpapi.JSON(w, http.StatusOK, out)
		return nil
	}
}

// receiptText is the confirmation of receipt (§ 356a Abs. 4, § 312k Abs. 4
// BGB): it confirms the receipt (not that the declaration is valid), with
// its content and the time it was received; extra is the result for the
// account holder.
func receiptText(kind, lang, text, extra string) (string, string) {
	if lang == "en" {
		subject := map[string]string{declWithdrawal: "Acknowledgement of receipt of your withdrawal",
			declCancellation: "Acknowledgement of receipt of your cancellation"}[kind]
		body := "We acknowledge receipt of your declaration. This is its content and the time it was received:\n\n" + text
		if extra != "" {
			body += "\n" + extra
		}
		return subject, body
	}
	subject := map[string]string{declWithdrawal: "Eingangsbestätigung Ihres Widerrufs", declCancellation: "Eingangsbestätigung Ihrer Kündigung"}[kind]
	body := "Wir bestätigen den Eingang Ihrer Erklärung. Ihr Inhalt und der Zeitpunkt des Eingangs:\n\n" + text
	if extra != "" {
		body += "\n" + extra
	}
	return subject, body
}

// processWithdrawal ends and refunds the account's subscription if the
// withdrawal period runs; otherwise the admins look at it.
func (s *service) processWithdrawal(ctx context.Context, u *store.User, at time.Time, text, confirmTo, lang string) (string, declResult) {
	var res declResult
	q, err := s.quote(ctx, u.ID, at)
	extra := ""
	outcome := ""
	switch {
	case errors.Is(err, errNoSubscription):
		outcome = "no running subscription"
		s.attention(ctx, u.ID, "A withdrawal arrived through the withdrawal function for an account without a running subscription. Check it (it may concern an earlier contract).")
	case err != nil:
		outcome = "error: " + stripeErr(err)
		s.attention(ctx, u.ID, "A withdrawal arrived but could not be processed automatically ("+stripeErr(err)+"). Process it by hand (\"Widerruf erfassen\").")
	case !q.Possible:
		outcome = "withdrawal period over"
		s.attention(ctx, u.ID, "A withdrawal arrived after the withdrawal period ("+fmtDate(q.Until, "en")+"). Nothing was changed: check whether the period was extended (missing information) and decide.")
	default:
		if err := s.withdraw(ctx, u.ID, q, "form", ""); err != nil {
			outcome = "error: " + stripeErr(err)
			s.attention(ctx, u.ID, "A withdrawal could not be completed automatically ("+stripeErr(err)+"). Finish it by hand in the Stripe Dashboard.")
			break
		}
		outcome = fmt.Sprintf("ended, refund %d %s", q.Refund, q.Currency)
		res.refund = &PriceDTO{Amount: q.Refund, Currency: q.Currency}
		extra = refundText(q, lang)
	}
	s.sendWithdrawalReceiptText(ctx, u, text, extra, lang)
	return outcome, res
}

// sendWithdrawalReceipt confirms a withdrawal entered by an admin.
func (s *service) sendWithdrawalReceipt(ctx context.Context, u *store.User, _ string, at time.Time, q *withdrawalQuote, _ string) {
	lang := s.userLangOf(ctx, u.ID)
	ref := "W-" + strings.ToUpper(newToken()[:10])
	text := declarationText(declWithdrawal, lang, declFields{Identity: u.Email, Contract: "Uplance Mail " + planName(q.Sub.Plan)}, "", ref, at)
	s.sendWithdrawalReceiptText(ctx, u, text, refundText(q, lang), lang)
}

func (s *service) sendWithdrawalReceiptText(ctx context.Context, u *store.User, text, extra, lang string) {
	subject, body := receiptText(declWithdrawal, lang, text, extra)
	if err := s.mail(ctx, u.ID, u.Email, subject, body); err != nil {
		s.log.Warn("billing: withdrawal receipt", "err", err)
	}
}

// processCancellation ends the account's subscription at the period end.
// auto: someone else sent it and the holder did not reject it within 7 days
// (the holder never confirmed it).
func (s *service) processCancellation(ctx context.Context, u *store.User, f declFields, at time.Time, text, lang string, auto bool) (string, declResult) {
	var res declResult
	_, cur, err := s.current(ctx, u.ID)
	outcome := ""
	extra := ""
	switch {
	case errors.Is(err, errNoSubscription):
		outcome = "no running subscription"
	case err != nil:
		outcome = "error: " + stripeErr(err)
		s.attention(ctx, u.ID, "A cancellation arrived but could not be processed automatically. Cancel the subscription by hand at the period end.")
	default:
		if err := s.cancelAtPeriodEnd(ctx, cur); err != nil {
			outcome = "error: " + stripeErr(err)
			s.attention(ctx, u.ID, "A cancellation arrived but Stripe refused it ("+stripeErr(err)+"). Cancel the subscription by hand at the period end.")
			break
		}
		end := time.UnixMilli(cur.CurrentPeriodEnd)
		res.endDate = &end
		outcome = "ends " + end.UTC().Format(time.RFC3339)
		switch {
		case cur.PeriodStart <= at.UnixMilli():
		case auto:
			// Not confirmed by the holder: whether it was really theirs is open.
			s.attention(ctx, u.ID, "A cancellation received on "+fmtDate(at, "en")+" through the form, not from the signed-in account holder "+
				"and not rejected within 7 days, went through only after the subscription renewed on "+fmtDate(time.UnixMilli(cur.PeriodStart), "en")+
				". It now ends at the end of the current period. The holder never confirmed it: do not end it early; if the holder says it was theirs, "+
				"refund the renewal.")
		default:
			// Received before the current period began, confirmed by the
			// holder only after it renewed: it should have ended at the
			// earlier period end.
			s.attention(ctx, u.ID, "A cancellation received on "+fmtDate(at, "en")+" was confirmed by the account holder only after the subscription renewed on "+
				fmtDate(time.UnixMilli(cur.PeriodStart), "en")+". It should have ended at the earlier period end: end it now and refund the renewal by hand.")
		}
		if lang == "en" {
			extra = "The contract ends on " + fmtDate(end, lang) + " (the end of the current billing period).\n" +
				"Not you? Resume the subscription in Uplance Mail under \"Plan & billing\".\n"
		} else {
			extra = "Der Vertrag endet am " + fmtDate(end, lang) + " (Ende des laufenden Abrechnungszeitraums).\n" +
				"Nicht von Ihnen? Setzen Sie das Abo in Uplance Mail unter „Plan & Abrechnung“ fort.\n"
		}
		if f.When != "next_possible" {
			if d, err := time.ParseInLocation("2006-01-02", f.When, berlin); err == nil && d.After(end) {
				s.attention(ctx, u.ID, "A cancellation asks for an end later than the period end ("+f.When+"); it was cancelled at the period end. Adjust it by hand if needed.")
			}
		}
	}
	if f.Kind == "extraordinary" {
		s.attention(ctx, u.ID, "An extraordinary cancellation arrived through the cancellation form; it was cancelled at the period end. Review the reason "+
			"(in the declaration, admin audit reference) and decide whether it ends earlier.")
	}
	subject, body := receiptText(declCancellation, lang, text, extra)
	if err := s.mail(ctx, u.ID, u.Email, subject, body); err != nil {
		s.log.Warn("billing: cancellation receipt", "err", err)
	}
	if outcome == "" {
		outcome = "no running subscription"
	}
	return outcome, res
}

// cancelAtPeriodEnd is setCancel without a request (the cancellation form).
func (s *service) cancelAtPeriodEnd(ctx context.Context, cur *subRow) error {
	if cur.ScheduleID != "" {
		if _, err := s.sc.V1SubscriptionSchedules.Release(ctx, cur.ScheduleID, nil); err != nil && !isMissing(err) {
			return err
		}
	}
	if _, err := s.sc.V1Subscriptions.Update(ctx, cur.ID, stripeCancelParams(true)); err != nil {
		return err
	}
	if cust, err := s.customerOfUser(ctx, cur.UserID); err == nil {
		s.syncMu.Lock()
		_ = s.syncCustomer(ctx, cust.CustomerID)
		s.syncMu.Unlock()
	}
	return nil
}

// refundText tells the account holder what a withdrawal refunds.
func refundText(q *withdrawalQuote, lang string) string {
	refund, paid := fmtMoney(q.Refund, q.Currency, lang), fmtMoney(q.Paid, q.Currency, lang)
	switch {
	case lang == "en" && q.Consent:
		return fmt.Sprintf("Your subscription has ended. We are refunding %s (paid %s, minus the value of %d of %d days of service).\n",
			refund, paid, q.DaysUsed, q.DaysTotl)
	case lang == "en":
		return fmt.Sprintf("Your subscription has ended. We are refunding the full %s (no early start of the service was requested).\n", paid)
	case q.Consent:
		return fmt.Sprintf("Ihr Abonnement ist beendet. Wir erstatten %s (gezahlt %s, abzüglich des Werts von %d von %d Tagen Leistung).\n",
			refund, paid, q.DaysUsed, q.DaysTotl)
	}
	return fmt.Sprintf("Ihr Abonnement ist beendet. Wir erstatten die vollen %s (ein vorzeitiger Leistungsbeginn wurde nicht verlangt).\n", paid)
}

func stripeCancelParams(cancel bool) *stripe.SubscriptionUpdateParams {
	return &stripe.SubscriptionUpdateParams{CancelAtPeriodEnd: stripe.Bool(cancel)}
}

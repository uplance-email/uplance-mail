package billing

// Contract confirmation (§ 312f Abs. 2 BGB, Art. 246a § 1 EGBGB): on a
// durable medium, at the latest before the service starts. When billing
// sees a new paying subscription, the confirmation is put into the
// account's own Uplance mailbox in the same transaction that gives the
// plan (as system mail through the normal local delivery, so it is sealed
// like any mail of an account with a key): the parties, the plan, price and
// term rules, the consent given, the full withdrawal instructions and the
// model withdrawal form. Stripe's receipt to the billing e-mail stays.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// operator is the part of the legal pages' operator data (internal/legal,
// setting "legal.operator") the confirmations name.
type operator struct {
	Name       string `json:"name"`
	Street     string `json:"street"`
	PostalCode string `json:"postalCode"`
	City       string `json:"city"`
	Country    string `json:"country"`
	Email      string `json:"email"`
	Phone      string `json:"phone"`
}

func (s *service) operator(ctx context.Context) operator {
	var o operator
	if v, ok, err := s.st.GetSetting(ctx, "legal.operator"); err == nil && ok {
		_ = json.Unmarshal([]byte(v), &o)
	}
	if o.Country == "" {
		o.Country = "Deutschland"
	}
	return o
}

// complete: the contract confirmation and the order page must name the
// provider with name, postal address and e-mail (Art. 246a § 1 EGBGB).
func (o operator) complete() bool {
	return o.Name != "" && o.Street != "" && o.PostalCode != "" && o.City != "" && o.Email != ""
}

func (o operator) block() string {
	lines := []string{o.Name, o.Street, strings.TrimSpace(o.PostalCode + " " + o.City), o.Country}
	if o.Email != "" {
		lines = append(lines, "E-Mail: "+o.Email)
	}
	var out []string
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// oneLine is the operator for the model's "[Name, Anschrift, Telefonnummer,
// E-Mail-Adresse]".
func (o operator) oneLine(lang string) string {
	parts := []string{o.Name, o.Street, strings.TrimSpace(o.PostalCode + " " + o.City)}
	phone, mail := "Telefon", "E-Mail"
	if lang == "en" {
		phone, mail = "phone", "e-mail"
	}
	if o.Phone != "" {
		parts = append(parts, phone+": "+o.Phone)
	}
	if o.Email != "" {
		parts = append(parts, mail+": "+o.Email)
	}
	var out []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, ", ")
}

var berlin = func() *time.Location {
	if l, err := time.LoadLocation("Europe/Berlin"); err == nil {
		return l
	}
	return time.FixedZone("CET", 3600)
}()

func fmtTime(t time.Time, lang string) string {
	if lang == "en" {
		return t.In(berlin).Format("2 January 2006, 15:04 MST")
	}
	return t.In(berlin).Format("02.01.2006, 15:04 Uhr")
}

func fmtDate(t time.Time, lang string) string {
	if lang == "en" {
		return t.In(berlin).Format("2 January 2006")
	}
	return t.In(berlin).Format("02.01.2006")
}

func fmtMoney(amount int64, currency, lang string) string {
	sym := strings.ToUpper(currency)
	if strings.EqualFold(currency, "eur") {
		sym = "€"
	}
	if lang == "en" {
		if sym == "€" {
			return fmt.Sprintf("€%d.%02d", amount/100, amount%100)
		}
		return fmt.Sprintf("%d.%02d %s", amount/100, amount%100, sym)
	}
	return fmt.Sprintf("%d,%02d %s", amount/100, amount%100, sym)
}

var planNames = map[string]string{"business": "Business", "business_pro": "Business Pro"}

func planName(plan string) string {
	if n, ok := planNames[plan]; ok {
		return n
	}
	return plan
}

// userLangOf is the account's language for system mail (web.language;
// automatic = German).
func (s *service) userLangOf(ctx context.Context, uid int64) string {
	if m, err := s.st.UserSettings(ctx, uid); err == nil && m["web.language"] == "en" {
		return "en"
	}
	return "de"
}

// systemMail builds a plain-text system message to the account's own
// mailbox (and optionally to other addresses).
// senderDomain is the domain of our system mail: the platform domain of
// the web app's host (uplance.email), else the first verified platform
// domain (its DKIM key signs the mail), else the host name.
func (s *service) senderDomain(ctx context.Context) string {
	if name := s.st.SystemSenderDomain(ctx, s.a.Cfg.PublicURLHost()); name != "" {
		return name
	}
	if s.a.Cfg.Hostname != "" {
		return s.a.Cfg.Hostname
	}
	return "localhost"
}

func (s *service) systemMail(ctx context.Context, to, subject, body string) []byte {
	from := "noreply@" + s.senderDomain(ctx)
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s <%s>\r\n", mime.QEncoding.Encode("utf-8", "Uplance Mail"), from)
	fmt.Fprintf(&b, "To: <%s>\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", s.now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(rnd[:]), s.senderDomain(ctx))
	b.WriteString("Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
	_ = qp.Close()
	return b.Bytes()
}

// mailTx queues a system message to the account's own address inside tx
// (delivered locally, sealed like any mail).
func (s *service) mailTx(ctx context.Context, tx *store.Tx, uid int64, to, subject, body string) error {
	p, err := s.st.PrepareMessage(ctx, bytes.NewReader(s.systemMail(ctx, to, subject, body)))
	if err != nil {
		return err
	}
	defer p.Close()
	_, err = s.a.Outbound.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: uid, MailFrom: "",
		Rcpts: []string{to}, Message: p, Source: "billing"})
	return err
}

// mail queues a system message outside a transaction: to the account's
// own address (null sender, like other notices) or, uid 0, to an outside
// address (with our noreply sender, so it can be checked by SPF/DKIM).
func (s *service) mail(ctx context.Context, uid int64, to, subject, body string) error {
	p, err := s.st.PrepareMessage(ctx, bytes.NewReader(s.systemMail(ctx, to, subject, body)))
	if err != nil {
		return err
	}
	defer p.Close()
	from := ""
	if uid == 0 {
		from = "noreply@" + s.senderDomain(ctx)
	}
	_, err = s.a.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindSystem, UserID: uid, MailFrom: from,
		Rcpts: []string{to}, Message: p, Source: "billing"})
	return err
}

func accountNumberOf(u *store.User) string {
	if u.AccountNumber == "" {
		return ""
	}
	return accountnum.Format(u.AccountNumber)
}

// confirmContract puts the contract confirmation of subscription r into the
// account's mailbox, once per subscription, inside the transaction that
// gives the plan.
func (s *service) confirmContract(ctx context.Context, tx *store.Tx, u *store.User, r *subRow) error {
	var done int64
	if err := tx.QueryRowContext(ctx, `SELECT confirmed_at FROM billing_subscriptions WHERE subscription_id = ?`, r.ID).Scan(&done); err != nil || done > 0 {
		return err
	}
	lang := s.userLangOf(ctx, u.ID)
	op := s.operator(ctx)
	var limits *store.Tier
	if tr, err := s.st.TierByName(ctx, r.Plan); err == nil {
		limits = tr
	}
	var monthly *planPrice
	if r.Interval == IntervalYear {
		m, ok, err := s.cat.price(ctx, r.Plan, IntervalMonth)
		if f, ferr := isFoundingSub(ctx, tx, r.ID); ferr == nil && f && r.Plan == FoundingPlan {
			// A founding year continues at the founding monthly price.
			if fm, fok, ferr := s.cat.foundingPrice(ctx, IntervalMonth); ferr == nil && fok {
				m, ok, err = fm, fok, ferr
			}
		}
		if err == nil && ok {
			monthly = &m
		}
	}
	version, at := s.consentOf(ctx, tx, r.ID)
	start := time.UnixMilli(r.StartedAt)
	if r.StartedAt == 0 {
		start = s.now()
	}
	subject, body := s.confirmationText(lang, op, u, r, limits, monthly, version, at, start)
	if err := s.mailTx(ctx, tx, u.ID, u.Email, subject, body); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE billing_subscriptions SET confirmed_at = ? WHERE subscription_id = ?`, tx.Now(), r.ID); err != nil {
		return err
	}
	return tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.confirmation", Target: u.Email,
		Detail: map[string]any{"subscription": r.ID, "consent": version != ""}})
}

func featureLine(t *store.Tier, lang string) string {
	if t == nil {
		return ""
	}
	gib := t.QuotaBytes >> 30
	count := func(v int64) string {
		if v < 0 {
			return map[string]string{"de": "unbegrenzt", "en": "unlimited"}[lang]
		}
		return fmt.Sprint(v)
	}
	if lang == "en" {
		return fmt.Sprintf("%d GiB storage, %s own domains, %s aliases, up to %s recipients per hour and %s per day, %s per message",
			gib, count(t.MaxDomains), count(t.MaxAliases), count(t.SendPerHour), count(t.SendPerDay), count(t.MaxRcpts))
	}
	return fmt.Sprintf("%d GiB Speicher, %s eigene Domains, %s Aliase, bis zu %s Empfänger pro Stunde und %s pro Tag, %s pro Nachricht",
		gib, count(t.MaxDomains), count(t.MaxAliases), count(t.SendPerHour), count(t.SendPerDay), count(t.MaxRcpts))
}

func (s *service) confirmationText(lang string, op operator, u *store.User, r *subRow, tier *store.Tier, monthly *planPrice,
	version string, consentAt, start time.Time) (string, string) {
	pub := s.cfg.publicURL
	var b strings.Builder
	price := fmtMoney(r.Amount, r.Currency, lang)
	if lang == "en" {
		subject := "Contract confirmation: Uplance Mail " + planName(r.Plan)
		fmt.Fprintf(&b, "Contract confirmation\n\nThank you for your order. We hereby confirm the contract for your subscription.\n\n")
		fmt.Fprintf(&b, "Provider:\n%s\n\n", op.block())
		fmt.Fprintf(&b, "Customer: your Uplance Mail account %s", u.Email)
		if n := accountNumberOf(u); n != "" {
			fmt.Fprintf(&b, " (account number %s)", n)
		}
		fmt.Fprintf(&b, "\n\nService: Uplance Mail %s", planName(r.Plan))
		if f := featureLine(tier, lang); f != "" {
			fmt.Fprintf(&b, " – %s", f)
		}
		if BulkPlans[r.Plan] {
			b.WriteString("; bulk sending through a sending pool of your own after our approval")
		}
		fmt.Fprintf(&b, ".\n\nStart of the contract: %s\n", fmtTime(start, lang))
		if r.Interval == IntervalYear {
			fmt.Fprintf(&b, "Price and term: %s for the first year. After that the subscription continues MONTHLY", price)
			if monthly != nil {
				fmt.Fprintf(&b, " at %s per month", fmtMoney(monthly.Amount, monthly.Currency, lang))
			}
			b.WriteString(" and can be cancelled at the end of any month. It does not renew by another year.\n")
		} else {
			fmt.Fprintf(&b, "Price and term: %s per month. The subscription renews by one month unless cancelled; you can cancel at the end of any month.\n", price)
		}
		b.WriteString("All prices are final. No VAT is charged under the small business scheme (§ 19 UStG).\n")
		b.WriteString("Payment: through Stripe, in advance at the start of each billing period.\n")
		fmt.Fprintf(&b, "Cancellation: in Uplance Mail under \"Plan & billing\", or with \"Cancel contracts here\": %s/cancel\n", pub)
		fmt.Fprintf(&b, "Terms: %s/terms\n\n", pub)
		if version != "" {
			fmt.Fprintf(&b, "Your request to start the service (%s):\n\"%s\"\n\n", fmtTime(consentAt, lang), ConsentEN)
		} else {
			b.WriteString("We have no request from you to start the service before the withdrawal period ends.\n\n")
		}
		b.WriteString(withdrawalInstructions(lang, op, pub))
		return subject, b.String()
	}
	subject := "Vertragsbestätigung: Uplance Mail " + planName(r.Plan)
	fmt.Fprintf(&b, "Vertragsbestätigung\n\nVielen Dank für Ihre Bestellung. Hiermit bestätigen wir den Vertrag über Ihr Abonnement.\n\n")
	fmt.Fprintf(&b, "Anbieter:\n%s\n\n", op.block())
	fmt.Fprintf(&b, "Kunde: Ihr Uplance-Mail-Konto %s", u.Email)
	if n := accountNumberOf(u); n != "" {
		fmt.Fprintf(&b, " (Kontonummer %s)", n)
	}
	fmt.Fprintf(&b, "\n\nLeistung: Uplance Mail %s", planName(r.Plan))
	if f := featureLine(tier, lang); f != "" {
		fmt.Fprintf(&b, " – %s", f)
	}
	if BulkPlans[r.Plan] {
		b.WriteString("; Massenversand über einen eigenen Versand-Pool nach unserer Freigabe")
	}
	fmt.Fprintf(&b, ".\n\nVertragsbeginn: %s\n", fmtTime(start, lang))
	if r.Interval == IntervalYear {
		fmt.Fprintf(&b, "Preis und Laufzeit: %s für das erste Jahr. Danach läuft das Abonnement MONATLICH weiter", price)
		if monthly != nil {
			fmt.Fprintf(&b, " zu %s pro Monat", fmtMoney(monthly.Amount, monthly.Currency, lang))
		}
		b.WriteString(" und ist zum Ende jedes Monats kündbar. Es verlängert sich nicht um ein weiteres Jahr.\n")
	} else {
		fmt.Fprintf(&b, "Preis und Laufzeit: %s pro Monat. Das Abonnement verlängert sich jeweils um einen Monat, wenn es nicht gekündigt wird; Sie können zum Ende jedes Monats kündigen.\n", price)
	}
	b.WriteString("Alle Preise sind Endpreise. Gemäß § 19 UStG wird keine Umsatzsteuer berechnet.\n")
	b.WriteString("Zahlung: über Stripe, im Voraus zu Beginn jedes Abrechnungszeitraums.\n")
	fmt.Fprintf(&b, "Kündigung: in Uplance Mail unter „Plan & Abrechnung“ oder über „Verträge hier kündigen“: %s/kuendigen\n", pub)
	fmt.Fprintf(&b, "Allgemeine Geschäftsbedingungen: %s/nutzungsbedingungen\n\n", pub)
	if version != "" {
		fmt.Fprintf(&b, "Ihre Erklärung zum Leistungsbeginn (%s):\n„%s“\n\n", fmtTime(consentAt, lang), ConsentDE)
	} else {
		b.WriteString("Eine Erklärung von Ihnen, dass wir vor Ablauf der Widerrufsfrist mit der Leistung beginnen sollen, liegt uns nicht vor.\n\n")
	}
	b.WriteString(withdrawalInstructions(lang, op, pub))
	return subject, b.String()
}

// withdrawalInstructions is the model withdrawal information for services
// (Anlage 1 zu Art. 246a § 1 Abs. 2 Satz 2 EGBGB, with the sentence on the
// online withdrawal function of § 356a BGB) and the model withdrawal form
// (Anlage 2), word for word as on the page /widerruf
// (web/src/features/legal/withdrawalText.ts – keep both the same). The
// English text is a translation; the German one is binding.
func withdrawalInstructions(lang string, op operator, pub string) string {
	who := op.oneLine(lang)
	if lang == "en" {
		return "Withdrawal instructions\n\nRight of withdrawal\n\n" +
			"You have the right to withdraw from this contract within fourteen days without giving any reason.\n\n" +
			"The withdrawal period is fourteen days from the day of the conclusion of the contract.\n\n" +
			"To exercise your right of withdrawal, you must inform us (" + who + ") of your decision to withdraw from this " +
			"contract by an unequivocal statement (e.g. a letter sent by post or an e-mail). You may use the attached model " +
			"withdrawal form, but it is not obligatory.\n\n" +
			"You can also exercise your right of withdrawal online at " + pub + "/withdraw (“Withdraw from contract”). If you use " +
			"this online function, we will send you an acknowledgement of receipt on a durable medium (e.g. by e-mail) without " +
			"delay, with information on the content of the declaration of withdrawal and the date and time of its receipt.\n\n" +
			"To meet the withdrawal deadline, it is sufficient for you to send your communication concerning your exercise of the " +
			"right of withdrawal before the withdrawal period has expired.\n\n" +
			"Effects of withdrawal\n\n" +
			"If you withdraw from this contract, we shall reimburse to you all payments received from you, including the costs of " +
			"delivery (with the exception of the supplementary costs resulting from your choice of a type of delivery other than " +
			"the least expensive type of standard delivery offered by us), without undue delay and in any event not later than " +
			"fourteen days from the day on which we are informed about your withdrawal from this contract. We will carry out such " +
			"reimbursement using the same means of payment as you used for the initial transaction, unless you have expressly " +
			"agreed otherwise; in any event, you will not incur any fees as a result of such reimbursement.\n\n" +
			"If you requested to begin the performance of services during the withdrawal period, you shall pay us a reasonable " +
			"amount which is in proportion to the services already provided until you have informed us of the exercise of the " +
			"right of withdrawal with regard to this contract, in comparison with the full coverage of the services provided for " +
			"in the contract.\n\n" +
			"End of the withdrawal instructions\n\n" +
			"Model withdrawal form\n\n" +
			"(If you want to withdraw from the contract, please fill in this form and send it back.)\n\n" +
			"– To " + who + ":\n" +
			"– I/We (*) hereby withdraw from the contract concluded by me/us (*) for the purchase of the following goods (*)/" +
			"the provision of the following service (*)\n" +
			"– Ordered on (*)/received on (*)\n" +
			"– Name of the consumer(s)\n" +
			"– Address of the consumer(s)\n" +
			"– Signature of the consumer(s) (only if this form is notified on paper)\n" +
			"– Date\n" +
			"(*) Delete as appropriate.\n\n" +
			"This English translation is provided for your convenience; the German version is binding: " + pub + "/widerruf\n"
	}
	return "Widerrufsbelehrung\n\nWiderrufsrecht\n\n" +
		"Sie haben das Recht, binnen vierzehn Tagen ohne Angabe von Gründen diesen Vertrag zu widerrufen.\n\n" +
		"Die Widerrufsfrist beträgt vierzehn Tage ab dem Tag des Vertragsabschlusses.\n\n" +
		"Um Ihr Widerrufsrecht auszuüben, müssen Sie uns (" + who + ") mittels einer eindeutigen Erklärung (z. B. ein mit der " +
		"Post versandter Brief oder eine E-Mail) über Ihren Entschluss, diesen Vertrag zu widerrufen, informieren. Sie können " +
		"dafür das beigefügte Muster-Widerrufsformular verwenden, das jedoch nicht vorgeschrieben ist.\n\n" +
		"Sie können Ihr Widerrufsrecht auch online unter " + pub + "/widerrufen („Vertrag widerrufen“) ausüben. Wenn Sie diese " +
		"Online-Funktion nutzen, übermitteln wir Ihnen auf einem dauerhaften Datenträger (z. B. durch eine E-Mail) unverzüglich " +
		"eine Eingangsbestätigung mit Informationen zum Inhalt der Widerrufserklärung sowie dem Datum und der Uhrzeit ihres " +
		"Eingangs.\n\n" +
		"Zur Wahrung der Widerrufsfrist reicht es aus, dass Sie die Mitteilung über die Ausübung des Widerrufsrechts vor Ablauf " +
		"der Widerrufsfrist absenden.\n\n" +
		"Folgen des Widerrufs\n\n" +
		"Wenn Sie diesen Vertrag widerrufen, haben wir Ihnen alle Zahlungen, die wir von Ihnen erhalten haben, einschließlich " +
		"der Lieferkosten (mit Ausnahme der zusätzlichen Kosten, die sich daraus ergeben, dass Sie eine andere Art der Lieferung " +
		"als die von uns angebotene, günstigste Standardlieferung gewählt haben), unverzüglich und spätestens binnen vierzehn " +
		"Tagen ab dem Tag zurückzuzahlen, an dem die Mitteilung über Ihren Widerruf dieses Vertrags bei uns eingegangen ist. " +
		"Für diese Rückzahlung verwenden wir dasselbe Zahlungsmittel, das Sie bei der ursprünglichen Transaktion eingesetzt " +
		"haben, es sei denn, mit Ihnen wurde ausdrücklich etwas anderes vereinbart; in keinem Fall werden Ihnen wegen dieser " +
		"Rückzahlung Entgelte berechnet.\n\n" +
		"Haben Sie verlangt, dass die Dienstleistungen während der Widerrufsfrist beginnen sollen, so haben Sie uns einen " +
		"angemessenen Betrag zu zahlen, der dem Anteil der bis zu dem Zeitpunkt, zu dem Sie uns von der Ausübung des " +
		"Widerrufsrechts hinsichtlich dieses Vertrags unterrichten, bereits erbrachten Dienstleistungen im Vergleich zum " +
		"Gesamtumfang der im Vertrag vorgesehenen Dienstleistungen entspricht.\n\n" +
		"Ende der Widerrufsbelehrung\n\n" +
		"Muster-Widerrufsformular\n\n" +
		"(Wenn Sie den Vertrag widerrufen wollen, dann füllen Sie bitte dieses Formular aus und senden Sie es zurück.)\n\n" +
		"– An " + who + ":\n" +
		"– Hiermit widerrufe(n) ich/wir (*) den von mir/uns (*) abgeschlossenen Vertrag über den Kauf der folgenden Waren (*)/" +
		"die Erbringung der folgenden Dienstleistung (*)\n" +
		"– Bestellt am (*)/erhalten am (*)\n" +
		"– Name des/der Verbraucher(s)\n" +
		"– Anschrift des/der Verbraucher(s)\n" +
		"– Unterschrift des/der Verbraucher(s) (nur bei Mitteilung auf Papier)\n" +
		"– Datum\n" +
		"(*) Unzutreffendes streichen.\n"
}

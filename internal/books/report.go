package books

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Summary is the figures of a period (a month, a year or a year to date),
// in euro cents. Amounts in other currencies are counted, not added.
type Summary struct {
	Period string `json:"period"` // YYYY-MM, YYYY or YYYY-01..MM
	From   string `json:"from"`   // first day, YYYY-MM-DD (Berlin)
	To     string `json:"to"`     // last day

	Revenue         int64 `json:"revenue"`         // Umsatzerlöse (Leistungen), gross
	RevenueRefunds  int64 `json:"revenueRefunds"`  // their refunds (≤ 0)
	RevenueDisputes int64 `json:"revenueDisputes"` // their chargebacks and reversals (sum)
	NetRevenue      int64 `json:"netRevenue"`      // the turnover of § 19 UStG
	Support         int64 `json:"support"`         // voluntary support, gross
	SupportRefunds  int64 `json:"supportRefunds"`
	SupportDisputes int64 `json:"supportDisputes"`
	NetSupport      int64 `json:"netSupport"`      // nicht steuerbare Einnahmen
	PaymentFees     int64 `json:"paymentFees"`     // Stripe-Zahlungsgebühren (the transactions' fees, ≥ 0 as an expense)
	StripeFees      int64 `json:"stripeFees"`      // separate Stripe-Gebühren (stripe_fee, ≥ 0 as an expense)
	Other           int64 `json:"other"`           // Sonstiges (gross)
	Payouts         int64 `json:"payouts"`         // Auszahlungen (Geldtransit, ≥ 0 as money out)
	Balance         int64 `json:"balance"`         // Saldo: income − expenses, without Geldtransit
	Count           int   `json:"count"`           // transactions
	OtherCurrencies int   `json:"otherCurrencies"` // transactions not in EUR (in the journal, not in the sums)
}

func (s *Summary) add(e *entry) {
	s.Count++
	if e.Currency != "eur" {
		s.OtherCurrencies++
		return
	}
	s.PaymentFees += e.Fee
	support := e.Category == CatSupport
	switch e.Kind {
	case KindIncome:
		if support {
			s.Support += e.Amount
		} else {
			s.Revenue += e.Amount
		}
	case KindRefund, KindRefundReversed:
		if support {
			s.SupportRefunds += e.Amount
		} else {
			s.RevenueRefunds += e.Amount
		}
	case KindDispute, KindDisputeReversal:
		if support {
			s.SupportDisputes += e.Amount
		} else {
			s.RevenueDisputes += e.Amount
		}
	case KindStripeFee:
		s.StripeFees -= e.Amount
	case KindPayout, KindPayoutReturned:
		s.Payouts -= e.Amount
	default:
		s.Other += e.Amount
	}
	s.finish()
}

func (s *Summary) finish() {
	s.NetRevenue = s.Revenue + s.RevenueRefunds + s.RevenueDisputes
	s.NetSupport = s.Support + s.SupportRefunds + s.SupportDisputes
	s.Balance = s.NetRevenue + s.NetSupport + s.Other - s.PaymentFees - s.StripeFees
}

// plus adds o's figures (for a year from its months).
func (s *Summary) plus(o *Summary) {
	s.Revenue += o.Revenue
	s.RevenueRefunds += o.RevenueRefunds
	s.RevenueDisputes += o.RevenueDisputes
	s.Support += o.Support
	s.SupportRefunds += o.SupportRefunds
	s.SupportDisputes += o.SupportDisputes
	s.PaymentFees += o.PaymentFees
	s.StripeFees += o.StripeFees
	s.Other += o.Other
	s.Payouts += o.Payouts
	s.Count += o.Count
	s.OtherCurrencies += o.OtherCurrencies
	s.finish()
}

// Kleinunternehmer limits (§ 19 Abs. 1 UStG, from 2025), in cents.
const (
	LimitPrevYear    int64 = 25_000_00
	LimitCurrentYear int64 = 100_000_00
	approachPercent        = 80
)

// Threshold states.
const (
	StateBelow       = "below"
	StateApproaching = "approaching"
	StateExceeded    = "exceeded"
)

// Check is one limit compared.
type Check struct {
	Name    string `json:"name"` // prev25k, cur25k, cur100k
	Year    int    `json:"year"`
	Amount  int64  `json:"amount"`
	Limit   int64  `json:"limit"`
	Percent int    `json:"percent"`
	State   string `json:"state"`
	Text    string `json:"text"`
}

// Status is the Kleinunternehmer status of a year as of a month.
type Status struct {
	Year     int     `json:"year"`
	YTD      int64   `json:"ytd"`      // Gesamtumsatz so far: net Umsatzerlöse, support excluded
	PrevYear int64   `json:"prevYear"` // the previous calendar year's
	Checks   []Check `json:"checks"`
	Note     string  `json:"note"`
}

func percentOf(v, limit int64) int {
	if limit <= 0 || v <= 0 {
		return 0
	}
	return int(v * 100 / limit)
}

func stateOf(v, limit int64) string {
	switch {
	case v > limit:
		return StateExceeded
	case v*100 >= limit*approachPercent:
		return StateApproaching
	}
	return StateBelow
}

// TaxAdviserNote is the one neutral sentence under the status.
const TaxAdviserNote = "Diese Übersicht ist keine Steuerberatung; ob die Kleinunternehmerregelung gilt, klärst du am besten mit deiner Steuerberatung."

func kleinunternehmer(year int, ytd, prev int64) *Status {
	st := &Status{Year: year, YTD: ytd, PrevYear: prev, Note: TaxAdviserNote}
	add := func(name string, y int, v, limit int64, texts [3]string) {
		c := Check{Name: name, Year: y, Amount: v, Limit: limit, Percent: percentOf(v, limit), State: stateOf(v, limit)}
		c.Text = map[string]string{StateBelow: texts[0], StateApproaching: texts[1], StateExceeded: texts[2]}[c.State]
		st.Checks = append(st.Checks, c)
	}
	add("prev25k", year-1, prev, LimitPrevYear, [3]string{
		fmt.Sprintf("Umsatz %d unter 25.000 €: die Vorjahresgrenze ist eingehalten.", year-1),
		fmt.Sprintf("Umsatz %d unter 25.000 €, aber nahe an der Grenze: die Vorjahresgrenze ist eingehalten.", year-1),
		fmt.Sprintf("Umsatz %d über 25.000 €: im Jahr %d gilt die Kleinunternehmerregelung nicht mehr.", year-1, year),
	})
	add("cur25k", year, ytd, LimitPrevYear, [3]string{
		fmt.Sprintf("Umsatz %d bisher unter 25.000 €.", year),
		fmt.Sprintf("Umsatz %d nähert sich 25.000 € (ab 80 %%): wird die Grenze überschritten, gilt im nächsten Jahr keine Kleinunternehmerregelung mehr.", year),
		fmt.Sprintf("Umsatz %d über 25.000 €: im nächsten Jahr keine Kleinunternehmerregelung mehr.", year),
	})
	add("cur100k", year, ytd, LimitCurrentYear, [3]string{
		fmt.Sprintf("Umsatz %d bisher unter 100.000 €.", year),
		fmt.Sprintf("Umsatz %d nähert sich 100.000 € (ab 80 %%): ab dem Umsatz, mit dem die Grenze überschritten wird, ist Umsatzsteuer fällig.", year),
		fmt.Sprintf("Umsatz %d über 100.000 €: ab dem Umsatz, mit dem die Grenze überschritten wird, ist Umsatzsteuer fällig.", year),
	})
	return st
}

// Notes under every summary.
const (
	NoteCash = "Zuflussprinzip (§ 11 EStG): die Daten sind die Buchungsdaten bei Stripe, nicht die Rechnungs- oder Auszahlungsdaten – im Zweifel mit der Steuerberatung abstimmen."
	NoteFees = "Einige Stripe-Gebühren (z. B. Billing, Radar) sind umsatzsteuerpflichtig; dafür schuldest du die Umsatzsteuer als Leistungsempfänger (Reverse Charge, § 13b UStG) – mit der monatlichen Steuerrechnung von Stripe abgleichen."
)

// ---- formatting ----

var monthNames = [...]string{"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"}

func monthKey(year, month int) string { return fmt.Sprintf("%04d-%02d", year, month) }

// monthTitle: "Oktober 2026".
func monthTitle(year, month int) string { return monthNames[month-1] + " " + strconv.Itoa(year) }

func date(t time.Time) string { return t.In(berlin).Format("02.01.2006") }

// decimal: cents as "1234,56" (CSV: no thousands separator, Excel reads it).
func decimal(cents int64) string {
	sign := ""
	if cents < 0 {
		sign, cents = "-", -cents
	}
	return fmt.Sprintf("%s%d,%02d", sign, cents/100, cents%100)
}

// euro: cents as "1.234,56 €" (the mail and the page).
func euro(cents int64) string {
	d := decimal(cents)
	sign := ""
	if strings.HasPrefix(d, "-") {
		sign, d = "-", d[1:]
	}
	whole, frac, _ := strings.Cut(d, ",")
	var b strings.Builder
	for i, r := range whole {
		if i > 0 && (len(whole)-i)%3 == 0 {
			b.WriteByte('.')
		}
		b.WriteRune(r)
	}
	return sign + b.String() + "," + frac + " €"
}

// cell keeps a spreadsheet from reading text as a formula: a first visible
// character of = + - @ | % (also their full-width forms), or a leading tab,
// line break or invisible character, gets a ' in front.
func cell(s string) string {
	if s == "" {
		return s
	}
	r, _ := utf8.DecodeRuneInString(s) // only the first character decides
	if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || unicode.IsControl(r) {
		return "'" + s // starts with something invisible: never pass it through as is
	}
	if strings.ContainsRune("=+-@|%＝＋－＠｜％", r) {
		return "'" + s
	}
	return s
}

// bom (U+FEFF) makes Excel read the CSV as UTF-8.
var bom = string(rune(0xFEFF))

// JournalHeader is the journal's first line.
var JournalHeader = []string{"Datum", "Beleg (Stripe-ID)", "Art", "Produkt", "Kategorie", "Brutto", "Gebühr", "Netto", "Währung",
	"Rechnungsnummer", "Verfügbar ab"}

func newCSV(b *bytes.Buffer) *csv.Writer {
	w := csv.NewWriter(b)
	w.Comma, w.UseCRLF = ';', true
	return w
}

// journalRows writes the entries without header.
func journalRows(w *csv.Writer, entries []*entry) {
	for _, e := range entries {
		_ = w.Write([]string{date(e.Created), cell(e.beleg()), cell(e.Kind), cell(e.Product), e.Category, decimal(e.Amount), decimal(e.Fee),
			decimal(e.Net), cell(strings.ToUpper(e.Currency)), cell(e.Invoice), date(e.AvailableOn)})
	}
}

// journalCSV is a whole journal: BOM, header, the entries.
func journalCSV(entries []*entry) []byte {
	var b bytes.Buffer
	b.WriteString(bom)
	w := newCSV(&b)
	_ = w.Write(JournalHeader)
	journalRows(w, entries)
	w.Flush()
	return b.Bytes()
}

// journalBody is a stored journal without BOM and header (to join months).
func journalBody(csvBytes []byte) []byte {
	b := bytes.TrimPrefix(csvBytes, []byte(bom))
	if i := bytes.Index(b, []byte("\r\n")); i >= 0 {
		return b[i+2:]
	}
	return nil
}

type summaryRow struct {
	Label string
	Value int64
}

// summaryRows: the figures of the summary, in order.
func summaryRows(s *Summary) []summaryRow {
	return []summaryRow{
		{"Umsatzerlöse (Leistungen), brutto", s.Revenue},
		{"  Erstattungen", s.RevenueRefunds},
		{"  Rückbuchungen (Saldo)", s.RevenueDisputes},
		{"Umsatzerlöse netto (Umsatz nach § 19 UStG)", s.NetRevenue},
		{"Nicht steuerbare Einnahmen (freiwillige Unterstützung), netto", s.NetSupport},
		{"Sonstiges", s.Other},
		{"Betriebsausgaben: Stripe-Zahlungsgebühren", s.PaymentFees},
		{"Betriebsausgaben: Stripe-Gebühren (separat)", s.StripeFees},
		{"Saldo (Einnahmen − Ausgaben, ohne Geldtransit)", s.Balance},
		{"Auszahlungen an das Bankkonto (Geldtransit)", s.Payouts},
	}
}

// summaryCSV: the period's figures next to the year's so far, then the
// Kleinunternehmer status and the notes.
func summaryCSV(period, ytd *Summary, st *Status) []byte {
	var b bytes.Buffer
	b.WriteString(bom)
	w := newCSV(&b)
	_ = w.Write([]string{"Kennzahl", period.Period, ytd.Period + " (Jahr bis dato)"})
	pr, yr := summaryRows(period), summaryRows(ytd)
	for i := range pr {
		_ = w.Write([]string{strings.TrimSpace(pr[i].Label), decimal(pr[i].Value), decimal(yr[i].Value)})
	}
	_ = w.Write([]string{"Transaktionen", strconv.Itoa(period.Count), strconv.Itoa(ytd.Count)})
	if period.OtherCurrencies > 0 || ytd.OtherCurrencies > 0 {
		_ = w.Write([]string{"Transaktionen in anderer Währung (nicht summiert)", strconv.Itoa(period.OtherCurrencies), strconv.Itoa(ytd.OtherCurrencies)})
	}
	_ = w.Write([]string{})
	if st != nil {
		_ = w.Write([]string{"Kleinunternehmerregelung (§ 19 UStG)", "Betrag", "Grenze", "Stand"})
		for _, c := range st.Checks {
			_ = w.Write([]string{c.Text, decimal(c.Amount), decimal(c.Limit), strconv.Itoa(c.Percent) + " %"})
		}
		_ = w.Write([]string{st.Note})
		_ = w.Write([]string{})
	}
	_ = w.Write([]string{NoteCash})
	_ = w.Write([]string{NoteFees})
	w.Flush()
	return b.Bytes()
}

// summaryText is the mail's plain-text summary.
func summaryText(title string, period, ytd *Summary, st *Status) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Buchhaltung %s (Stripe, alle Produkte des Kontos)\n\n", title)
	pr, yr := summaryRows(period), summaryRows(ytd)
	fmt.Fprintf(&b, "%s (in Klammern: Jahr bis dato)\n\n", title)
	for i := range pr {
		fmt.Fprintf(&b, "%s: %s (%s)\n", pr[i].Label, euro(pr[i].Value), euro(yr[i].Value))
	}
	fmt.Fprintf(&b, "Transaktionen: %d (%d)\n", period.Count, ytd.Count)
	if period.OtherCurrencies > 0 || ytd.OtherCurrencies > 0 {
		fmt.Fprintf(&b, "Transaktionen in anderer Währung (im Journal, nicht summiert): %d (Jahr: %d)\n", period.OtherCurrencies, ytd.OtherCurrencies)
	}
	if st != nil {
		fmt.Fprintf(&b, "\nKleinunternehmerregelung (§ 19 UStG)\n")
		fmt.Fprintf(&b, "Gesamtumsatz %d bis dato: %s (ohne freiwillige Unterstützung)\n", st.Year, euro(st.YTD))
		fmt.Fprintf(&b, "Gesamtumsatz %d: %s\n", st.Year-1, euro(st.PrevYear))
		for _, c := range st.Checks {
			fmt.Fprintf(&b, "- %s (%d %% von %s)\n", c.Text, c.Percent, euro(c.Limit))
		}
		fmt.Fprintf(&b, "%s\n", st.Note)
	}
	fmt.Fprintf(&b, "\n%s\n\n%s\n\n", NoteCash, NoteFees)
	b.WriteString("Anhänge: das Buchungsjournal des Monats und die Zusammenfassung des Jahres bis dato (CSV, Excel-tauglich).\n")
	b.WriteString("Dieselben Zahlen stehen im Admin-Bereich unter Buchhaltung (nur für den Owner).\n")
	return b.String()
}

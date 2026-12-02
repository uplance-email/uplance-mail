package davcore

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// The sealed summary of an ordinary card is its whole SummaryOf; a card at
// the field limits still gets one within MaxSummaryBytes, keeping its name.
func TestSealedSummaryBounded(t *testing.T) {
	card := func(extra string) string {
		return crlf("BEGIN:VCARD\nVERSION:3.0\nUID:x\nFN:" + strings.Repeat("Ä", 900) + "\nN:Bigg;Anna;;;\n" + extra + "END:VCARD\n")
	}
	small, _ := DecodeVCards([]byte(goldenCard))
	a, _ := json.Marshal(SummaryOf(small[0]))
	b, _ := json.Marshal(SealedSummaryOf(small[0]))
	if string(a) != string(b) {
		t.Fatalf("an ordinary card's summary was cut:\n%s\n%s", a, b)
	}
	var extra strings.Builder
	extra.WriteString("NOTE:" + strings.Repeat("n", 9000) + "\n")
	for i := 0; i < MaxContactList; i++ {
		n := strconv.Itoa(i)
		extra.WriteString("EMAIL:" + strings.Repeat("e", 200) + n + "@example.test\n")
		extra.WriteString("TEL:+49 30 " + n + "\n")
		extra.WriteString("ADR:;;" + strings.Repeat("s", 900) + ";Berlin;;10115;Germany\n")
		extra.WriteString("URL:https://example.test/" + strings.Repeat("u", 1500) + n + "\n")
		extra.WriteString("CATEGORIES:Group " + n + "\n")
	}
	cards, err := DecodeVCards([]byte(card(extra.String())))
	if err != nil || len(cards) != 1 || CheckCard(cards[0]) != nil {
		t.Fatalf("test card: %v %v", err, CheckCard(cards[0]))
	}
	s := SealedSummaryOf(cards[0])
	j, _ := json.Marshal(s)
	if len(j) > MaxSummaryBytes || s.Note != "" || s.GivenName != "Anna" || !strings.HasPrefix(s.FullName, "ÄÄ") {
		t.Fatalf("summary of a large card: %d bytes, note %d, name %q", len(j), len(s.Note), s.GivenName)
	}
}

// The sealed summary is plain JSON: '<', '>' and '&' stay one byte each
// (json.Marshal would write six), so a card full of them is neither
// inflated in storage nor cut sooner than an ordinary one.
func TestSummaryNotHTMLEscaped(t *testing.T) {
	cards, err := DecodeVCards([]byte(crlf("BEGIN:VCARD\nVERSION:3.0\nUID:x\nFN:" + strings.Repeat("<", 200) +
		"\nNOTE:" + strings.Repeat("<&>", 1500) + "\nEND:VCARD\n")))
	if err != nil || len(cards) != 1 || CheckCard(cards[0]) != nil {
		t.Fatalf("test card: %v", err)
	}
	s := SealedSummaryOf(cards[0])
	if s.Note == "" {
		t.Fatal("the note was cut: the size was measured with HTML escaping")
	}
	b, err := MarshalSummary(s)
	escaped := string(rune(92)) + "u003c" // what json.Marshal writes for '<'
	if err != nil || strings.Contains(string(b), escaped) || !strings.Contains(string(b), "<&>") ||
		strings.HasSuffix(string(b), "\n") || len(b) > MaxSummaryBytes {
		t.Fatalf("summary JSON (%d bytes): %v %.80s", len(b), err, b)
	}
	var back Summary
	if err := json.Unmarshal(b, &back); err != nil || back.FullName != s.FullName || back.Note != s.Note {
		t.Fatalf("round trip: %v", err)
	}
}

package outbound

import (
	"errors"
	"strings"
	"testing"

	"uplancemail/internal/submit"
)

// Sending to an internationalized address (UTF-8 local part, RFC 6531)
// needs SMTPUTF8, which outbound does not speak yet: the refusal says so
// instead of "malformed address". An IDN domain alone is fine (A-labels).
func TestRecipientInternational(t *testing.T) {
	var re *submit.RecipientError
	if _, err := normalizeRcpts([]string{"jörg@bücher.example"}); !errors.As(err, &re) ||
		!strings.Contains(re.Reason, "international addresses") {
		t.Errorf("UTF-8 local part: %v", err)
	}
	if _, err := normalizeRcpts([]string{"a b@example.test"}); !errors.As(err, &re) || re.Reason != "malformed address" {
		t.Errorf("malformed: %v", err)
	}
	if got, err := normalizeRcpts([]string{"Anna@Bücher.Example"}); err != nil || len(got) != 1 || got[0] != "Anna@xn--bcher-kva.example" {
		t.Errorf("IDN domain: %v %v", got, err)
	}
}

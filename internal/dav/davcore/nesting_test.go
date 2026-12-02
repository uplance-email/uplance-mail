package davcore

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckNesting(t *testing.T) {
	ok := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:a\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if err := CheckNesting([]byte(ok)); err != nil {
		t.Fatalf("normal calendar refused: %v", err)
	}
	// Many siblings are fine; depth is what costs.
	if err := CheckNesting([]byte(strings.Repeat("BEGIN:VEVENT\nEND:VEVENT\n", 5000))); err != nil {
		t.Fatalf("siblings refused: %v", err)
	}
	for name, deep := range map[string]string{
		"plain":      strings.Repeat("BEGIN:X\n", MaxNesting+1),
		"lower case": strings.Repeat("begin:x\r\n", MaxNesting+1),
		"parameters": strings.Repeat("BEGIN;A=1:X\n", MaxNesting+1),
		"folded":     strings.Repeat("BE\r\n GIN:X\r\n", MaxNesting+1),
		"no newline": strings.Repeat("BEGIN:X\n", MaxNesting) + "BEGIN:X",
	} {
		if err := CheckNesting([]byte(deep)); !errors.Is(err, ErrInvalidData) {
			t.Errorf("%s: deep nesting passed: %v", name, err)
		}
	}
	// The decoders refuse it before go-ical recurses (a 2 MiB object of
	// BEGIN lines cost about 150 MB).
	bomb := []byte(strings.Repeat("BEGIN:\n", 300000))
	if _, err := DecodeCal(bomb); !errors.Is(err, ErrInvalidData) {
		t.Fatalf("DecodeCal: %v", err)
	}
	if _, _, _, err := ParseICal(bomb, nil); !errors.Is(err, ErrInvalidData) {
		t.Fatalf("ParseICal: %v", err)
	}
	if _, _, err := ReadICS(bomb, &ImportResult{}); err == nil {
		t.Fatal("ReadICS accepted the bomb")
	}
}

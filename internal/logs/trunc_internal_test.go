package logs

import (
	"testing"
	"unicode/utf8"
)

// A truncated log field is still UTF-8: an internationalized sender (RFC
// 6531) is not cut in the middle of a character.
func TestTruncUTF8(t *testing.T) {
	s := "jörg@bücher.example"
	for n := 0; n <= len(s)+1; n++ {
		got := trunc(s, n)
		if !utf8.ValidString(got) || len(got) > n || (n >= len(s) && got != s) {
			t.Errorf("trunc(%q, %d) = %q", s, n, got)
		}
	}
	if got := trunc("jö", 2); got != "j" {
		t.Errorf("half a character kept: %q", got)
	}
}

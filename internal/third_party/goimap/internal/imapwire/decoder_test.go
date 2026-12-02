package imapwire_test

import (
	"bufio"
	"errors"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
	"uplancemail/internal/third_party/goimap/internal/imapwire"
)

func newTestDecoder(s string) *imapwire.Decoder {
	return imapwire.NewDecoder(bufio.NewReader(strings.NewReader(s)), imapwire.ConnSideServer)
}

func expectDecoderExpectError(t *testing.T, dec *imapwire.Decoder) {
	t.Helper()
	err := dec.Err()
	if err == nil {
		t.Fatal("decoder has no error")
	}
	var decErr *imapwire.DecoderExpectError
	if !errors.As(err, &decErr) {
		t.Fatalf("decoder error is %T (%v), want *DecoderExpectError", err, err)
	}
}

func TestExpectNumSetInvalid(t *testing.T) {
	dec := newTestDecoder("abc\r\n")

	var numSet imap.NumSet
	if dec.ExpectNumSet(imapwire.NumKindSeq, &numSet) {
		t.Fatal("ExpectNumSet accepted an invalid sequence-set")
	}
	expectDecoderExpectError(t, dec)
}

func TestExpectMailboxInvalidUTF7(t *testing.T) {
	dec := newTestDecoder("&\r\n")

	var name string
	if dec.ExpectMailbox(&name) {
		t.Fatal("ExpectMailbox accepted a name that is not modified UTF-7")
	}
	expectDecoderExpectError(t, dec)
}

// RFC 7162: a mod-sequence-value is at most 2^63-1.
func TestModSeqRange(t *testing.T) {
	var v uint64
	if dec := newTestDecoder("9223372036854775807 "); !dec.ModSeq(&v) || v != 1<<63-1 {
		t.Errorf("2^63-1: ok=false or %d", v)
	}
	if dec := newTestDecoder("9223372036854775808 "); dec.ModSeq(&v) {
		t.Error("2^63 accepted")
	}
}

func TestSkipCommand(t *testing.T) {
	// Non-synchronizing literals are skipped; the next command follows.
	dec := newTestDecoder(" TEXT {3+}\r\nabc TEXT {2+}\r\n{}\r\nNEXT\r\n")
	if !dec.SkipCommand(10) {
		t.Fatalf("SkipCommand: %v", dec.Err())
	}
	var rest string
	if !dec.ExpectAtom(&rest) || rest != "NEXT" {
		t.Errorf("after skip: %q, %v", rest, dec.Err())
	}

	// A synchronizing literal ends the command (no data follows it).
	dec = newTestDecoder(" TEXT {500}\r\nNEXT\r\n")
	if !dec.SkipCommand(10) {
		t.Fatalf("SkipCommand: %v", dec.Err())
	}
	if !dec.ExpectAtom(&rest) || rest != "NEXT" {
		t.Errorf("after sync literal: %q, %v", rest, dec.Err())
	}

	// A large non-synchronizing literal is not read.
	dec = newTestDecoder(" TEXT {99999999999999999999+}\r\nx")
	if dec.SkipCommand(10) {
		t.Error("large literal skipped")
	}
}

package imapserver

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
)

// failAfter serves s, then fails: reading past s means the extraction did
// not stop at the end of its partial range.
type failAfter struct{ r io.Reader }

func (f *failAfter) Read(b []byte) (int, error) {
	n, err := f.r.Read(b)
	if err == io.EOF {
		return n, errors.New("read past the partial range")
	}
	return n, err
}

func TestExtractBodySectionPartialStopsReading(t *testing.T) {
	msg := "Subject: x\r\n\r\nhello" + strings.Repeat("y", 1<<20)
	item := &imap.FetchItemBodySection{Specifier: imap.PartSpecifierText, Partial: &imap.SectionPartial{Offset: 0, Size: 5}}
	// The reader fails at the end, so only a stopped copy succeeds.
	if got := string(ExtractBodySection(&failAfter{strings.NewReader(msg)}, item)); got != "hello" {
		t.Fatalf("got %q, want %q", got, "hello")
	}
}

func bodyStructureDepth(bs imap.BodyStructure) int {
	switch bs := bs.(type) {
	case *imap.BodyStructureMultiPart:
		d := 0
		for _, c := range bs.Children {
			d = max(d, bodyStructureDepth(c))
		}
		return d + 1
	case *imap.BodyStructureSinglePart:
		if bs.MessageRFC822 != nil {
			return bodyStructureDepth(bs.MessageRFC822.BodyStructure) + 1
		}
	}
	return 1
}

func bodyStructureParts(bs imap.BodyStructure) int {
	n := 1
	switch bs := bs.(type) {
	case *imap.BodyStructureMultiPart:
		for _, c := range bs.Children {
			n += bodyStructureParts(c)
		}
	case *imap.BodyStructureSinglePart:
		if bs.MessageRFC822 != nil {
			n += bodyStructureParts(bs.MessageRFC822.BodyStructure)
		}
	}
	return n
}

func TestExtractBodyStructureDepthLimit(t *testing.T) {
	msg := "Content-Type: text/plain\r\n\r\nline1\r\nline2\r\n"
	for i := 0; i < 100; i++ {
		msg = "Content-Type: message/rfc822\r\n\r\n" + msg
	}
	bs := ExtractBodyStructure(strings.NewReader(msg))
	if d := bodyStructureDepth(bs); d > maxBodyStructureDepth+1 {
		t.Errorf("depth %d, want at most %d", d, maxBodyStructureDepth+1)
	}
	// Sizes still cover the whole nested body.
	sp := bs.(*imap.BodyStructureSinglePart)
	if want := len(msg) - len("Content-Type: message/rfc822\r\n\r\n"); int(sp.Size) != want {
		t.Errorf("size %d, want %d", sp.Size, want)
	}
	if want := int64(strings.Count(msg, "\n") - 2); sp.MessageRFC822.NumLines != want {
		t.Errorf("lines %d, want %d", sp.MessageRFC822.NumLines, want)
	}
}

func TestExtractBodyStructurePartLimit(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("Content-Type: multipart/mixed; boundary=b\r\n\r\n")
	for i := 0; i < 2000; i++ {
		sb.WriteString("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n")
	}
	sb.WriteString("--b--\r\n")
	bs := ExtractBodyStructure(strings.NewReader(sb.String()))
	if n := bodyStructureParts(bs); n > maxBodyStructureParts {
		t.Errorf("%d parts, want at most %d", n, maxBodyStructureParts)
	}
}

package imapserver

import (
	"bufio"
	"bytes"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
	"uplancemail/internal/third_party/goimap/internal/imapwire"
)

// uplancemail: malformed structures must never reach the writer as an empty
// multipart, which panics and drops the connection.
func TestMalformedBodyStructure(t *testing.T) {
	const body = "line one\r\nline two\r\n"
	cases := map[string]struct {
		msg      string
		wantPart string // BODY[1]
	}{
		"multipart without boundary": {
			"Content-Type: multipart/mixed\r\n\r\n" + body, body,
		},
		"boundary never present": {
			"Content-Type: multipart/mixed; boundary=XYZ\r\n\r\n" + body, body,
		},
		"empty multipart": {
			"Content-Type: multipart/mixed; boundary=XYZ\r\n\r\n", "",
		},
		"only the closing delimiter": {
			"Content-Type: multipart/mixed; boundary=XYZ\r\n\r\n--XYZ--\r\n", "--XYZ--\r\n",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			bs, ok := ExtractBodyStructure(strings.NewReader(c.msg)).(*imap.BodyStructureSinglePart)
			if !ok || bs.Type != "text" || bs.Subtype != "plain" {
				t.Fatalf("BODYSTRUCTURE = %#v", bs)
			}
			if int(bs.Size) != len(c.wantPart) {
				t.Errorf("size = %d, want %d", bs.Size, len(c.wantPart))
			}
			if _, has := bs.Params["boundary"]; has {
				t.Errorf("params = %v", bs.Params)
			}
			writeStructure(t, bs)
			for _, part := range [][]int{{1}, nil} {
				item := &imap.FetchItemBodySection{Part: part, Specifier: imap.PartSpecifierText}
				if part != nil {
					item.Specifier = imap.PartSpecifierNone
				}
				if got := string(ExtractBodySection(strings.NewReader(c.msg), item)); got != c.wantPart {
					t.Errorf("BODY[%v] = %q, want %q", part, got, c.wantPart)
				}
			}
			mime := ExtractBodySection(strings.NewReader(c.msg), &imap.FetchItemBodySection{Part: []int{1}, Specifier: imap.PartSpecifierMIME})
			if !bytes.Contains(mime, []byte("Content-Type")) {
				t.Errorf("BODY[1.MIME] = %q", mime)
			}
			if got := ExtractBodySection(strings.NewReader(c.msg), &imap.FetchItemBodySection{Part: []int{2}}); len(got) != 0 {
				t.Errorf("BODY[2] = %q", got)
			}
			ExtractBinarySectionSize(strings.NewReader(c.msg), &imap.FetchItemBinarySectionSize{Part: []int{1}})
		})
	}
}

func TestMalformedNestedStructure(t *testing.T) {
	// A message/rfc822 part with no body at all, next to a nested multipart
	// without a boundary.
	msg := "Content-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: message/rfc822\r\n\r\n" +
		"\r\n--b\r\nContent-Type: multipart/alternative\r\n\r\nhidden text\r\n" +
		"--b--\r\n"
	mp, ok := ExtractBodyStructure(strings.NewReader(msg)).(*imap.BodyStructureMultiPart)
	if !ok || len(mp.Children) != 2 {
		t.Fatalf("BODYSTRUCTURE = %#v", mp)
	}
	rfc := mp.Children[0].(*imap.BodyStructureSinglePart)
	if rfc.MessageRFC822 == nil {
		t.Fatalf("child 1 = %#v", rfc)
	}
	if inner := rfc.MessageRFC822.BodyStructure.(*imap.BodyStructureSinglePart); inner.Type != "text" || inner.Subtype != "plain" {
		t.Errorf("empty rfc822 body = %#v", inner)
	}
	if alt := mp.Children[1].(*imap.BodyStructureSinglePart); alt.Type != "text" {
		t.Errorf("child 2 = %#v", alt)
	}
	writeStructure(t, mp)
	if got := string(ExtractBodySection(strings.NewReader(msg), &imap.FetchItemBodySection{Part: []int{2, 1}})); got != "hidden text" {
		t.Errorf("BODY[2.1] = %q", got)
	}
	if got := ExtractBodySection(strings.NewReader(msg), &imap.FetchItemBodySection{Part: []int{1}, Specifier: imap.PartSpecifierHeader}); got == nil {
		t.Errorf("BODY[1.HEADER] = nil")
	}
	for _, p := range [][]int{{1, 1}, {1, 2, 3}, {3}} {
		ExtractBodySection(strings.NewReader(msg), &imap.FetchItemBodySection{Part: p})
		ExtractBinarySection(strings.NewReader(msg), &imap.FetchItemBinarySection{Part: p})
	}
}

func TestEmptyMultiPartWritten(t *testing.T) {
	writeStructure(t, &imap.BodyStructureMultiPart{Subtype: "mixed", Extended: &imap.BodyStructureMultiPartExt{}})
}

func writeStructure(t *testing.T, bs imap.BodyStructure) {
	t.Helper()
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	enc := imapwire.NewEncoder(bw, imapwire.ConnSideServer)
	writeBodyStructure(enc, bs, true)
	writeBodyStructure(enc, bs, false)
	bw.Flush()
	if buf.Len() == 0 {
		t.Fatal("nothing written")
	}
}

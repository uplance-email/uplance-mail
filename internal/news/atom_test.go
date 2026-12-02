package news

import (
	"encoding/xml"
	"testing"
	"time"
)

// The feed and entry IDs stay those of the mail server's host when the web
// app moves (here from mail.uplance.cloud to uplance.email); the links
// follow the public URL.
func TestAtomIDsStableAcrossMove(t *testing.T) {
	pub := time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC)
	ps := []PublicPost{{ID: 7, Title: "Hallo", Body: "Text", PublishedAt: pub, UpdatedAt: pub}}
	before, err := atomDocument("https://mail.uplance.cloud", "mail.uplance.cloud", ps, pub)
	if err != nil {
		t.Fatal(err)
	}
	after, err := atomDocument("https://uplance.email/", "mail.uplance.cloud.", ps, pub)
	if err != nil {
		t.Fatal(err)
	}
	type feed struct {
		ID    string `xml:"id"`
		Links []struct {
			Href string `xml:"href,attr"`
		} `xml:"link"`
		Entries []struct {
			ID string `xml:"id"`
		} `xml:"entry"`
	}
	var b, a feed
	if xml.Unmarshal(before, &b) != nil || xml.Unmarshal(after, &a) != nil || len(a.Entries) != 1 || len(b.Entries) != 1 {
		t.Fatalf("parse:\n%s\n%s", before, after)
	}
	if b.ID != "https://mail.uplance.cloud/news.atom" || a.ID != b.ID {
		t.Errorf("feed id %q -> %q", b.ID, a.ID)
	}
	if want := "tag:mail.uplance.cloud,2026-03-04:news/7"; b.Entries[0].ID != want || a.Entries[0].ID != want {
		t.Errorf("entry id %q -> %q, want %q", b.Entries[0].ID, a.Entries[0].ID, want)
	}
	if len(a.Links) == 0 || a.Links[0].Href != "https://uplance.email/news.atom" {
		t.Errorf("self link after the move: %+v", a.Links)
	}
}

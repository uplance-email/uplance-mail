package news

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The Atom feed (RFC 4287) of the homepage posts at /news.atom. Text is
// type="text"; encoding/xml escapes it.

type atomFeed struct {
	XMLName xml.Name    `xml:"http://www.w3.org/2005/Atom feed"`
	ID      string      `xml:"id"`
	Title   string      `xml:"title"`
	Updated string      `xml:"updated"`
	Author  atomPerson  `xml:"author"`
	Links   []atomLink  `xml:"link"`
	Entries []atomEntry `xml:"entry"`
}

type atomPerson struct {
	Name string `xml:"name"`
}

type atomLink struct {
	Rel  string `xml:"rel,attr,omitempty"`
	Type string `xml:"type,attr,omitempty"`
	Href string `xml:"href,attr"`
}

type atomText struct {
	Type string `xml:"type,attr"`
	Text string `xml:",chardata"`
}

type atomEntry struct {
	ID        string     `xml:"id"`
	Title     atomText   `xml:"title"`
	Updated   string     `xml:"updated"`
	Published string     `xml:"published"`
	Links     []atomLink `xml:"link"`
	Content   atomText   `xml:"content"`
}

func (s *service) getAtom(w http.ResponseWriter, r *http.Request) error {
	// The feed is a document of its own, never a page of ours.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox; frame-ancestors 'none'")
	return s.serveCached(w, r, "atom", "application/atom+xml; charset=utf-8", func(ctx context.Context) ([]byte, error) {
		ps, err := s.homePosts(ctx, FeedCount)
		if err != nil {
			return nil, err
		}
		return atomDocument(s.a.Cfg.PublicURL, s.a.Cfg.Hostname, ps, s.now())
	})
}

// atomDocument renders the feed. Links point at base (the public URL); the
// feed and entry IDs are built from idHost, the mail server's hostname
// (mail.uplance.cloud), which does not change when the web app moves: a
// feed reader keys read state on them, so new IDs would show every post as
// new again. They are the IDs the feed had while the web app was on that
// host.
func atomDocument(base, idHost string, ps []PublicPost, now time.Time) ([]byte, error) {
	base = strings.TrimSuffix(base, "/")
	if base == "" {
		base = "http://localhost"
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(idHost), "."))
	if host == "" {
		host = "localhost"
		if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	}
	f := atomFeed{ID: "https://" + host + "/news.atom", Title: "Uplance Mail · News", Author: atomPerson{Name: "Uplance Mail"},
		Links: []atomLink{{Rel: "self", Type: "application/atom+xml", Href: base + "/news.atom"}, {Rel: "alternate", Type: "text/html", Href: base + "/"}}}
	updated := time.Unix(0, 0).UTC()
	for _, p := range ps {
		if p.UpdatedAt.After(updated) {
			updated = p.UpdatedAt
		}
		title := p.Title
		if title == "" {
			title = clipRunes(strings.SplitN(p.Body, "\n", 2)[0], 80)
		}
		href := base + "/"
		if p.Link != "" {
			href = p.Link
		}
		f.Entries = append(f.Entries, atomEntry{
			ID:        "tag:" + host + "," + p.PublishedAt.Format("2006-01-02") + ":news/" + strconv.FormatInt(p.ID, 10),
			Title:     atomText{Type: "text", Text: title},
			Updated:   p.UpdatedAt.UTC().Format(time.RFC3339),
			Published: p.PublishedAt.UTC().Format(time.RFC3339),
			Links:     []atomLink{{Rel: "alternate", Href: href}},
			Content:   atomText{Type: "text", Text: p.Body},
		})
	}
	if len(ps) == 0 {
		updated = now.UTC().Truncate(time.Hour)
	}
	f.Updated = updated.Format(time.RFC3339)
	b, err := xml.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), b...), nil
}

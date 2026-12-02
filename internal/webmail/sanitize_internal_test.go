package webmail

import (
	"reflect"
	"strings"
	"testing"
)

func noCID(string) ([]byte, string, bool) { return nil, "", false }

func TestSanitizeTrackersAndPlaceholders(t *testing.T) {
	in := `<p>Hi</p>
<img src="https://cdn.shop.test/hero.jpg" width="600" alt="hero">
<img src="https://cdn.shop.test/logo.png?a=1&amp;b=2">
<img src=" https://cdn.shop.test/hero.jpg " alt="again">
<img src="https://cdn.shop.test/p.gif" width="1" height="1">
<img src="https://cdn.shop.test/q.gif" style="display: none">
<img src="https://www.google-analytics.com/collect?v=1&amp;tid=UA-1">
<img src="https://news.list-manage.com/track/open.php?u=1">
<img src="https://u123.ct.sendgrid.net/wf/open?upn=x">
<a href="https://shop.test/item?id=42&amp;utm_source=mail&amp;utm_campaign=x&amp;mc_eid=abc#top">item</a>
<a href="https://shop.test/?gclid=1&amp;_hsenc=2&amp;igshid=3">home</a>
<a href="mailto:hi@shop.test?subject=utm_source">mail</a>`

	shown := sanitizeHTML(in, noCID)
	if shown.BlockedImages != 3 {
		t.Errorf("blocked = %d, want 3 (trackers are dropped, not counted)", shown.BlockedImages)
	}
	// The frame never gets a remote or proxy URL: placeholders that name
	// the index of their URL (each URL once, unescaped).
	if want := []string{"https://cdn.shop.test/hero.jpg", "https://cdn.shop.test/logo.png?a=1&b=2"}; !reflect.DeepEqual(shown.RemoteURLs, want) {
		t.Errorf("remote urls = %q, want %q", shown.RemoteURLs, want)
	}
	if strings.Contains(shown.HTML, "cdn.shop.test") || strings.Contains(shown.HTML, "/api/proxy") || strings.Contains(shown.HTML, "src=") {
		t.Errorf("remote image URL in the HTML: %s", shown.HTML)
	}
	for _, want := range []string{`<img data-remote="0" width="600" alt="hero">`, `<img data-remote="1">`, `<img data-remote="0" alt="again">`} {
		if !strings.Contains(shown.HTML, want) {
			t.Errorf("output lacks %s:\n%s", want, shown.HTML)
		}
	}
	for _, bad := range []string{"p.gif", "q.gif", "google-analytics", "list-manage", "sendgrid", `src="https://`, "utm_campaign", "utm_source=mail", "mc_eid", "gclid", "_hsenc", "igshid"} {
		if strings.Contains(shown.HTML, bad) {
			t.Errorf("output still contains %q:\n%s", bad, shown.HTML)
		}
	}
	for _, good := range []string{`href="https://shop.test/item?id=42#top"`, `href="https://shop.test/"`, "mailto:hi@shop.test?subject=utm_source"} {
		if !strings.Contains(shown.HTML, good) {
			t.Errorf("output lacks %q:\n%s", good, shown.HTML)
		}
	}
}

func TestStripTracking(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.test/x?utm_medium=e":       "https://a.test/x",
		"https://a.test/x?a=1&fbclid=z&b=2":   "https://a.test/x?a=1&b=2",
		"https://a.test/x?UTM_Source=1&a=%20": "https://a.test/x?a=%20",
		"http://a.test/":                      "http://a.test/",
		"ftp://a.test/?utm_x=1":               "ftp://a.test/?utm_x=1",
	} {
		if got := stripTracking(in); got != want {
			t.Errorf("stripTracking(%q) = %q, want %q", in, got, want)
		}
	}
}

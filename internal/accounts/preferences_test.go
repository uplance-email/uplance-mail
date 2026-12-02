package accounts_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestWebPreferencesEffectsUndo(t *testing.T) {
	env, _ := start(t)
	env.User("alice@uplance.test", pw)
	c := env.Login("alice@uplance.test", pw)

	var prefs struct {
		UndoSendSeconds  int
		ConversationView bool
		Effects          string
	}
	if c.Get("/api/settings/preferences", &prefs); prefs.UndoSendSeconds != 10 || !prefs.ConversationView || prefs.Effects != "" {
		t.Fatalf("defaults: %+v", prefs)
	}
	for _, v := range []string{"automatic", "christmas", "newyear", "winter", "spring", "summer", "autumn", "halloween", "stars", "off"} {
		if st := c.Put("/api/settings/preferences", map[string]any{"effects": v}, &prefs); st != http.StatusOK || prefs.Effects != v {
			t.Errorf("effects %s: %d %+v", v, st, prefs)
		}
	}
	for _, body := range []map[string]any{{"effects": "disco"}, {"effects": "auto"}, {"undoSendSeconds": 15}, {"undoSendSeconds": -1}} {
		if st := c.Do(http.MethodPut, "/api/settings/preferences", body, nil, nil); st != http.StatusUnprocessableEntity {
			t.Errorf("%v accepted: %d", body, st)
		}
	}
	if st := c.Put("/api/settings/preferences", map[string]any{"undoSendSeconds": 0, "conversationView": false}, &prefs); st != http.StatusOK ||
		prefs.UndoSendSeconds != 0 || prefs.ConversationView || prefs.Effects != "off" {
		t.Errorf("undo off: %d %+v", st, prefs)
	}
}

// web.language: "" (automatic, the default), "de" or "en"; nothing else.
func TestWebPreferencesLanguage(t *testing.T) {
	env, _ := start(t)
	env.User("alice@uplance.test", pw)
	c := env.Login("alice@uplance.test", pw)

	var prefs struct {
		Language string
		Effects  string
	}
	if c.Get("/api/settings/preferences", &prefs); prefs.Language != "" {
		t.Fatalf("default language: %q", prefs.Language)
	}
	for _, v := range []string{"de", "en", ""} {
		if st := c.Put("/api/settings/preferences", map[string]any{"language": v}, &prefs); st != http.StatusOK || prefs.Language != v {
			t.Errorf("language %q: %d %+v", v, st, prefs)
		}
	}
	for _, v := range []any{"fr", "DE", "auto", "automatic", 1} {
		if st := c.Do(http.MethodPut, "/api/settings/preferences", map[string]any{"language": v}, nil, nil); st != http.StatusUnprocessableEntity &&
			st != http.StatusBadRequest {
			t.Errorf("language %v accepted: %d", v, st)
		}
	}
	// Other preferences leave it alone.
	if st := c.Put("/api/settings/preferences", map[string]any{"language": "en"}, &prefs); st != http.StatusOK {
		t.Fatalf("en: %d", st)
	}
	if st := c.Put("/api/settings/preferences", map[string]any{"effects": "off"}, &prefs); st != http.StatusOK || prefs.Language != "en" || prefs.Effects != "off" {
		t.Errorf("after effects: %d %+v", st, prefs)
	}
}

func TestRichSignatureSanitized(t *testing.T) {
	env, _ := start(t)
	env.User("alice@uplance.test", pw)
	c := env.Login("alice@uplance.test", pw)
	var sig struct{ HTML, Text string }
	html := `<p><b>Alice</b> <i>Weber</i><br>Uplance</p><ul><li>one</li></ul>` +
		`<a href="https://uplance.cloud" onclick="x()">site</a><a href="javascript:alert(1)">bad</a>` +
		`<img src="https://tracker.test/logo.png"><img src="data:image/png;base64,AAAA"><span style="color:red">x</span><script>alert(1)</script>`
	if st := c.Post("/api/settings/signatures", map[string]any{"name": "Rich", "html": html}, &sig); st != http.StatusCreated {
		t.Fatalf("save: %d", st)
	}
	for _, bad := range []string{"<img", "script", "onclick", "javascript:", "style="} {
		if strings.Contains(sig.HTML, bad) {
			t.Errorf("%q kept: %s", bad, sig.HTML)
		}
	}
	for _, good := range []string{"<b>Alice</b>", "<i>Weber</i>", "<br", "<li>one</li>", `href="https://uplance.cloud"`} {
		if !strings.Contains(sig.HTML, good) {
			t.Errorf("%q lost: %s", good, sig.HTML)
		}
	}
	if !strings.Contains(sig.Text, "Alice Weber") || !strings.Contains(sig.Text, "\nUplance") {
		t.Errorf("derived text: %q", sig.Text)
	}
	// A text version sent along wins.
	if st := c.Post("/api/settings/signatures", map[string]any{"name": "Both", "html": "<b>A</b>", "text": "A\n(plain)"}, &sig); st != http.StatusCreated || sig.Text != "A\n(plain)" {
		t.Errorf("explicit text: %d %+v", st, sig)
	}
}

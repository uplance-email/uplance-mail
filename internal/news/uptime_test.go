package news_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/news"
)

const upURL = "https://status.example.test/api/v1/status/mail-page"

type pubUptime struct {
	Uptime *struct {
		State    string `json:"state"`
		Source   string `json:"source"`
		PageURL  string `json:"pageUrl"`
		Stale    bool   `json:"stale"`
		Monitors []struct {
			Name      string   `json:"name"`
			State     string   `json:"state"`
			Uptime90d *float64 `json:"uptime90d"`
			LatencyMs *int     `json:"latencyMs"`
		} `json:"monitors"`
	} `json:"uptime"`
}

func upFixture(t *testing.T, url string, answer func(w http.ResponseWriter)) *fixture {
	t.Helper()
	f := setup(t, map[string]string{news.EnvUptimeURL: url})
	f.fake.byCall = func(c call, w http.ResponseWriter) bool {
		if c.Host != "status.example.test" {
			return false
		}
		answer(w)
		return true
	}
	return f
}

func publicUptime(t *testing.T, f *fixture) pubUptime {
	t.Helper()
	var st pubUptime
	if code := f.anon.Get("/api/public/status", &st); code != http.StatusOK {
		t.Fatalf("public status: %d", code)
	}
	return st
}

const goodAnswer = `{"page":{"name":"Mail","url":"https://status.example.test/s/mail-page"},
 "status":{"indicator":"operational","description":"All systems operational"},
 "monitors":[
  {"id":"a","name":"Web app & API","group":"Uplance Mail","status":"UP","uptime90d":99.999,"latencyMs":15},
  {"id":"b","name":"IMAP","status":"DOWN","uptime90d":97.5,"latencyMs":5}
 ],"incidents":[],"maintenance":[]}`

func TestUptimeShownOnPublicStatus(t *testing.T) {
	f := upFixture(t, upURL, func(w http.ResponseWriter) { fmt.Fprint(w, goodAnswer) })
	if st := publicUptime(t, f); st.Uptime != nil {
		t.Fatal("uptime before the first fetch should be null")
	}
	news.FetchUptime()
	st := publicUptime(t, f)
	u := st.Uptime
	if u == nil {
		t.Fatal("no uptime after a fetch (cache not dropped?)")
	}
	if u.Source != "status.example.test" || u.PageURL != "https://status.example.test/s/mail-page" || u.Stale {
		t.Fatalf("summary: %+v", u)
	}
	// One monitor down: "operational" from the summary is not believed.
	if u.State != "degraded" || len(u.Monitors) != 2 {
		t.Fatalf("state %q, %d monitors", u.State, len(u.Monitors))
	}
	m := u.Monitors[0]
	if m.Name != "Web app & API" || m.State != "up" || m.Uptime90d == nil || *m.Uptime90d != 99.99 || m.LatencyMs == nil || *m.LatencyMs != 15 {
		t.Fatalf("monitor 0: %+v (uptime is floored, never rounded up)", m)
	}
	if u.Monitors[1].State != "down" {
		t.Fatalf("monitor 1: %+v", u.Monitors[1])
	}
	// Nothing the monitor sent beyond the checked fields reaches the page.
	var raw map[string]any
	f.anon.Get("/api/public/status", &raw)
	b := fmt.Sprint(raw["uptime"])
	if strings.Contains(b, "Uplance Mail") || strings.Contains(b, "description") {
		t.Fatalf("unchecked field passed through: %s", b)
	}
}

func TestUptimeSanitizesHostileAnswer(t *testing.T) {
	long := strings.Repeat("x", 500)
	var mons []string
	for i := 0; i < 30; i++ {
		mons = append(mons, fmt.Sprintf(`{"name":"m%d","status":"UP","uptime90d":100}`, i))
	}
	body := `{"page":{"url":"https://evil.example/phish"},"status":{"indicator":"operational"},"monitors":[
	 {"name":"bad\u0000na\u202eme\nline <b>x</b>","status":"<script>","uptime90d":250,"latencyMs":-4},
	 {"name":"` + long + `","status":"UP","uptime90d":-1,"latencyMs":1e12},
	 {"name":"   ","status":"UP"},` + strings.Join(mons, ",") + `]}`
	f := upFixture(t, upURL, func(w http.ResponseWriter) { fmt.Fprint(w, body) })
	news.FetchUptime()
	u := publicUptime(t, f).Uptime
	if u == nil {
		t.Fatal("no uptime")
	}
	if u.PageURL != "" {
		t.Fatalf("page link to another host kept: %q", u.PageURL)
	}
	if len(u.Monitors) != 20 {
		t.Fatalf("%d monitors, want the cap of 20 (blank names dropped)", len(u.Monitors))
	}
	m0 := u.Monitors[0]
	if strings.ContainsAny(m0.Name, "\x00\n\u202e") || m0.State != "pending" || m0.Uptime90d != nil || m0.LatencyMs != nil {
		t.Fatalf("monitor 0 not cleaned: %+v", m0)
	}
	if n := len([]rune(u.Monitors[1].Name)); n > 81 || u.Monitors[1].Uptime90d != nil || u.Monitors[1].LatencyMs != nil {
		t.Fatalf("monitor 1 not clipped: %d runes, %+v", n, u.Monitors[1])
	}
}

func TestUptimeStaleAndErrors(t *testing.T) {
	failing := false
	f := upFixture(t, upURL, func(w http.ResponseWriter) {
		if failing {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, goodAnswer)
	})
	news.FetchUptime()
	failing = true
	news.FetchUptime() // the last good answer stays
	if u := publicUptime(t, f).Uptime; u == nil || u.Stale || u.Monitors[0].State != "up" {
		t.Fatalf("a failed fetch should keep the last answer: %+v", u)
	}
	var adm struct {
		Uptime struct {
			Configured, Valid, OK bool
			Error                 string
			Source                string
		} `json:"uptime"`
	}
	f.admin.Get("/api/admin/status", &adm)
	if !adm.Uptime.Configured || !adm.Uptime.Valid || adm.Uptime.Error == "" || adm.Uptime.Source != "status.example.test" {
		t.Fatalf("admin state after a failure: %+v", adm.Uptime)
	}
	publicUptime(t, f) // cache the fresh answer
	news.AgeUptime(11 * time.Minute)
	news.FetchUptime() // fails again: the cached fresh answer must go
	u := publicUptime(t, f).Uptime
	if u == nil || !u.Stale || u.State != "unknown" || u.Monitors[0].State != "unknown" || u.Monitors[0].LatencyMs != nil {
		t.Fatalf("an old answer should be stale: %+v", u)
	}
	if u.Monitors[0].Uptime90d == nil {
		t.Fatal("the 90-day figure stays, only the live state is unknown")
	}
	f.admin.Get("/api/admin/status", &adm)
	if adm.Uptime.OK {
		t.Fatal("admin: stale answer reported OK")
	}
	// The monitor answers again with the same content: fresh at once.
	failing = false
	news.FetchUptime()
	if u := publicUptime(t, f).Uptime; u == nil || u.Stale || u.Monitors[0].State != "up" {
		t.Fatalf("a fresh answer after a stale one should show at once: %+v", u)
	}
}

func TestUptimeEmptyAnswerKeepsLast(t *testing.T) {
	body := goodAnswer
	f := upFixture(t, upURL, func(w http.ResponseWriter) { fmt.Fprint(w, body) })
	news.FetchUptime()
	for _, empty := range []string{``, `null`, `{}`, `{"monitors":[]}`, `{"monitors":[{"name":"  "}]}`} {
		body = empty
		news.FetchUptime()
		if u := publicUptime(t, f).Uptime; u == nil || len(u.Monitors) != 2 {
			t.Fatalf("%q replaced the last good answer: %+v", empty, u)
		}
		var adm struct {
			Uptime struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			} `json:"uptime"`
		}
		f.admin.Get("/api/admin/status", &adm)
		if adm.Uptime.OK || adm.Uptime.Error == "" {
			t.Fatalf("%q: admin should report a failed fetch: %+v", empty, adm.Uptime)
		}
	}
}

func TestUptimeNumbersAndMarks(t *testing.T) {
	zalgo := "W" + strings.Repeat("̶́", 30) + "eb"
	body := `{"status":{"indicator":"operational"},"monitors":[
	 {"name":"a","status":"UP","uptime90d":70.1},{"name":"b","status":"UP","uptime90d":0.29},
	 {"name":"c","status":"UP","uptime90d":99.999},{"name":"` + zalgo + `","status":"UP","uptime90d":100}]}`
	f := upFixture(t, upURL, func(w http.ResponseWriter) { fmt.Fprint(w, body) })
	news.FetchUptime()
	u := publicUptime(t, f).Uptime
	if u == nil || len(u.Monitors) != 4 {
		t.Fatalf("uptime: %+v", u)
	}
	for i, want := range []float64{70.1, 0.29, 99.99, 100} {
		if got := u.Monitors[i].Uptime90d; got == nil || *got != want {
			t.Fatalf("monitor %d: uptime %v, want %v", i, got, want)
		}
	}
	if n := len([]rune(u.Monitors[3].Name)); n != 5 {
		t.Fatalf("stacked marks kept: %d runes in %q", n, u.Monitors[3].Name)
	}
}

func TestUptimeRejectsBadURL(t *testing.T) {
	for _, bad := range []string{"http://status.example.test/x", "https://user:pw@status.example.test/x", "file:///etc/passwd", "https:///nohost"} {
		f := upFixture(t, bad, func(w http.ResponseWriter) { fmt.Fprint(w, goodAnswer) })
		news.FetchUptime()
		if u := publicUptime(t, f).Uptime; u != nil {
			t.Fatalf("%q: fetched anyway", bad)
		}
		var adm struct {
			Uptime struct{ Configured, Valid bool } `json:"uptime"`
		}
		f.admin.Get("/api/admin/status", &adm)
		if !adm.Uptime.Configured || adm.Uptime.Valid {
			t.Fatalf("%q: admin state %+v", bad, adm.Uptime)
		}
		if strings.Contains(f.logs.String(), "pw@") {
			t.Fatalf("%q: URL with credentials logged", bad)
		}
	}
}

func TestUptimeOffWithoutEnv(t *testing.T) {
	f := setup(t, map[string]string{})
	news.FetchUptime()
	if u := publicUptime(t, f).Uptime; u != nil {
		t.Fatal("uptime without configuration")
	}
	if c := f.fake.take(); len(c) != 0 {
		t.Fatalf("calls without configuration: %+v", c)
	}
}

package dav_test

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/dav"
)

// logBuffer collects the job's log (safe for the server's goroutines).
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (s *sealedEnv) captureSealLog() *logBuffer {
	buf := &logBuffer{}
	dav.SetSealLog(s.env.App, slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return buf
}

func (s *sealedEnv) sealOn(t *testing.T, on bool) {
	t.Helper()
	v := "0"
	if on {
		v = "1"
	}
	if err := s.env.App.Store.SetSetting(s.ctx, dav.SettingSeal, v); err != nil {
		t.Fatal(err)
	}
}

// sealAll runs rounds until one has nothing left to seal (that round
// checkpoints the WAL) and returns what was sealed.
func (s *sealedEnv) sealAll(t *testing.T) dav.SealCounts {
	t.Helper()
	var total dav.SealCounts
	for range 1000 {
		c, err := dav.SealRound(s.ctx, s.env.App)
		if err != nil {
			t.Fatal(err)
		}
		if c.Objects == 0 && c.Collections == 0 {
			return total
		}
		total.Objects += c.Objects
		total.Collections += c.Collections
	}
	t.Fatal("sealing does not finish")
	return total
}

// keyring opens ann's key, as her phone's DAV login does.
func (s *sealedEnv) keyring(t *testing.T) *crypt.Keyring {
	t.Helper()
	kr, err := s.env.App.Keys.Keyring(s.ctx, s.ann.ID, s.unlockedForApp)
	if err != nil || kr == nil {
		t.Fatalf("keyring: %v", err)
	}
	return kr
}

func (s *sealedEnv) davPut(t *testing.T, path, body string, want int) {
	t.Helper()
	if code, resp, _ := raw(t, s.env, "PUT", path, "ann@dav.test", s.app, body); code != want {
		t.Fatalf("PUT %s: %d, want %d: %s", path, code, want, resp)
	}
}

type objState struct {
	id, modseq, stored int64
	etag, component    string
	sealed             bool
	fullName, search   string
	data, summary      []byte
}

func (s *sealedEnv) objects(t *testing.T, userID int64) map[string]objState {
	t.Helper()
	rows, err := s.env.App.Store.Reader().QueryContext(s.ctx, `SELECT o.id, c.name || '/' || o.name, o.modseq, COALESCE(o.stored_size, o.size),
		o.etag, o.component, o.sealed, o.full_name, o.search, o.data, o.enc_summary
		FROM dav_objects o JOIN dav_collections c ON c.id = o.collection_id WHERE o.user_id = ?`, userID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]objState{}
	for rows.Next() {
		var o objState
		var name string
		if err := rows.Scan(&o.id, &name, &o.modseq, &o.stored, &o.etag, &o.component, &o.sealed, &o.fullName, &o.search, &o.data, &o.summary); err != nil {
			t.Fatal(err)
		}
		out[name] = o
	}
	return out
}

func (s *sealedEnv) count(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := s.env.App.Store.Reader().QueryRowContext(s.ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

var syncTokenRe = regexp.MustCompile(`<d:sync-token>([^<]*)</d:sync-token>`)

// syncFrom runs sync-collection on a collection from token and returns the
// hrefs it answered (with how often), their ETags and the next token.
func (s *sealedEnv) syncFrom(t *testing.T, coll, token string) (map[string]int, map[string]string, string) {
	t.Helper()
	code, body, _ := raw(t, s.env, "REPORT", coll, "ann@dav.test", s.app, `<?xml version="1.0"?><d:sync-collection xmlns:d="DAV:">`+
		`<d:sync-token>`+token+`</d:sync-token><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>`)
	if code != 207 {
		t.Fatalf("sync %s: %d %s", coll, code, body)
	}
	hrefs, etags := map[string]int{}, map[string]string{}
	for _, part := range strings.Split(body, "<d:response>")[1:] {
		h := part[strings.Index(part, "<d:href>")+len("<d:href>") : strings.Index(part, "</d:href>")]
		name := h[strings.LastIndex(h, "/")+1:]
		hrefs[name]++
		if i := strings.Index(part, "<d:getetag>"); i >= 0 {
			etags[name] = strings.Trim(html.UnescapeString(part[i+len("<d:getetag>"):strings.Index(part, "</d:getetag>")]), `"`)
		}
	}
	m := syncTokenRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("sync %s: no token", coll)
	}
	return hrefs, etags, m[1]
}

// filesWith lists the files under dir that contain s.
func filesWith(t *testing.T, dir, s string) []string {
	t.Helper()
	var hits []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte(s)) {
			hits = append(hits, p)
		}
		return nil
	})
	return hits
}

// autocomplete counts the server's recipient suggestions for q.
func (s *sealedEnv) autocomplete(t *testing.T, q string) int {
	t.Helper()
	var out struct {
		Items []struct {
			Email string `json:"email"`
		} `json:"items"`
	}
	if code := s.web.Get("/api/search/contacts?q="+q, &out); code != 200 {
		t.Fatalf("autocomplete: %d", code)
	}
	return len(out.Items)
}

// download fetches path with the web session.
func (s *sealedEnv) download(t *testing.T, path string) (string, http.Header) {
	t.Helper()
	resp, err := s.web.HTTP.Get(s.env.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d %s", path, resp.StatusCode, b)
	}
	return string(b), resp.Header
}

// checkpointed waits until the job's checkpoint went through (a reader can
// keep one busy; the job then tries again later).
func (s *sealedEnv) checkpointed(t *testing.T) {
	t.Helper()
	for try := 0; ; try++ {
		if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCheckpointPending); v != "1" {
			break
		}
		if try == 20 {
			t.Fatal("no WAL checkpoint after sealing")
		}
		time.Sleep(50 * time.Millisecond)
		dav.RestartSealJob(s.env.App)
		s.sealAll(t)
	}
	if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCheckpointLast); v == "" {
		t.Fatal("no checkpoint time recorded")
	}
}

func todo(uid, summary string) string {
	return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VTODO\r\nUID:" + uid + "\r\nDTSTAMP:20261101T000000Z\r\n" +
		"SUMMARY:" + summary + "\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
}

// What a keyed user stored before sealing was switched on is sealed in the
// background: cards (with their summary), events, tasks and collection
// names; addresses and plaintext names go, ETags and modseqs move, so a DAV
// client fetches each object once more and gets the same text. A second
// pass changes nothing, the database is compacted afterwards and no file holds
// of the plaintext, and a user without a key keeps his data as it is.
func TestSealJobSealsStoredData(t *testing.T) {
	s := startSealed(t)
	logs := s.captureSealLog()
	carl := s.env.User("carl@dav.test", pw) // no key
	carlBook := "/dav/addressbooks/" + itoa(carl.ID) + "/contacts/"

	cards := map[string]string{
		"c1.vcf": vcardText("c1", "Zebrafinch Alpha", "alpha@zebrafinch.test"),
		"c2.vcf": vcardText("c2", "Zebrafinch Beta", "beta@zebrafinch.test"),
	}
	cal := map[string]string{
		"e1.ics": event("e1", "Zebrafinch Meeting", "20261126T100000Z"),
		"t1.ics": todo("t1", "Zebrafinch Task"),
	}
	for name, body := range cards {
		s.davPut(t, s.book+name, body, 201)
	}
	for name, body := range cal {
		s.davPut(t, s.cal+name, body, 201)
	}
	for path, prop := range map[string]string{
		s.book: `<d:displayname>Zebrafinch Book</d:displayname>`,
		s.cal:  `<c:calendar-description>Zebrafinch Plans</c:calendar-description>`,
	} {
		code, body, _ := raw(t, s.env, "PROPPATCH", path, "ann@dav.test", s.app, `<?xml version="1.0"?><d:propertyupdate xmlns:d="DAV:" `+
			`xmlns:c="urn:ietf:params:xml:ns:caldav"><d:set><d:prop>`+prop+`</d:prop></d:set></d:propertyupdate>`)
		if code != 207 || !strings.Contains(body, "200 OK") {
			t.Fatalf("PROPPATCH %s: %d %s", path, code, body)
		}
	}
	if code, _, _ := raw(t, s.env, "PUT", carlBook+"k.vcf", "carl@dav.test", pw, vcardText("k", "Quokkaplain Carl", "carl@quokka.test")); code != 201 {
		t.Fatalf("carl's PUT: %d", code)
	}
	_, _, bookToken := s.syncFrom(t, s.book, "")
	_, _, calToken := s.syncFrom(t, s.cal, "")
	before := s.objects(t, s.ann.ID)

	// Off: nothing happens.
	if c, err := dav.SealRound(s.ctx, s.env.App); err != nil || c.Objects+c.Collections != 0 {
		t.Fatalf("round with sealing off: %+v %v", c, err)
	}
	if o := s.objects(t, s.ann.ID)["contacts/c1.vcf"]; o.sealed {
		t.Fatal("sealed while off")
	}
	if n := s.autocomplete(t, "zebrafinch"); n != 2 {
		t.Fatalf("autocomplete before: %d", n)
	}

	s.sealOn(t, true)
	if left, err := dav.SealBacklog(s.ctx, s.env.App.Store); err != nil || left != (dav.SealCounts{Users: 1, Objects: 4, Collections: 2}) {
		t.Fatalf("backlog: %+v %v", left, err)
	}
	if got := s.sealAll(t); got.Objects != 4 || got.Collections != 2 {
		t.Fatalf("sealed %+v", got)
	}
	if left, _ := dav.SealBacklog(s.ctx, s.env.App.Store); left != (dav.SealCounts{}) {
		t.Fatalf("backlog after: %+v", left)
	}

	kr := s.keyring(t)
	after := s.objects(t, s.ann.ID)
	for name, o := range after {
		b := before[name]
		if !o.sealed || o.fullName != "" || o.search != "" || o.etag == b.etag || o.modseq <= b.modseq ||
			bytes.Contains(o.data, []byte("Zebrafinch")) || o.stored != int64(len(o.data)+len(o.summary)) {
			t.Errorf("%s: sealed %v name %q search %q etag %s→%s modseq %d→%d stored %d", name, o.sealed, o.fullName, o.search,
				b.etag, o.etag, b.modseq, o.modseq, o.stored)
		}
		plain, err := kr.Open(bytes.NewReader(o.data), 1<<20)
		if err != nil || !bytes.Equal(plain, b.data) {
			t.Errorf("%s: does not open to what was stored: %v", name, err)
		}
		if (o.component == "VCARD") != (len(o.summary) > 0) {
			t.Errorf("%s (%s): summary %d bytes", name, o.component, len(o.summary))
		}
	}
	sum, err := kr.Open(bytes.NewReader(after["contacts/c1.vcf"].summary), 8<<10)
	var summary struct {
		FullName string `json:"fullName"`
		Emails   []struct {
			Value string `json:"value"`
		} `json:"emails"`
	}
	if err != nil || json.Unmarshal(sum, &summary) != nil || summary.FullName != "Zebrafinch Alpha" ||
		len(summary.Emails) != 1 || summary.Emails[0].Value != "alpha@zebrafinch.test" {
		t.Fatalf("summary: %s %v", sum, err)
	}
	if n := s.count(t, `SELECT COUNT(*) FROM dav_emails WHERE user_id = ?`, s.ann.ID); n != 0 {
		t.Fatalf("%d address rows left", n)
	}
	if n := s.count(t, `SELECT COUNT(*) FROM dav_collections WHERE user_id = ? AND (enc_props IS NULL OR display_name <> '' OR description <> '')`,
		s.ann.ID); n != 0 {
		t.Fatalf("%d collections with plaintext names", n)
	}

	// The user without a key is untouched.
	if o := s.objects(t, carl.ID)["contacts/k.vcf"]; o.sealed || o.fullName != "Quokkaplain Carl" {
		t.Fatalf("carl's card: sealed %v name %q", o.sealed, o.fullName)
	}
	if n := s.count(t, `SELECT COUNT(*) FROM dav_emails WHERE user_id = ?`, carl.ID); n != 1 {
		t.Fatalf("carl's address rows: %d", n)
	}

	// A DAV client syncing from its old tokens gets each object once, with
	// its new ETag, and reads the same text as before.
	for coll, tok := range map[string]string{s.book: bookToken, s.cal: calToken} {
		hrefs, etags, _ := s.syncFrom(t, coll, tok)
		prefix := "contacts/"
		if coll == s.cal {
			prefix = "calendar/"
		}
		if len(hrefs) != 2 {
			t.Errorf("sync %s: %v", coll, hrefs)
		}
		for name, n := range hrefs {
			if n != 1 || etags[name] != after[prefix+name].etag {
				t.Errorf("sync %s: %s %d times, etag %s want %s", coll, name, n, etags[name], after[prefix+name].etag)
			}
		}
	}
	for name, body := range cards {
		if code, got, h := raw(t, s.env, "GET", s.book+name, "ann@dav.test", s.app, ""); code != 200 || got != body ||
			h.Get("ETag") != `"`+after["contacts/"+name].etag+`"` {
			t.Errorf("GET %s: %d %q %s", name, code, got, h.Get("ETag"))
		}
	}
	for name, body := range cal {
		if code, got, _ := raw(t, s.env, "GET", s.cal+name, "ann@dav.test", s.app, ""); code != 200 || got != body {
			t.Errorf("GET %s: %d %q", name, code, got)
		}
	}
	// Names and queries are answered from the sealed data.
	if code, body, _ := raw(t, s.env, "PROPFIND", s.book, "ann@dav.test", s.app, "", "Depth", "0"); code != 207 ||
		!strings.Contains(body, "<d:displayname>Zebrafinch Book</d:displayname>") {
		t.Errorf("PROPFIND book: %d %s", code, body)
	}
	if code, body, _ := raw(t, s.env, "REPORT", s.cal, "ann@dav.test", s.app, calQuery, "Depth", "1"); code != 207 ||
		!strings.Contains(body, "SUMMARY:Zebrafinch Meeting") || strings.Contains(body, "t1.ics") {
		t.Errorf("calendar-query: %d %s", code, body)
	}
	code, body, _ := raw(t, s.env, "REPORT", s.book, "ann@dav.test", s.app, `<?xml version="1.0"?><card:addressbook-query xmlns:d="DAV:" `+
		`xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><card:address-data/></d:prop><card:filter><card:prop-filter name="EMAIL">`+
		`<card:text-match collation="i;unicode-casemap" match-type="contains">beta@</card:text-match></card:prop-filter></card:filter></card:addressbook-query>`,
		"Depth", "1")
	if code != 207 || !strings.Contains(body, "c2.vcf") || strings.Contains(body, "c1.vcf") {
		t.Errorf("addressbook-query: %d %s", code, body)
	}
	// The web app lists them as sealed, cards with their summary.
	var page struct {
		Items []struct {
			Sealed     bool   `json:"sealed"`
			EncSummary []byte `json:"encSummary"`
		} `json:"items"`
	}
	if code := s.web.Get("/api/dav/objects?collectionId="+itoa(s.bookID), &page); code != 200 || len(page.Items) != 2 ||
		!page.Items[0].Sealed || len(page.Items[0].EncSummary) == 0 {
		t.Fatalf("sealed API: %d %+v", code, page)
	}
	// The server's recipient autocomplete no longer knows the sealed cards
	// (the web app adds them after decrypting them itself).
	if n := s.autocomplete(t, "zebrafinch"); n != 0 {
		t.Fatalf("autocomplete after: %d", n)
	}
	// Exports open the sealed objects with the session's key: the calendar
	// as a DAV GET, and the old JSON API's downloads (a session that holds
	// the key on the server), named after the decrypted collection name.
	if code, body, _ := raw(t, s.env, "GET", s.cal, "ann@dav.test", s.app, ""); code != 200 ||
		!strings.Contains(body, "SUMMARY:Zebrafinch Meeting") || !strings.Contains(body, "SUMMARY:Zebrafinch Task") {
		t.Fatalf("calendar GET: %d %s", code, body)
	}
	vcf, h := s.download(t, "/api/contacts/export?bookId="+itoa(s.bookID))
	if !strings.Contains(vcf, "FN:Zebrafinch Alpha") || !strings.Contains(vcf, "FN:Zebrafinch Beta") ||
		!strings.Contains(h.Get("Content-Disposition"), "zebrafinch-book.vcf") {
		t.Fatalf("contacts export: %s %q", vcf, h.Get("Content-Disposition"))
	}
	if ics, _ := s.download(t, "/api/calendar/calendars/"+itoa(s.calID)+"/export"); !strings.Contains(ics, "SUMMARY:Zebrafinch Meeting") {
		t.Fatalf("calendar export: %s", ics)
	}

	// Idempotent: nothing more to do, nothing moves.
	if got := s.sealAll(t); got.Objects+got.Collections != 0 {
		t.Fatalf("second pass sealed %+v", got)
	}
	for name, o := range s.objects(t, s.ann.ID) {
		if o.etag != after[name].etag || o.modseq != after[name].modseq {
			t.Errorf("%s changed on the second pass", name)
		}
	}

	// Checkpointed: the flag is cleared, the time kept, and no file of the
	// data directory holds the plaintext any more (carl's is still there).
	s.checkpointed(t)
	if hits := filesWith(t, s.env.Cfg.DataDir, "Zebrafinch"); len(hits) > 0 {
		t.Fatalf("plaintext still in %v", hits)
	}
	if hits := filesWith(t, s.env.Cfg.DataDir, "Quokkaplain"); len(hits) == 0 {
		t.Fatal("carl's plaintext card is gone from the files (the scan is broken)")
	}

	// The log has counts and ids, nothing of the content or the account.
	out := logs.String()
	for _, secret := range []string{"Zebrafinch", "zebrafinch", "ann@dav.test", "c1.vcf"} {
		if strings.Contains(out, secret) {
			t.Fatalf("the log names %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "sealed stored contacts and calendars") || !strings.Contains(out, "objects=4") ||
		!strings.Contains(out, "database compacted") {
		t.Fatalf("log:\n%s", out)
	}

	// Deleting the account (admin or self-service) takes the sealed rows.
	if err := s.env.App.Store.DeleteUser(s.ctx, s.ann.ID); err != nil {
		t.Fatal(err)
	}
	if n := s.count(t, `SELECT (SELECT COUNT(*) FROM dav_objects WHERE user_id = ?) + (SELECT COUNT(*) FROM dav_collections WHERE user_id = ?)`,
		s.ann.ID, s.ann.ID); n != 0 {
		t.Fatalf("%d rows of the deleted account left", n)
	}
}

// The job works in batches and keeps no state but the data: after a
// restart it goes on where it stopped and seals every object exactly once;
// the checkpoint flag survives the restart.
func TestSealJobResumes(t *testing.T) {
	s := startSealed(t)
	n := dav.SealBatch + 7
	for i := range n {
		uid := "r" + itoa(int64(i))
		s.davPut(t, s.book+uid+".vcf", vcardText(uid, "Resume "+uid, uid+"@x.test"), 201)
	}
	seqBefore := s.count(t, `SELECT sync_seq FROM dav_collections WHERE id = ?`, s.bookID)
	s.sealOn(t, true)

	c, err := dav.SealRound(s.ctx, s.env.App)
	if err != nil || c.Objects != int64(dav.SealBatch) || c.Collections != 2 {
		t.Fatalf("first round: %+v %v", c, err)
	}
	if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCheckpointPending); v != "1" {
		t.Fatal("checkpoint flag not persisted")
	}
	if left := s.count(t, `SELECT COUNT(*) FROM dav_objects WHERE user_id = ? AND sealed = 0`, s.ann.ID); left != 7 {
		t.Fatalf("left after the first batch: %d", left)
	}

	dav.RestartSealJob(s.env.App)
	if got := s.sealAll(t); got.Objects != 7 || got.Collections != 0 {
		t.Fatalf("after the restart: %+v", got)
	}
	// Each object (and the name) moved the book's counter exactly once.
	if seq := s.count(t, `SELECT sync_seq FROM dav_collections WHERE id = ?`, s.bookID); seq != seqBefore+int64(n)+1 {
		t.Fatalf("sync_seq %d → %d for %d objects", seqBefore, seq, n)
	}
	if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCheckpointLast); v == "" {
		t.Fatal("no checkpoint after the restart")
	}
}

// Writes go on while the job runs: a write, a delete or a move between
// sealing a batch and storing it wins (the job takes up the moved object
// in a later round), and DAV writes during the passes all succeed.
func TestSealJobConcurrentWrites(t *testing.T) {
	s := startSealed(t)
	home := "/dav/addressbooks/" + itoa(s.ann.ID) + "/"
	if code, body, _ := raw(t, s.env, "MKCOL", home+"other/", "ann@dav.test", s.app,
		`<?xml version="1.0"?><d:mkcol xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:set><d:prop><d:resourcetype>`+
			`<d:collection/><card:addressbook/></d:resourcetype><d:displayname>Other</d:displayname></d:prop></d:set></d:mkcol>`); code != 201 {
		t.Fatalf("MKCOL: %d %s", code, body)
	}
	for _, uid := range []string{"k1", "k2", "k3", "k4"} {
		s.davPut(t, s.book+uid+".vcf", vcardText(uid, "Before "+uid, uid+"@x.test"), 201)
	}
	s.sealOn(t, true)

	changed := vcardText("k1", "Changed Meanwhile", "k1@x.test")
	var once sync.Once
	dav.SetSealHook(s.env.App, func() {
		once.Do(func() {
			s.davPut(t, s.book+"k1.vcf", changed, 204)
			if code, _, _ := raw(t, s.env, "DELETE", s.book+"k2.vcf", "ann@dav.test", s.app, ""); code != 204 {
				t.Errorf("DELETE: %d", code)
			}
			if code, _, _ := raw(t, s.env, "MOVE", s.book+"k3.vcf", "ann@dav.test", s.app, "", "Destination",
				s.env.URL+home+"other/k3.vcf"); code != 201 {
				t.Errorf("MOVE: %d", code)
			}
		})
	})
	if _, err := dav.SealRound(s.ctx, s.env.App); err != nil {
		t.Fatal(err)
	}
	dav.SetSealHook(s.env.App, nil)
	objs := s.objects(t, s.ann.ID)
	if _, ok := objs["contacts/k2.vcf"]; ok {
		t.Fatal("the deleted card came back")
	}
	if !objs["contacts/k4.vcf"].sealed || objs["other/k3.vcf"].sealed {
		t.Fatalf("after the first round: k4 sealed %v, moved k3 sealed %v", objs["contacts/k4.vcf"].sealed, objs["other/k3.vcf"].sealed)
	}
	if code, got, _ := raw(t, s.env, "GET", s.book+"k1.vcf", "ann@dav.test", s.app, ""); code != 200 || got != changed {
		t.Fatalf("the write during the batch was overwritten: %d %q", code, got)
	}

	// More writes while the job finishes.
	var wg sync.WaitGroup
	errs := make(chan string, 20)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 10 {
			uid := "w" + itoa(int64(i))
			req, _ := http.NewRequest("PUT", s.env.URL+s.book+uid+".vcf", strings.NewReader(vcardText(uid, "During "+uid, uid+"@x.test")))
			req.SetBasicAuth("ann@dav.test", s.app)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err.Error()
				continue
			}
			resp.Body.Close()
			if resp.StatusCode != 201 {
				errs <- uid + ": " + resp.Status
			}
		}
	}()
	s.sealAll(t)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("write during sealing: %s", e)
	}
	s.sealAll(t)
	for name, o := range s.objects(t, s.ann.ID) {
		if !o.sealed {
			t.Errorf("%s still plaintext", name)
		}
	}
	if code, got, _ := raw(t, s.env, "GET", home+"other/k3.vcf", "ann@dav.test", s.app, ""); code != 200 ||
		got != vcardText("k3", "Before k3", "k3@x.test") {
		t.Fatalf("moved card: %d %q", code, got)
	}
}

// Sealing makes objects larger; a user near the storage limit is sealed
// anyway (and logged by id), can still delete, and only writes that need
// more room are refused.
func TestSealJobOverLimit(t *testing.T) {
	s := startSealed(t, apptest.WithEnv("UPLANCEMAIL_DAV_MAX_USER_BYTES", "2500"))
	logs := s.captureSealLog()
	for i := range 12 {
		uid := "q" + itoa(int64(i))
		s.davPut(t, s.book+uid+".vcf", vcardText(uid, "Quota "+uid, uid+"@x.test"), 201)
	}
	proj, err := dav.ProjectSealing(s.ctx, s.env.App.Store, 2500)
	if err != nil || proj.Users != 1 || proj.OverLimit != 1 || proj.OverAlert != 1 || proj.SealedBytes <= proj.PlainBytes {
		t.Fatalf("projection: %+v %v", proj, err)
	}
	s.sealOn(t, true)
	if got := s.sealAll(t); got.Objects != 12 {
		t.Fatalf("sealed %+v", got)
	}
	used := s.count(t, `SELECT SUM(COALESCE(stored_size, size)) FROM dav_objects WHERE user_id = ?`, s.ann.ID)
	if diff := used - proj.SealedBytes; diff*20 > used || -diff*20 > used {
		t.Fatalf("projected %d bytes, sealed %d (more than 5%% off)", proj.SealedBytes, used)
	}
	if used <= 2500 {
		t.Fatalf("sealed storage %d is not over the limit: the test does not test", used)
	}
	if out := logs.String(); !strings.Contains(out, "over the contacts and calendars storage limit") ||
		!strings.Contains(out, "user="+itoa(s.ann.ID)) || strings.Contains(out, "Quota") {
		t.Fatalf("log:\n%s", out)
	}
	s.davPut(t, s.book+"new.vcf", vcardText("new", "New", "new@x.test"), http.StatusInsufficientStorage)
	// Editing a card into one that needs no more room still works over the
	// limit (the same text seals to the same size); a bigger one does not.
	s.davPut(t, s.book+"q2.vcf", vcardText("q2", "Quota q2", "q2@x.test"), http.StatusNoContent)
	s.davPut(t, s.book+"q2.vcf", vcardText("q2", "Quota q2 with a much longer name", "q2@x.test"), http.StatusInsufficientStorage)
	if code, _, _ := raw(t, s.env, "DELETE", s.book+"q0.vcf", "ann@dav.test", s.app, ""); code != 204 {
		t.Fatalf("DELETE over the limit: %d", code)
	}
	if code, body, _ := raw(t, s.env, "GET", s.book+"q1.vcf", "ann@dav.test", s.app, ""); code != 200 || !strings.Contains(body, "Quota q1") {
		t.Fatalf("GET over the limit: %d", code)
	}
}

// A login without a key slot cached while sealing was off is refused as
// soon as sealing is on, not only when the cache entry expires.
func TestSealOnRefusesCachedNoSlotLogin(t *testing.T) {
	s := startSealed(t)
	old := s.appPassword(t, "old phone", false)
	if code, _, _ := raw(t, s.env, "PROPFIND", "/dav/", "ann@dav.test", old, ""); code != 207 {
		t.Fatalf("before: %d", code)
	}
	s.sealOn(t, true)
	if code, body, _ := raw(t, s.env, "PROPFIND", "/dav/", "ann@dav.test", old, ""); code != 401 || !strings.Contains(body, "Create a new app password") {
		t.Fatalf("after: %d %s", code, body)
	}
	if code, _, _ := raw(t, s.env, "PROPFIND", "/dav/", "ann@dav.test", s.app, ""); code != 207 {
		t.Fatalf("an app password with its key: %d", code)
	}
	if n, users, err := dav.AppPasswordsWithoutKey(s.ctx, s.env.App.Store); err != nil || n != 1 || users != 1 {
		t.Fatalf("app passwords without a key: %d of %d users, %v", n, users, err)
	}
}

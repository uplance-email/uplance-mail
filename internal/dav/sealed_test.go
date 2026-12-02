package dav_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/store"
)

// sealedEnv is ann with a key, an app password that unlocks it, and a web
// session; bob has a key of his own.
type sealedEnv struct {
	env            *apptest.Env
	ann, bob       *store.User
	app            string // ann's app password with a key slot
	web            *apptest.Client
	pub, bobPub    *crypt.PublicKey
	book, cal      string // DAV paths of ann's default address book and calendar
	bookID, calID  int64
	ctx            context.Context
	unlockedForApp []crypt.Unlocked
}

func startSealed(t *testing.T, opts ...apptest.Option) *sealedEnv {
	t.Helper()
	env := start(t, opts...)
	s := &sealedEnv{env: env, ctx: context.Background()}
	s.ann, _ = env.App.Store.UserByEmail(s.ctx, "ann@dav.test")
	s.bob, _ = env.App.Store.UserByEmail(s.ctx, "bob@dav.test")
	res, err := env.App.Keys.Login(s.ctx, s.ann, pw)
	if err != nil || len(res.Unlocked) == 0 {
		t.Fatalf("ann's key: %v", err)
	}
	s.unlockedForApp = res.Unlocked
	if _, err := env.App.Keys.Login(s.ctx, s.bob, pw); err != nil {
		t.Fatal(err)
	}
	s.app = s.appPassword(t, "phone", true)
	if s.pub, err = env.App.Store.ActivePublicKey(s.ctx, s.ann.ID); err != nil {
		t.Fatal(err)
	}
	if s.bobPub, err = env.App.Store.ActivePublicKey(s.ctx, s.bob.ID); err != nil {
		t.Fatal(err)
	}
	s.web = env.Login("ann@dav.test", pw)
	s.book = "/dav/addressbooks/" + itoa(s.ann.ID) + "/contacts/"
	s.cal = "/dav/calendars/" + itoa(s.ann.ID) + "/calendar/"
	s.bookID = s.collection(t, "addressbook")
	s.calID = s.collection(t, "calendar")
	return s
}

// appPassword makes an app password of ann; with slot it unlocks her key.
func (s *sealedEnv) appPassword(t *testing.T, name string, slot bool) string {
	t.Helper()
	plain, ap, err := s.env.App.Auth.CreateAppPassword(s.ctx, s.ann.ID, name)
	if err != nil {
		t.Fatal(err)
	}
	if slot {
		if err := s.env.App.Keys.AddAppSlot(s.ctx, s.ann.ID, ap.ID, plain, s.unlockedForApp); err != nil {
			t.Fatal(err)
		}
	}
	return plain
}

func (s *sealedEnv) collection(t *testing.T, kind string) int64 {
	t.Helper()
	var out struct {
		Items []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"items"`
	}
	if code := s.web.Get("/api/dav/collections?kind="+kind, &out); code != 200 || len(out.Items) == 0 {
		t.Fatalf("collections %s: %d %+v", kind, code, out)
	}
	return out.Items[0].ID
}

// seal encrypts b to k, base64 as the API takes it.
func seal(t *testing.T, k *crypt.PublicKey, b []byte) string {
	t.Helper()
	ct, err := k.SealBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(ct)
}

func summaryOf(t *testing.T, card string) []byte {
	t.Helper()
	cards, err := davcore.DecodeVCards([]byte(card))
	if err != nil || len(cards) != 1 {
		t.Fatal(err)
	}
	b, _ := json.Marshal(davcore.SummaryOf(cards[0]))
	return b
}

type putResult struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	ETag   string `json:"etag"`
	ModSeq int64  `json:"modseq"`
}

func (s *sealedEnv) put(t *testing.T, body map[string]any) (int, putResult, apptest.APIError) {
	t.Helper()
	var res putResult
	var e apptest.APIError
	code := s.web.Do(http.MethodPut, "/api/dav/objects", body, &res, &e)
	return code, res, e
}

// putCard stores card sealed to ann's key through the sealed API.
func (s *sealedEnv) putCard(t *testing.T, uid, card string) putResult {
	t.Helper()
	code, res, e := s.put(t, map[string]any{"collectionId": s.bookID, "uid": uid, "component": "VCARD",
		"data": seal(t, s.pub, []byte(card)), "summary": seal(t, s.pub, summaryOf(t, card)), "size": len(card)})
	if code != http.StatusCreated {
		t.Fatalf("sealed PUT %s: %d %+v", uid, code, e)
	}
	return res
}

func (s *sealedEnv) row(t *testing.T, id int64) (sealed bool, fullName, search string, data []byte, size, stored int64, emails int) {
	t.Helper()
	db := s.env.App.Store.Reader()
	if err := db.QueryRowContext(s.ctx, `SELECT sealed, full_name, search, data, size, COALESCE(stored_size, size) FROM dav_objects WHERE id = ?`, id).
		Scan(&sealed, &fullName, &search, &data, &size, &stored); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(s.ctx, `SELECT COUNT(*) FROM dav_emails WHERE object_id = ?`, id).Scan(&emails); err != nil {
		t.Fatal(err)
	}
	return
}

const multigetCard = `<?xml version="1.0"?><card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">` +
	`<d:prop><d:getetag/><card:address-data/></d:prop>%s</card:addressbook-multiget>`

const syncWithData = `<?xml version="1.0"?><d:sync-collection xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:sync-token/>` +
	`<d:sync-level>1</d:sync-level><d:prop><d:getetag/><card:address-data/></d:prop></d:sync-collection>`

const calQuery = `<?xml version="1.0"?><c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">` +
	`<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">` +
	`<c:time-range start="20261126T000000Z" end="20261127T000000Z"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`

// An app-password DAV session opens what the browser sealed: GET, PROPFIND,
// multiget, sync-collection and calendar-query answer the plaintext; the
// database holds none of it.
func TestSealedDAVReads(t *testing.T) {
	s := startSealed(t)
	card := vcardText("s1", "Sealed Friend", "friend@sealed.test")
	res := s.putCard(t, "s1", card)
	sealed, fn, search, data, size, stored, emails := s.row(t, res.ID)
	var sumLen int64
	s.env.App.Store.Reader().QueryRowContext(s.ctx, `SELECT length(enc_summary) FROM dav_objects WHERE id = ?`, res.ID).Scan(&sumLen)
	if !sealed || fn != "" || search != "" || emails != 0 || bytes.Contains(data, []byte("Sealed Friend")) ||
		size != int64(len(card)) || sumLen == 0 || stored != int64(len(data))+sumLen {
		t.Fatalf("stored row: sealed %v name %q search %q emails %d size %d stored %d", sealed, fn, search, emails, size, stored)
	}
	ev := event("e1", "Sealed Meeting", "20261126T100000Z")
	code, _, e := s.put(t, map[string]any{"collectionId": s.calID, "uid": "e1", "component": "VEVENT",
		"data": seal(t, s.pub, []byte(ev)), "size": len(ev)})
	if code != http.StatusCreated {
		t.Fatalf("sealed event: %d %+v", code, e)
	}

	code, body, h := raw(t, s.env, "GET", s.book+"s1.vcf", "ann@dav.test", s.app, "")
	if code != 200 || body != card || h.Get("ETag") != `"`+res.ETag+`"` || h.Get("Content-Length") != itoa(int64(len(card))) {
		t.Fatalf("GET: %d %q %v", code, body, h)
	}
	if code, body, _ := raw(t, s.env, "PROPFIND", s.book, "ann@dav.test", s.app, "", "Depth", "1"); code != 207 ||
		!strings.Contains(body, "s1.vcf") || !strings.Contains(body, "<d:getcontentlength>"+itoa(int64(len(card)))) {
		t.Fatalf("PROPFIND: %d %s", code, body)
	}
	code, body, _ = raw(t, s.env, "REPORT", s.book, "ann@dav.test", s.app,
		strings.Replace(multigetCard, "%s", "<d:href>"+s.book+"s1.vcf</d:href>", 1), "Depth", "1")
	if code != 207 || !strings.Contains(body, "FN:Sealed Friend") {
		t.Fatalf("multiget: %d %s", code, body)
	}
	if code, body, _ := raw(t, s.env, "REPORT", s.book, "ann@dav.test", s.app, syncWithData); code != 207 ||
		!strings.Contains(body, "FN:Sealed Friend") {
		t.Fatalf("sync-collection: %d %s", code, body)
	}
	if code, body, _ := raw(t, s.env, "REPORT", s.cal, "ann@dav.test", s.app, calQuery, "Depth", "1"); code != 207 ||
		!strings.Contains(body, "SUMMARY:Sealed Meeting") {
		t.Fatalf("calendar-query: %d %s", code, body)
	}
	if code, body, _ := raw(t, s.env, "GET", s.cal, "ann@dav.test", s.app, ""); code != 200 || !strings.Contains(body, "SUMMARY:Sealed Meeting") {
		t.Fatalf("calendar download: %d %s", code, body)
	}

	// A plaintext PUT over a sealed object (sealing still off) is sealed too.
	card2 := vcardText("s1", "Sealed Friend Two", "friend@sealed.test")
	if code, body, _ := raw(t, s.env, "PUT", s.book+"s1.vcf", "ann@dav.test", s.app, card2, "If-Match", `"`+res.ETag+`"`); code != 204 {
		t.Fatalf("PUT over sealed: %d %s", code, body)
	}
	if sealed, fn, _, data, _, _, emails := s.row(t, res.ID); !sealed || fn != "" || emails != 0 || bytes.Contains(data, []byte("Two")) {
		t.Fatalf("PUT over sealed stored plaintext: sealed %v name %q", sealed, fn)
	}
	if code, body, _ := raw(t, s.env, "GET", s.book+"s1.vcf", "ann@dav.test", s.app, ""); code != 200 || body != card2 {
		t.Fatalf("GET after PUT: %d %q", code, body)
	}
}

// Without the key (an app password from before encryption, sealing off) the
// login works, sealed objects are left out of listings and syncs (never
// reported as deleted) and GET answers 423; so for an object sealed to a
// key the session has not unlocked.
func TestSealedLockedObjects(t *testing.T) {
	s := startSealed(t)
	s.putCard(t, "mine", vcardText("mine", "Mine", "mine@x.test"))
	// An object sealed to a key ann has not unlocked here (bob's stands in
	// for an older generation of hers).
	other := vcardText("old", "Old Generation", "old@x.test")
	ct, err := s.bobPub.SealBytes([]byte(other))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.env.App.Store.Write(s.ctx, func(tx *store.Tx) error {
		var seq int64
		if err := tx.QueryRowContext(s.ctx, `UPDATE dav_collections SET sync_seq = sync_seq + 1 WHERE id = ? RETURNING sync_seq`, s.bookID).Scan(&seq); err != nil {
			return err
		}
		_, err := tx.ExecContext(s.ctx, `INSERT INTO dav_objects (collection_id, user_id, name, uid, component, etag, data, size, modseq,
			sealed, stored_size, created_at, updated_at) VALUES (?, ?, 'old.vcf', 'old', 'VCARD', 'abc', ?, ?, ?, 1, ?, 0, 0)`,
			s.bookID, s.ann.ID, ct, len(other), seq, len(ct))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	noKey := s.appPassword(t, "old phone", false)
	for _, c := range []struct {
		pass    string
		visible []string
		hidden  []string
	}{{s.app, []string{"mine.vcf"}, []string{"old.vcf"}}, {noKey, nil, []string{"mine.vcf", "old.vcf"}}} {
		code, body, _ := raw(t, s.env, "PROPFIND", s.book, "ann@dav.test", c.pass, "", "Depth", "1")
		if code != 207 {
			t.Fatalf("PROPFIND: %d", code)
		}
		_, sync, _ := raw(t, s.env, "REPORT", s.book, "ann@dav.test", c.pass, syncWithData)
		for _, n := range c.visible {
			if !strings.Contains(body, n) || !strings.Contains(sync, n) {
				t.Errorf("%s missing: %s %s", n, body, sync)
			}
		}
		for _, n := range c.hidden {
			if strings.Contains(body, n) || strings.Contains(sync, n) {
				t.Errorf("%s listed (or reported deleted) without its key: %s %s", n, body, sync)
			}
			if code, _, _ := raw(t, s.env, "GET", s.book+n, "ann@dav.test", c.pass, ""); code != http.StatusLocked {
				t.Errorf("GET %s without its key: %d, want 423", n, code)
			}
			code, body, _ := raw(t, s.env, "REPORT", s.book, "ann@dav.test", c.pass,
				strings.Replace(multigetCard, "%s", "<d:href>"+s.book+n+"</d:href>", 1))
			if code != 207 || !strings.Contains(body, "423") || strings.Contains(body, "404") {
				t.Errorf("multiget %s without its key: %d %s", n, code, body)
			}
		}
	}
}

// The sealed API takes only OpenPGP messages encrypted to the user's own
// keys, within the limits, with If-Match and UIDs checked.
func TestSealedAPIRefusals(t *testing.T) {
	s := startSealed(t, apptest.WithEnv("UPLANCEMAIL_DAV_MAX_OBJECT_BYTES", "4096"))
	card := vcardText("r1", "Refusals", "r@x.test")
	base := func() map[string]any {
		return map[string]any{"collectionId": s.bookID, "uid": "r1", "component": "VCARD", "data": seal(t, s.pub, []byte(card)),
			"summary": seal(t, s.pub, summaryOf(t, card)), "size": len(card)}
	}
	with := func(kv ...any) map[string]any {
		b := base()
		for i := 0; i+1 < len(kv); i += 2 {
			b[kv[i].(string)] = kv[i+1]
		}
		return b
	}
	// Both to ann and to bob: someone else could open it.
	ann, _ := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(s.pub.Binary())))
	bob, _ := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(s.bobPub.Binary())))
	var both bytes.Buffer
	w, err := openpgp.Encrypt(&both, []*openpgp.Entity{ann, bob}, nil, &openpgp.FileHints{IsBinary: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(card))
	w.Close()
	big := make([]byte, 24000)
	rand.Read(big)
	for _, c := range []struct {
		name string
		body map[string]any
		code int
		ecod string
	}{
		{"bob's key", with("data", seal(t, s.bobPub, []byte(card))), 400, "not_sealed"},
		{"ann and bob", with("data", base64.StdEncoding.EncodeToString(both.Bytes())), 400, "not_sealed"},
		{"summary to bob", with("summary", seal(t, s.bobPub, summaryOf(t, card))), 400, "not_sealed"},
		{"plaintext", with("data", base64.StdEncoding.EncodeToString([]byte(card))), 400, "not_sealed"},
		{"no summary", with("summary", ""), 422, "validation_failed"},
		{"plaintext too large", with("size", 5000), 413, "too_large"},
		{"ciphertext too large", with("data", seal(t, s.pub, big)), 413, "too_large"},
		{"event in a book", with("component", "VEVENT"), 400, "unsupported_component"},
		{"no uid", with("uid", " "), 422, "validation_failed"},
		{"unknown collection", with("collectionId", 999999), 404, "not_found"},
	} {
		code, _, e := s.put(t, c.body)
		if code != c.code || e.Error.Code != c.ecod {
			t.Errorf("%s: %d %q, want %d %q", c.name, code, e.Error.Code, c.code, c.ecod)
		}
	}
	// Armored works as well as base64.
	ct, _ := s.pub.SealBytes([]byte(card))
	armored := armorMessage(t, ct)
	code, first, e := s.put(t, with("data", armored))
	if code != http.StatusCreated {
		t.Fatalf("armored: %d %+v", code, e)
	}
	// If-Match and UIDs.
	if code, _, e := s.put(t, base()); code != 409 || e.Error.Code != "uid_conflict" {
		t.Errorf("same UID again: %d %+v", code, e)
	}
	if code, _, e := s.put(t, with("id", first.ID)); code != 400 || e.Error.Code != "if_match_required" {
		t.Errorf("replace without ifMatch: %d %+v", code, e)
	}
	if code, _, e := s.put(t, with("id", first.ID, "ifMatch", "stale")); code != 409 || e.Error.Code != "changed" {
		t.Errorf("stale ifMatch: %d %+v", code, e)
	}
	if code, _, e := s.put(t, with("uid", "gone", "ifMatch", "abc")); code != 409 || e.Error.Code != "changed" {
		t.Errorf("ifMatch on a new object: %d %+v", code, e)
	}
	code, second, e := s.put(t, with("id", first.ID, "ifMatch", first.ETag))
	if code != 200 || second.ETag == first.ETag || second.ID != first.ID {
		t.Fatalf("replace: %d %+v %+v", code, second, e)
	}
	other := vcardText("r2", "Other", "o@x.test")
	code, r2, _ := s.put(t, with("uid", "r2", "data", seal(t, s.pub, []byte(other)), "size", len(other)))
	if code != 201 {
		t.Fatalf("r2: %d", code)
	}
	if code, _, e := s.put(t, with("id", r2.ID, "ifMatch", r2.ETag)); code != 409 || e.Error.Code != "uid_conflict" {
		t.Errorf("replace with another object's UID: %d %+v", code, e)
	}

	// Listing, data, delete and the deletion in the next sync.
	var page struct {
		SyncSeq int64 `json:"syncSeq"`
		Items   []struct {
			ID         int64  `json:"id"`
			Sealed     bool   `json:"sealed"`
			EncSummary []byte `json:"encSummary"`
			Data       []byte `json:"data"`
			Size       int64  `json:"size"`
		} `json:"items"`
		Deleted []string `json:"deleted"`
		Next    *int64   `json:"next"`
	}
	if code := s.web.Get("/api/dav/objects?collectionId="+itoa(s.bookID)+"&data=1&limit=1", &page); code != 200 ||
		len(page.Items) != 1 || page.Next == nil || !page.Items[0].Sealed || len(page.Items[0].EncSummary) == 0 || len(page.Items[0].Data) == 0 {
		t.Fatalf("first page: %d %+v", code, page)
	}
	since := page.SyncSeq
	code, body, _ := download(t, s.env, s.web, "/api/dav/objects/"+itoa(first.ID)+"/data")
	if code != 200 || bytes.Contains([]byte(body), []byte("Refusals")) {
		t.Fatalf("data: %d", code)
	}
	var de apptest.APIError
	if code := s.web.Do(http.MethodDelete, "/api/dav/objects/"+itoa(r2.ID)+"?ifMatch=stale", nil, nil, &de); code != 409 {
		t.Errorf("delete with a stale ifMatch: %d", code)
	}
	if code := s.web.Delete("/api/dav/objects/" + itoa(r2.ID) + "?ifMatch=" + r2.ETag); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	page.Deleted = nil
	if code := s.web.Get("/api/dav/objects?collectionId="+itoa(s.bookID)+"&since="+itoa(since), &page); code != 200 ||
		len(page.Deleted) != 1 || page.Deleted[0] != r2.Name || len(page.Items) != 0 {
		t.Fatalf("sync after delete: %d %+v", code, page)
	}

	// A new address book with sealed properties, a move into it, and a batch.
	var coll struct {
		ID       int64  `json:"id"`
		EncProps []byte `json:"encProps"`
	}
	props := seal(t, s.pub, []byte(`{"displayName":"Work","description":""}`))
	if code := s.web.Post("/api/dav/collections", map[string]any{"kind": "addressbook", "encProps": props}, &coll); code != 201 || len(coll.EncProps) == 0 {
		t.Fatalf("create collection: %d", code)
	}
	var ce apptest.APIError
	if code := s.web.Do(http.MethodPost, "/api/dav/collections", map[string]any{"kind": "addressbook",
		"encProps": seal(t, s.bobPub, []byte(`{}`))}, nil, &ce); code != 400 || ce.Error.Code != "not_sealed" {
		t.Errorf("collection sealed to bob: %d %+v", code, ce)
	}
	var display string
	s.env.App.Store.Reader().QueryRowContext(s.ctx, `SELECT display_name FROM dav_collections WHERE id = ?`, coll.ID).Scan(&display)
	if display != "" {
		t.Errorf("sealed collection keeps a plaintext name %q", display)
	}
	if code := s.web.Post("/api/dav/objects/"+itoa(first.ID)+"/move", map[string]any{"collectionId": coll.ID, "ifMatch": second.ETag}, nil); code != 200 {
		t.Fatalf("move: %d", code)
	}
	var moved struct {
		Items []struct{ ID int64 } `json:"items"`
	}
	if s.web.Get("/api/dav/objects?collectionId="+itoa(coll.ID), &moved); len(moved.Items) != 1 || moved.Items[0].ID != first.ID {
		t.Fatalf("after move: %+v", moved)
	}
	b1 := vcardText("b1", "Batch One", "b1@x.test")
	var out map[string]any
	if code := s.web.Post("/api/dav/objects/batch", map[string]any{"collectionId": coll.ID,
		"items": []map[string]any{
			{"uid": "b1", "component": "VCARD", "data": seal(t, s.pub, []byte(b1)), "summary": seal(t, s.pub, summaryOf(t, b1)), "size": len(b1)},
			{"uid": "b2", "component": "VCARD", "data": seal(t, s.bobPub, []byte(b1)), "summary": seal(t, s.pub, summaryOf(t, b1)), "size": len(b1)},
		},
		"deletes": []map[string]any{{"id": first.ID, "ifMatch": second.ETag}, {"id": 999999}}}, &out); code != 200 {
		t.Fatalf("batch: %d", code)
	}
	results := out["results"].([]any)
	deleted := out["deleted"].([]any)
	r0, r1 := results[0].(map[string]any), results[1].(map[string]any)
	if r0["error"] != nil || r0["id"] == nil || r1["error"].(map[string]any)["code"] != "not_sealed" ||
		deleted[0].(map[string]any)["error"] != nil || deleted[1].(map[string]any)["error"].(map[string]any)["code"] != "not_found" {
		t.Fatalf("batch answer: %v", out)
	}
}

// armorMessage is ct ASCII-armored, as OpenPGP.js writes it.
func armorMessage(t *testing.T, ct []byte) string {
	t.Helper()
	var b bytes.Buffer
	w, err := armor.Encode(&b, "PGP MESSAGE", nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(ct)
	w.Close()
	return b.String()
}

// Once sealed, an object never goes back to plaintext, whichever path writes
// it (the trigger dav_objects_seal_only).
func TestSealedTriggerBlocksPlaintext(t *testing.T) {
	s := startSealed(t)
	res := s.putCard(t, "t1", vcardText("t1", "Trigger", "t@x.test"))
	err := s.env.App.Store.Write(s.ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(s.ctx, `UPDATE dav_objects SET sealed = 0, data = 'BEGIN:VCARD' WHERE id = ?`, res.ID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "cannot become plaintext") {
		t.Fatalf("sealed → plaintext: %v", err)
	}
	if sealed, _, _, _, _, _, _ := s.row(t, res.ID); !sealed {
		t.Fatal("the row became plaintext")
	}
}

// With "dav.seal" on, a DAV client's write is sealed on arrival (random
// ETag, nothing derived in plaintext), and an app password that does not
// unlock the key is refused with the hint to make a new one.
func TestSealOnSealsDAVWrites(t *testing.T) {
	s := startSealed(t)
	noKey := s.appPassword(t, "old phone", false)
	if err := s.env.App.Store.SetSetting(s.ctx, "dav.seal", "1"); err != nil {
		t.Fatal(err)
	}
	card := vcardText("w1", "Written By Phone", "phone@x.test")
	code, _, h := raw(t, s.env, "PUT", s.book+"w1.vcf", "ann@dav.test", s.app, card, "If-None-Match", "*")
	if code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	var id int64
	var etag string
	s.env.App.Store.Reader().QueryRowContext(s.ctx, `SELECT id, etag FROM dav_objects WHERE name = 'w1.vcf'`).Scan(&id, &etag)
	sealed, fn, search, data, size, _, emails := s.row(t, id)
	sum := sha256.Sum256([]byte(card))
	if !sealed || fn != "" || search != "" || emails != 0 || size != int64(len(card)) || bytes.Contains(data, []byte("Written")) ||
		etag == hex.EncodeToString(sum[:12]) || h.Get("ETag") != `"`+etag+`"` {
		t.Fatalf("sealed on arrival: sealed %v name %q emails %d etag %s", sealed, fn, emails, etag)
	}
	if code, body, _ := raw(t, s.env, "GET", s.book+"w1.vcf", "ann@dav.test", s.app, ""); code != 200 || body != card {
		t.Fatalf("GET: %d %q", code, body)
	}
	var enc []byte
	s.env.App.Store.Reader().QueryRowContext(s.ctx, `SELECT enc_summary FROM dav_objects WHERE id = ?`, id).Scan(&enc)
	if len(enc) == 0 {
		t.Fatal("no sealed summary")
	}
	code, body, h := raw(t, s.env, "PROPFIND", "/dav/", "ann@dav.test", noKey, "")
	if code != 401 || !strings.Contains(body, "Create a new app password") || h.Get("WWW-Authenticate") == "" {
		t.Fatalf("app password without a key slot: %d %s", code, body)
	}
	// The web API writes sealed too; the old JSON API still lists it for a
	// session that holds the key on the server (stage A).
	var created struct {
		ID int64 `json:"id"`
	}
	if code := s.web.Post("/api/contacts", map[string]any{"fullName": "Via Web", "emails": []map[string]string{{"value": "web@x.test"}}}, &created); code != 201 {
		t.Fatalf("web create: %d", code)
	}
	if sealed, fn, _, _, _, _, emails := s.row(t, created.ID); !sealed || fn != "" || emails != 0 {
		t.Fatalf("web create stored plaintext: %v %q %d", sealed, fn, emails)
	}
	var got struct {
		FullName string `json:"fullName"`
	}
	if code := s.web.Get("/api/contacts/"+itoa(created.ID), &got); code != 200 || got.FullName != "Via Web" {
		t.Fatalf("web read of a sealed contact: %d %+v", code, got)
	}
}

// Mail apps off still refuses DAV logins, cached ones included.
func TestSealedMailAppsOff(t *testing.T) {
	s := startSealed(t)
	if code, _, _ := raw(t, s.env, "PROPFIND", "/dav/", "ann@dav.test", s.app, ""); code != 207 {
		t.Fatalf("before: %d", code)
	}
	if err := s.env.App.Store.SetMailApps(s.ctx, s.ann.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := s.env.App.Store.BumpAuthEpoch(s.ctx, s.ann.ID); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{s.app, pw} {
		if code, body, _ := raw(t, s.env, "PROPFIND", "/dav/", "ann@dav.test", p, ""); code != 401 || strings.Contains(body, auth.AppPasswordRequiredMessage) {
			t.Fatalf("mail apps off: %d %s", code, body)
		}
	}
}

// Accounts without a key have no sealed API.
func TestSealedAPINeedsKey(t *testing.T) {
	s := startSealed(t)
	if err := s.env.App.Keys.Retire(s.ctx, s.ann.ID); err != nil {
		t.Fatal(err)
	}
	var e apptest.APIError
	if code := s.web.Do(http.MethodGet, "/api/dav/collections?kind=addressbook", nil, nil, &e); code != 404 || e.Error.Code != "no_key" {
		t.Fatalf("no key: %d %+v", code, e)
	}
}

// The storage limits count a card's sealed summary with its data, a summary
// is at most 8 KiB, and only cards have one: summaries cannot carry data
// past the limits.
func TestSealedSummaryLimits(t *testing.T) {
	s := startSealed(t, apptest.WithEnv("UPLANCEMAIL_DAV_MAX_OBJECT_BYTES", "4096"),
		apptest.WithEnv("UPLANCEMAIL_DAV_MAX_USER_BYTES", "20000"))
	pad := func(n int) []byte {
		b := make([]byte, n)
		rand.Read(b) // sealed data is not compressed; random bytes keep their size anyway
		return b
	}
	put := func(uid string, summary []byte) (int, apptest.APIError) {
		card := vcardText(uid, "Padded", uid+"@x.test")
		code, _, e := s.put(t, map[string]any{"collectionId": s.bookID, "uid": uid, "component": "VCARD",
			"data": seal(t, s.pub, []byte(card)), "summary": seal(t, s.pub, summary), "size": len(card)})
		return code, e
	}
	if code, e := put("big", pad(9000)); code != http.StatusRequestEntityTooLarge || e.Error.Code != "too_large" {
		t.Fatalf("a 9 KB summary: %d %+v", code, e)
	}
	stored := 0
	for i := range 4 {
		code, e := put("p"+itoa(int64(i)), pad(7000))
		if code == http.StatusInsufficientStorage && e.Error.Code == "contacts_limit" {
			break
		}
		if code != http.StatusCreated {
			t.Fatalf("card %d: %d %+v", i, code, e)
		}
		stored++
	}
	var total int64
	s.env.App.Store.Reader().QueryRowContext(s.ctx, `SELECT COALESCE(SUM(length(data) + COALESCE(length(enc_summary), 0)), 0)
		FROM dav_objects WHERE user_id = ?`, s.ann.ID).Scan(&total)
	if stored != 2 || total > 20000 {
		t.Fatalf("%d cards with 7 KB summaries stored, %d bytes under a 20000 byte limit", stored, total)
	}
	ev := event("e1", "With summary", "20261126T100000Z")
	code, _, e := s.put(t, map[string]any{"collectionId": s.calID, "uid": "e1", "component": "VEVENT",
		"data": seal(t, s.pub, []byte(ev)), "summary": seal(t, s.pub, []byte(`{}`)), "size": len(ev)})
	if code != http.StatusUnprocessableEntity || e.Error.Fields["summary"] == "" {
		t.Fatalf("an event with a summary: %d %+v", code, e)
	}
}

// The web app picks its path from "sealed" in the collections answer: on
// with dav.seal, and for an account that already has sealed data after
// dav.seal went off again.
func TestSealedFlag(t *testing.T) {
	s := startSealed(t)
	flag := func() bool {
		t.Helper()
		var out struct {
			Sealed *bool `json:"sealed"`
		}
		if code := s.web.Get("/api/dav/collections?kind=addressbook", &out); code != 200 || out.Sealed == nil {
			t.Fatalf("collections: %d %+v", code, out)
		}
		return *out.Sealed
	}
	if flag() {
		t.Fatal("sealed before anything was sealed")
	}
	if err := s.env.App.Store.SetSetting(s.ctx, "dav.seal", "1"); err != nil {
		t.Fatal(err)
	}
	if !flag() {
		t.Fatal("not sealed with dav.seal on")
	}
	card := vcardText("f1", "Flag Test", "flag@x.test")
	if code, _, _ := raw(t, s.env, "PUT", s.book+"f1.vcf", "ann@dav.test", s.app, card, "If-None-Match", "*"); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	if err := s.env.App.Store.SetSetting(s.ctx, "dav.seal", "0"); err != nil {
		t.Fatal(err)
	}
	if !flag() {
		t.Fatal("an account with sealed contacts fell back to the plaintext path")
	}
}

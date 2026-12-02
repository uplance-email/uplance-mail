package dav_test

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-vcard"
	"github.com/emersion/go-webdav"
	"github.com/emersion/go-webdav/caldav"
	"github.com/emersion/go-webdav/carddav"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	_ "uplancemail/internal/dav"
	_ "uplancemail/internal/domains"
	"uplancemail/internal/store"
	_ "uplancemail/internal/webmail"
)

const pw = "correct horse battery staple"

func start(t *testing.T, opts ...apptest.Option) *apptest.Env {
	env := apptest.Start(t, opts...)
	env.Domain("dav.test")
	env.User("ann@dav.test", pw)
	env.User("bob@dav.test", pw)
	return env
}

// raw sends one request with Basic credentials (user "" = none).
func raw(t *testing.T, env *apptest.Env, method, path, user, pass, body string, hdr ...string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, env.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 30 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func client(user, pass string) webdav.HTTPClient {
	return webdav.HTTPClientWithBasicAuth(&http.Client{Timeout: 30 * time.Second}, user, pass)
}

func vcardText(uid, fn, email string) string {
	return "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:" + uid + "\r\nFN:" + fn + "\r\nN:" + fn + ";;;;\r\nEMAIL;TYPE=work:" + email +
		"\r\nX-CUSTOM:keep me\r\nEND:VCARD\r\n"
}

func event(uid, summary, start string) string {
	return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:" + uid + "\r\nDTSTAMP:20261101T000000Z\r\n" +
		"DTSTART:" + start + "\r\nDURATION:PT1H\r\nSUMMARY:" + summary + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
}

func TestWellKnownAndOptions(t *testing.T) {
	env := start(t)
	for _, p := range []string{"/.well-known/carddav", "/.well-known/caldav"} {
		code, _, h := raw(t, env, "PROPFIND", p, "", "", "")
		if code != http.StatusMovedPermanently || h.Get("Location") != "/dav/" {
			t.Fatalf("%s: %d %q", p, code, h.Get("Location"))
		}
	}
	code, _, h := raw(t, env, "OPTIONS", "/dav/", "", "", "")
	if code != 200 || !strings.Contains(h.Get("DAV"), "addressbook") || !strings.Contains(h.Get("DAV"), "calendar-access") {
		t.Fatalf("OPTIONS: %d %v", code, h)
	}
	code, _, h = raw(t, env, "PROPFIND", "/dav/", "", "", "")
	if code != 401 || !strings.HasPrefix(h.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("anonymous PROPFIND: %d %v", code, h)
	}
	if strings.Contains(h.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("/dav got the /api sandbox CSP: %q", h.Get("Content-Security-Policy"))
	}
}

func TestCardDAVRoundTrip(t *testing.T) {
	env := start(t)
	ctx := context.Background()
	hc := client("ann@dav.test", pw)
	wc, err := webdav.NewClient(hc, env.URL+"/dav/")
	if err != nil {
		t.Fatal(err)
	}
	principal, err := wc.FindCurrentUserPrincipal(ctx)
	if err != nil || !strings.HasPrefix(principal, "/dav/principals/") {
		t.Fatalf("principal %q: %v", principal, err)
	}
	cc, _ := carddav.NewClient(hc, env.URL+"/dav/")
	home, err := cc.FindAddressBookHomeSet(ctx, principal)
	if err != nil || !strings.HasPrefix(home, "/dav/addressbooks/") {
		t.Fatalf("home %q: %v", home, err)
	}
	books, err := cc.FindAddressBooks(ctx, home)
	if err != nil || len(books) != 1 || books[0].Name != "Contacts" {
		t.Fatalf("books %+v: %v", books, err)
	}
	book := books[0].Path

	// Initial sync: empty.
	s0, err := cc.SyncCollection(ctx, book, &carddav.SyncQuery{})
	if err != nil || len(s0.Updated) != 0 || s0.SyncToken == "" {
		t.Fatalf("initial sync %+v: %v", s0, err)
	}

	for _, c := range []struct{ uid, fn, email string }{{"a1", "Alice Example", "alice@example.test"}, {"b2", "Bert Other", "bert@other.test"}} {
		code, body, h := raw(t, env, "PUT", book+c.uid+".vcf", "ann@dav.test", pw, vcardText(c.uid, c.fn, c.email),
			"Content-Type", "text/vcard", "If-None-Match", "*")
		if code != 201 || h.Get("ETag") == "" {
			t.Fatalf("PUT: %d %s", code, body)
		}
	}
	// If-None-Match: * on an existing member fails.
	if code, _, _ := raw(t, env, "PUT", book+"a1.vcf", "ann@dav.test", pw, vcardText("a1", "X", "x@x.test"), "If-None-Match", "*"); code != 412 {
		t.Fatalf("overwrite with If-None-Match: %d", code)
	}
	// Same UID under a different name is refused.
	if code, body, _ := raw(t, env, "PUT", book+"dup.vcf", "ann@dav.test", pw, vcardText("a1", "X", "x@x.test")); code != 403 ||
		!strings.Contains(body, "no-uid-conflict") {
		t.Fatalf("uid conflict: %d %s", code, body)
	}
	// Invalid data.
	if code, _, _ := raw(t, env, "PUT", book+"bad.vcf", "ann@dav.test", pw, "hello"); code != 400 {
		t.Fatalf("invalid vCard: %d", code)
	}

	ao, err := cc.GetAddressObject(ctx, book+"a1.vcf")
	if err != nil || ao.Card.PreferredValue(vcard.FieldFormattedName) != "Alice Example" || ao.ETag == "" {
		t.Fatalf("GET %+v: %v", ao, err)
	}
	found, err := cc.QueryAddressBook(ctx, book, &carddav.AddressBookQuery{
		DataRequest: carddav.AddressDataRequest{AllProp: true},
		PropFilters: []carddav.PropFilter{{Name: vcard.FieldEmail, TextMatches: []carddav.TextMatch{{Text: "other.test"}}}},
	})
	if err != nil || len(found) != 1 || found[0].Card.Value(vcard.FieldUID) != "b2" {
		t.Fatalf("query %+v: %v", found, err)
	}
	mg, err := cc.MultiGetAddressBook(ctx, book, &carddav.AddressBookMultiGet{Paths: []string{book + "a1.vcf", book + "b2.vcf"},
		DataRequest: carddav.AddressDataRequest{AllProp: true}})
	if err != nil || len(mg) != 2 {
		t.Fatalf("multiget %+v: %v", mg, err)
	}

	s1, err := cc.SyncCollection(ctx, book, &carddav.SyncQuery{SyncToken: s0.SyncToken})
	if err != nil || len(s1.Updated) != 2 || len(s1.Deleted) != 0 {
		t.Fatalf("sync 1 %+v: %v", s1, err)
	}
	// Delete with a stale If-Match fails, then succeeds.
	if code, _, _ := raw(t, env, "DELETE", book+"b2.vcf", "ann@dav.test", pw, "", "If-Match", `"nope"`); code != 412 {
		t.Fatalf("DELETE stale: %d", code)
	}
	if code, _, _ := raw(t, env, "DELETE", book+"b2.vcf", "ann@dav.test", pw, ""); code != 204 {
		t.Fatalf("DELETE: %d", code)
	}
	if code, _, _ := raw(t, env, "PUT", book+"a1.vcf", "ann@dav.test", pw, vcardText("a1", "Alice Changed", "alice@example.test"),
		"If-Match", `"`+ao.ETag+`"`); code != 204 {
		t.Fatalf("update: %d", code)
	}
	// (go-webdav's client cannot decode deletions, so read this one raw.)
	code, body, _ := raw(t, env, "REPORT", book, "ann@dav.test", pw,
		`<?xml version="1.0"?><d:sync-collection xmlns:d="DAV:"><d:sync-token>`+s1.SyncToken+`</d:sync-token><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>`,
		"Content-Type", "application/xml")
	if code != 207 || strings.Count(body, "<d:response>") != 2 ||
		!strings.Contains(body, "<d:href>"+book+"b2.vcf</d:href><d:status>HTTP/1.1 404 Not Found</d:status>") ||
		!strings.Contains(body, book+"a1.vcf") || strings.Contains(body, s1.SyncToken+"<") {
		t.Fatalf("sync 2: %d %s", code, body)
	}
	// Unknown token.
	if _, err := cc.SyncCollection(ctx, book, &carddav.SyncQuery{SyncToken: "urn:uplancemail:sync:999:1"}); err == nil {
		t.Fatal("bogus sync token accepted")
	}
	// CTag and sync token on the collection.
	code, body, _ = raw(t, env, "PROPFIND", book, "ann@dav.test", pw,
		`<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:cs="http://calendarserver.org/ns/"><d:prop><cs:getctag/><d:sync-token/><d:supported-report-set/><d:foo/></d:prop></d:propfind>`,
		"Depth", "0", "Content-Type", "application/xml")
	if code != 207 || !strings.Contains(body, "cs:getctag>urn:uplancemail:sync:") || !strings.Contains(body, "sync-collection") ||
		!strings.Contains(body, "404 Not Found") {
		t.Fatalf("collection PROPFIND: %d %s", code, body)
	}

	// Extended MKCOL creates a second address book; a bad name is refused.
	code, body, _ = raw(t, env, "MKCOL", home+"work/", "ann@dav.test", pw,
		`<?xml version="1.0"?><d:mkcol xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:set><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype><d:displayname>Work</d:displayname></d:prop></d:set></d:mkcol>`)
	if code != 201 {
		t.Fatalf("MKCOL: %d %s", code, body)
	}
	if books, _ := cc.FindAddressBooks(ctx, home); len(books) != 2 {
		t.Fatalf("books after MKCOL: %+v", books)
	}
	// MOVE between the user's books.
	if code, body, _ := raw(t, env, "MOVE", book+"a1.vcf", "ann@dav.test", pw, "", "Destination", env.URL+home+"work/a1.vcf"); code != 201 {
		t.Fatalf("MOVE: %d %s", code, body)
	}
	if code, _, _ := raw(t, env, "GET", home+"work/a1.vcf", "ann@dav.test", pw, ""); code != 200 {
		t.Fatalf("GET moved: %d", code)
	}
	// Path traversal and odd paths go nowhere.
	for _, p := range []string{"/dav/addressbooks/1/contacts/%2e%2e", "/dav/addressbooks/x/", "/dav/nothing/", "/dav/addressbooks/1/a/b/c/d"} {
		if code, _, _ := raw(t, env, "PROPFIND", p, "ann@dav.test", pw, ""); code != 404 && code != 301 {
			t.Fatalf("%s: %d", p, code)
		}
	}
}

func TestCalDAVRoundTrip(t *testing.T) {
	env := start(t)
	ctx := context.Background()
	hc := client("ann@dav.test", pw)
	wc, _ := webdav.NewClient(hc, env.URL+"/dav/")
	principal, err := wc.FindCurrentUserPrincipal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cc, _ := caldav.NewClient(hc, env.URL+"/dav/")
	home, err := cc.FindCalendarHomeSet(ctx, principal)
	if err != nil || !strings.HasPrefix(home, "/dav/calendars/") {
		t.Fatalf("home %q: %v", home, err)
	}
	cals, err := cc.FindCalendars(ctx, home)
	if err != nil || len(cals) != 1 || cals[0].Name != "Calendar" || len(cals[0].SupportedComponentSet) != 2 {
		t.Fatalf("calendars %+v: %v", cals, err)
	}
	calPath := cals[0].Path
	if code, body, _ := raw(t, env, "PUT", calPath+"e1.ics", "ann@dav.test", pw, event("e1", "Standup", "20261201T090000Z"),
		"Content-Type", "text/calendar"); code != 201 {
		t.Fatalf("PUT event: %d %s", code, body)
	}
	if code, _, _ := raw(t, env, "PUT", calPath+"e2.ics", "ann@dav.test", pw, event("e2", "Later", "20270601T090000Z")); code != 201 {
		t.Fatalf("PUT event 2: %d", code)
	}
	todo := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VTODO\r\nUID:t1\r\nDTSTAMP:20261101T000000Z\r\nSUMMARY:Do\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
	if code, _, _ := raw(t, env, "PUT", calPath+"t1.ics", "ann@dav.test", pw, todo); code != 201 {
		t.Fatalf("PUT todo: %d", code)
	}
	journal := strings.ReplaceAll(strings.ReplaceAll(todo, "VTODO", "VJOURNAL"), "UID:t1", "UID:j1")
	if code, body, _ := raw(t, env, "PUT", calPath+"j1.ics", "ann@dav.test", pw, journal); code != 403 || !strings.Contains(body, "supported-calendar-component") {
		t.Fatalf("PUT journal: %d %s", code, body)
	}
	co, err := cc.GetCalendarObject(ctx, calPath+"e1.ics")
	if err != nil || co.ETag == "" {
		t.Fatalf("GET event: %+v %v", co, err)
	}
	q := &caldav.CalendarQuery{
		CompRequest: caldav.CalendarCompRequest{Name: "VCALENDAR", AllProps: true, AllComps: true},
		CompFilter: caldav.CompFilter{Name: "VCALENDAR", Comps: []caldav.CompFilter{{Name: "VEVENT",
			Start: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)}}},
	}
	objs, err := cc.QueryCalendar(ctx, calPath, q)
	if err != nil || len(objs) != 1 || !strings.HasSuffix(objs[0].Path, "e1.ics") {
		t.Fatalf("time-range query %+v: %v", objs, err)
	}
	mg, err := cc.MultiGetCalendar(ctx, calPath, &caldav.CalendarMultiGet{Paths: []string{calPath + "e1.ics", calPath + "e2.ics"},
		CompRequest: caldav.CalendarCompRequest{Name: "VCALENDAR", AllProps: true, AllComps: true}})
	if err != nil || len(mg) != 2 {
		t.Fatalf("multiget %+v: %v", mg, err)
	}
	code, body, _ := raw(t, env, "REPORT", calPath, "ann@dav.test", pw,
		`<?xml version="1.0"?><c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><d:href>`+calPath+`e1.ics</d:href><d:href>`+calPath+`nope.ics</d:href></c:calendar-multiget>`)
	if code != 207 || !strings.Contains(body, "SUMMARY:Standup") || !strings.Contains(body, "nope.ics</d:href><d:status>HTTP/1.1 404") {
		t.Fatalf("raw multiget: %d %s", code, body)
	}
	s, err := cc.SyncCollection(ctx, calPath, &caldav.SyncQuery{})
	if err != nil || len(s.Updated) != 3 {
		t.Fatalf("sync %+v: %v", s, err)
	}
	// Limited sync: truncated answer, the token resumes.
	code, body, _ = raw(t, env, "REPORT", calPath, "ann@dav.test", pw,
		`<?xml version="1.0"?><d:sync-collection xmlns:d="DAV:"><d:sync-token/><d:sync-level>1</d:sync-level><d:limit><d:nresults>1</d:nresults></d:limit><d:prop><d:getetag/></d:prop></d:sync-collection>`,
		"Content-Type", "application/xml")
	if code != 207 || !strings.Contains(body, "507 Insufficient Storage") || strings.Count(body, "getetag>") != 2 {
		t.Fatalf("limited sync: %d %s", code, body)
	}

	// MKCALENDAR with tasks only, then PROPPATCH the color.
	code, body, _ = raw(t, env, "MKCALENDAR", home+"tasks/", "ann@dav.test", pw,
		`<?xml version="1.0"?><c:mkcalendar xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:set><d:prop><d:displayname>Tasks</d:displayname><c:supported-calendar-component-set><c:comp name="VTODO"/></c:supported-calendar-component-set></d:prop></d:set></c:mkcalendar>`)
	if code != 201 {
		t.Fatalf("MKCALENDAR: %d %s", code, body)
	}
	if code, _, _ := raw(t, env, "MKCALENDAR", home+"tasks/", "ann@dav.test", pw, ""); code != 405 {
		t.Fatalf("MKCALENDAR again: %d", code)
	}
	code, body, _ = raw(t, env, "PROPPATCH", home+"tasks/", "ann@dav.test", pw,
		`<?xml version="1.0"?><d:propertyupdate xmlns:d="DAV:" xmlns:a="http://apple.com/ns/ical/"><d:set><d:prop><a:calendar-color>#FF0000FF</a:calendar-color><a:other>x</a:other></d:prop></d:set></d:propertyupdate>`)
	if code != 207 || !strings.Contains(body, "200 OK") {
		t.Fatalf("PROPPATCH: %d %s", code, body)
	}
	cals, _ = cc.FindCalendars(ctx, home)
	if len(cals) != 2 {
		t.Fatalf("calendars after MKCALENDAR: %+v", cals)
	}
	code, body, _ = raw(t, env, "PROPFIND", home+"tasks/", "ann@dav.test", pw, "", "Depth", "0")
	if code != 207 || !strings.Contains(body, "#FF0000FF") {
		t.Fatalf("color: %d %s", code, body)
	}
	if code, _, _ := raw(t, env, "PUT", home+"tasks/e9.ics", "ann@dav.test", pw, event("e9", "x", "20261201T090000Z")); code != 403 {
		t.Fatalf("event into task list: %d", code)
	}
	if code, _, _ := raw(t, env, "DELETE", home+"tasks/", "ann@dav.test", pw, ""); code != 204 {
		t.Fatalf("DELETE calendar: %d", code)
	}
}

func TestAuthAndIsolation(t *testing.T) {
	env := start(t)
	ctx := context.Background()
	ann, _ := env.App.Store.UserByEmail(ctx, "ann@dav.test")
	bob, _ := env.App.Store.UserByEmail(ctx, "bob@dav.test")
	annBook := "/dav/addressbooks/" + itoa(ann.ID) + "/contacts/"
	if code, _, _ := raw(t, env, "PUT", annBook+"a.vcf", "ann@dav.test", pw, vcardText("a", "Secret Friend", "friend@x.test")); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	if code, _, h := raw(t, env, "PROPFIND", "/dav/", "ann@dav.test", "wrong password", ""); code != 401 || h.Get("WWW-Authenticate") == "" {
		t.Fatalf("wrong password: %d", code)
	}
	if code, _, _ := raw(t, env, "PROPFIND", "/dav/", "nobody@dav.test", pw, ""); code != 401 {
		t.Fatalf("unknown user: %d", code)
	}
	// App password.
	plain, _, err := env.App.Auth.CreateAppPassword(ctx, ann.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := raw(t, env, "GET", annBook+"a.vcf", "ann@dav.test", plain, ""); code != 200 {
		t.Fatalf("app password: %d", code)
	}
	// Bob cannot reach Ann's data, by path or by multiget href.
	for _, m := range []string{"GET", "PROPFIND", "DELETE"} {
		if code, _, _ := raw(t, env, m, annBook+"a.vcf", "bob@dav.test", pw, ""); code != 404 {
			t.Fatalf("bob %s ann's card: %d", m, code)
		}
	}
	if code, _, _ := raw(t, env, "PUT", annBook+"evil.vcf", "bob@dav.test", pw, vcardText("e", "E", "e@x.test")); code != 404 {
		t.Fatalf("bob PUT into ann's book: %d", code)
	}
	bobBook := "/dav/addressbooks/" + itoa(bob.ID) + "/contacts/"
	code, body, _ := raw(t, env, "REPORT", bobBook, "bob@dav.test", pw,
		`<?xml version="1.0"?><card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><card:address-data/></d:prop><d:href>`+annBook+`a.vcf</d:href></card:addressbook-multiget>`)
	if code != 207 || strings.Contains(body, "Secret Friend") || !strings.Contains(body, "404") {
		t.Fatalf("bob multiget: %d %s", code, body)
	}
	if code, body, _ := raw(t, env, "PROPFIND", bobBook, "bob@dav.test", pw, "", "Depth", "1"); code != 207 || strings.Contains(body, "a.vcf") {
		t.Fatalf("bob listing: %d %s", code, body)
	}
	// Changing the password ends cached logins.
	if err := env.App.Auth.SetPassword(ctx, ann.ID, "another long password 123", ""); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := raw(t, env, "PROPFIND", "/dav/", "ann@dav.test", pw, ""); code != 401 {
		t.Fatalf("old password after change: %d", code)
	}
}

// With 2FA on, the account password is refused with the same hint IMAP and
// SMTP give; an app password still works.
func TestAppPasswordRequiredMessage(t *testing.T) {
	env := start(t)
	ctx := context.Background()
	ann, _ := env.App.Store.UserByEmail(ctx, "ann@dav.test")
	err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_totp (user_id, secret, confirmed_at, created_at) VALUES (?, 'JBSWY3DPEHPK3PXP', ?, ?)`,
			ann.ID, tx.Now(), tx.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	code, body, h := raw(t, env, "PROPFIND", "/dav/", "ann@dav.test", pw, "")
	if code != 401 || !strings.HasPrefix(h.Get("WWW-Authenticate"), "Basic") || !strings.Contains(body, auth.AppPasswordRequiredMessage) {
		t.Fatalf("account password with 2FA on: %d %q %v", code, body, h)
	}
	if code, body, _ := raw(t, env, "PROPFIND", "/dav/", "ann@dav.test", "wrong password", ""); code != 401 || strings.Contains(body, auth.AppPasswordRequiredMessage) {
		t.Fatalf("wrong password must not get the hint: %d %q", code, body)
	}
	plain, _, err := env.App.Auth.CreateAppPassword(ctx, ann.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := raw(t, env, "PROPFIND", "/dav/", "ann@dav.test", plain, "", "Depth", "0"); code != 207 {
		t.Fatalf("app password with 2FA on: %d", code)
	}
}

func TestRequireTLS(t *testing.T) {
	env := start(t, apptest.WithEnv("UPLANCEMAIL_DAV_REQUIRE_TLS", "1"))
	if code, _, h := raw(t, env, "PROPFIND", "/dav/", "ann@dav.test", pw, ""); code != 403 || h.Get("WWW-Authenticate") != "" {
		t.Fatalf("plain HTTP: %d", code)
	}
	if code, _, _ := raw(t, env, "PROPFIND", "/dav/", "ann@dav.test", pw, "", "X-Forwarded-Proto", "https"); code != 207 {
		t.Fatalf("behind TLS proxy: %d", code)
	}
}

func TestLimits(t *testing.T) {
	env := start(t, apptest.WithEnv("UPLANCEMAIL_DAV_MAX_OBJECT_BYTES", "400"), apptest.WithEnv("UPLANCEMAIL_DAV_MAX_OBJECTS", "2"),
		apptest.WithEnv("UPLANCEMAIL_DAV_RATE", "40"))
	ann, _ := env.App.Store.UserByEmail(context.Background(), "ann@dav.test")
	book := "/dav/addressbooks/" + itoa(ann.ID) + "/contacts/"
	big := vcardText("big", strings.Repeat("x", 500), "big@x.test")
	if code, body, _ := raw(t, env, "PUT", book+"big.vcf", "ann@dav.test", pw, big); code != 403 || !strings.Contains(body, "max-resource-size") {
		t.Fatalf("too large: %d %s", code, body)
	}
	for i, uid := range []string{"a", "b"} {
		if code, _, _ := raw(t, env, "PUT", book+uid+".vcf", "ann@dav.test", pw, vcardText(uid, "N", "n@x.test")); code != 201 {
			t.Fatalf("PUT %d: %d", i, code)
		}
	}
	if code, _, _ := raw(t, env, "PUT", book+"c.vcf", "ann@dav.test", pw, vcardText("c", "N", "n@x.test")); code != 507 {
		t.Fatalf("over the object limit: %d", code)
	}
	// Replacing an existing object stays within the limit.
	if code, _, _ := raw(t, env, "PUT", book+"a.vcf", "ann@dav.test", pw, vcardText("a", "M", "n@x.test")); code != 204 {
		t.Fatalf("replace at the limit: %d", code)
	}
	limited := false
	for i := 0; i < 50 && !limited; i++ {
		code, _, h := raw(t, env, "PROPFIND", "/dav/", "ann@dav.test", pw, "", "Depth", "0")
		limited = code == 429 && h.Get("Retry-After") != ""
	}
	if !limited {
		t.Fatal("request rate is not limited")
	}
}

type contact struct {
	ID       int64  `json:"id"`
	BookID   int64  `json:"bookId"`
	FullName string `json:"fullName"`
	Emails   []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"emails"`
	UID        string   `json:"uid"`
	HasPhoto   bool     `json:"hasPhoto"`
	Categories []string `json:"categories"`
	Phones     []struct {
		Value string `json:"value"`
	} `json:"phones"`
}

func TestContactsAPI(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	var books struct {
		Items []struct {
			ID    int64  `json:"id"`
			Count int64  `json:"count"`
			URL   string `json:"url"`
		} `json:"items"`
	}
	if code := c.Get("/api/contacts/books", &books); code != 200 || len(books.Items) != 1 || !strings.Contains(books.Items[0].URL, "/dav/addressbooks/") {
		t.Fatalf("books: %d %+v", code, books)
	}
	var made contact
	in := map[string]any{"fullName": "Zoe Zebra", "emails": []map[string]string{{"type": "home", "value": "zoe@zoo.test"}},
		"phones": []map[string]string{{"type": "cell", "value": "+1 555"}}}
	if code := c.Post("/api/contacts", in, &made); code != 201 || made.ID == 0 || made.FullName != "Zoe Zebra" {
		t.Fatalf("create: %d %+v", code, made)
	}
	if code := c.Post("/api/contacts", map[string]any{"fullName": ""}, nil); code != 422 {
		t.Fatalf("empty contact: %d", code)
	}
	// Visible over CardDAV; a client-added property survives a web edit.
	ann, _ := env.App.Store.UserByEmail(context.Background(), "ann@dav.test")
	book := "/dav/addressbooks/" + itoa(ann.ID) + "/contacts/"
	code, body, _ := raw(t, env, "PROPFIND", book, "ann@dav.test", pw, "", "Depth", "1")
	if code != 207 || strings.Count(body, ".vcf") != 1 {
		t.Fatalf("DAV listing: %d %s", code, body)
	}
	if code, _, _ := raw(t, env, "PUT", book+"dav.vcf", "ann@dav.test", pw, vcardText("dav-1", "Alfred Dav", "alfred@dav.test")); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	var page struct {
		Items []contact `json:"items"`
	}
	if code := c.Get("/api/contacts", &page); code != 200 || len(page.Items) != 2 || page.Items[0].FullName != "Alfred Dav" {
		t.Fatalf("list: %d %+v", code, page)
	}
	if code := c.Get("/api/contacts?q=zoo.test", &page); code != 200 || len(page.Items) != 1 {
		t.Fatalf("search: %d %+v", code, page)
	}
	if code := c.Get("/api/contacts?q=alfred", &page); code != 200 || len(page.Items) != 1 {
		t.Fatalf("search alfred: %d", code)
	}
	alfred := page.Items[0].ID
	if code := c.Put("/api/contacts/"+itoa(alfred), map[string]any{"fullName": "Alfred D.", "emails": []map[string]string{{"value": "alfred@dav.test"}}}, nil); code != 200 {
		t.Fatalf("update: %d", code)
	}
	_, card, _ := raw(t, env, "GET", book+"dav.vcf", "ann@dav.test", pw, "")
	if !strings.Contains(card, "X-CUSTOM:keep me") || !strings.Contains(card, "FN:Alfred D.") {
		t.Fatalf("edited card: %s", card)
	}
	// Recipient autocomplete includes address book contacts.
	var sug struct {
		Items []struct{ Email, Name string } `json:"items"`
	}
	if code := c.Get("/api/search/contacts?q=zoe", &sug); code != 200 || len(sug.Items) != 1 || sug.Items[0].Email != "zoe@zoo.test" {
		t.Fatalf("autocomplete: %d %+v", code, sug)
	}
	// Export, import (one new, one update).
	req, _ := http.NewRequest("GET", env.URL+"/api/contacts/export", nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	exp, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || strings.Count(string(exp), "BEGIN:VCARD") != 2 || !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("export: %d %s", resp.StatusCode, exp)
	}
	var res struct{ Created, Updated, Skipped int }
	imp := vcardText("dav-1", "Alfred Imported", "alfred@dav.test") + "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:No Uid\r\nEND:VCARD\r\n"
	if code := c.Post("/api/contacts/import", map[string]any{"data": imp}, &res); code != 200 || res.Created != 1 || res.Updated != 1 {
		t.Fatalf("import: %d %+v", code, res)
	}
	if code := c.Delete("/api/contacts/" + itoa(made.ID)); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	// Another user cannot see or touch the contact.
	b := env.Login("bob@dav.test", pw)
	if code := b.Get("/api/contacts/"+itoa(alfred), nil); code != 404 {
		t.Fatalf("bob GET: %d", code)
	}
	if code := b.Delete("/api/contacts/" + itoa(alfred)); code != 404 {
		t.Fatalf("bob DELETE: %d", code)
	}
	var info map[string]any
	if code := c.Get("/api/contacts/dav", &info); code != 200 || !strings.Contains(info["carddavUrl"].(string), "/dav/addressbooks/") {
		t.Fatalf("dav info: %d %+v", code, info)
	}
}

func TestMobileConfigHasDAV(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	req, _ := http.NewRequest("GET", env.URL+"/api/domains/mobileconfig", nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s := string(b)
	if resp.StatusCode != 200 || !strings.Contains(s, "com.apple.carddav.account") || !strings.Contains(s, "com.apple.caldav.account") ||
		!strings.Contains(s, "<key>CalDAVUsername</key><string>ann@dav.test</string>") {
		t.Fatalf("mobileconfig: %d %s", resp.StatusCode, s)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

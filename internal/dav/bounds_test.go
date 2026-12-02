package dav_test

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
)

func paths(t *testing.T, env *apptest.Env) (book, calendar string) {
	t.Helper()
	ann, err := env.App.Store.UserByEmail(context.Background(), "ann@dav.test")
	if err != nil {
		t.Fatal(err)
	}
	return "/dav/addressbooks/" + itoa(ann.ID) + "/contacts/", "/dav/calendars/" + itoa(ann.ID) + "/calendar/"
}

// What is derived from a card (its name on every address, the search
// text) is not counted against the DAV storage limits, so it must be small
// whatever the card says: a 36 KB card used to write 20 MB.
func TestCardDerivedFieldsAreBounded(t *testing.T) {
	env := start(t)
	book, _ := paths(t, env)
	card := func(name, emails int) string {
		var b strings.Builder
		b.WriteString("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:amp\r\nFN:" + strings.Repeat("N", name) + "\r\n")
		for i := range emails {
			fmt.Fprintf(&b, "EMAIL:a%d@b.c\r\n", i)
		}
		b.WriteString("END:VCARD\r\n")
		return b.String()
	}
	// Past the contact field limits (a 1,000 character name, 100 addresses):
	// refused.
	for _, c := range []string{card(20<<10, 1), card(10, 1000)} {
		if code, _, _ := raw(t, env, "PUT", book+"amp.vcf", "ann@dav.test", pw, c, "Content-Type", "text/vcard"); code != 400 {
			t.Fatalf("PUT past the limits: %d", code)
		}
	}
	b := card(1000, 100)
	if code, body, _ := raw(t, env, "PUT", book+"amp.vcf", "ann@dav.test", pw, b, "Content-Type", "text/vcard"); code != 201 {
		t.Fatalf("PUT: %d %s", code, body)
	}
	db := env.App.Store.Reader()
	var rows, derived, name, search int64
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(length(name) + length(email)), 0) FROM dav_emails`).Scan(&rows, &derived); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT length(full_name), length(search) FROM dav_objects WHERE name = 'amp.vcf'`).Scan(&name, &search); err != nil {
		t.Fatal(err)
	}
	if rows == 0 || rows > 100 || derived > 64<<10 || name > 255 || search > 4096 {
		t.Fatalf("a %d byte card stored %d address rows holding %d bytes, a %d byte name and %d bytes of search text",
			len(b), rows, derived, name, search)
	}
	// The card itself is kept as it was sent.
	if code, body, _ := raw(t, env, "GET", book+"amp.vcf", "ann@dav.test", pw, ""); code != 200 || !strings.Contains(body, "a99@b.c") {
		t.Fatalf("GET: %d, %d bytes", code, len(body))
	}
}

// An href repeated in a multiget is answered once: 300 times the same 100 KB
// card used to make a 30 MB answer from a 16 KB request.
func TestMultigetRepeatedHref(t *testing.T) {
	env := start(t)
	book, _ := paths(t, env)
	card := "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:big\r\nFN:Big\r\nNOTE:" + strings.Repeat("x", 100<<10) + "\r\nEND:VCARD\r\n"
	if code, body, _ := raw(t, env, "PUT", book+"big.vcf", "ann@dav.test", pw, card, "Content-Type", "text/vcard"); code != 201 {
		t.Fatalf("PUT: %d %s", code, body)
	}
	q := `<card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><card:address-data/></d:prop>` +
		strings.Repeat(`<d:href>`+book+`big.vcf</d:href>`, 300) + `</card:addressbook-multiget>`
	code, body, _ := raw(t, env, "REPORT", book, "ann@dav.test", pw, q, "Depth", "1")
	if code != 207 || !strings.Contains(body, "UID:big") || len(body) > 2*len(card) {
		t.Fatalf("multiget: %d, %d bytes for a %d byte card", code, len(body), len(card))
	}
}

var hrefRe = regexp.MustCompile(`<d:href>([^<]+\.vcf)</d:href>`)

// One answer is at most about 32 MiB: a multiget refuses the hrefs beyond
// it, a sync report stops and hands out a token for the rest, and a listing
// with data is refused. (They used to be built in memory whatever their
// size, as often as there were requests.)
func TestLargeAnswersAreBounded(t *testing.T) {
	env := start(t)
	book, _ := paths(t, env)
	const n = 20
	note := strings.Repeat("x", 1900<<10)
	var hrefs strings.Builder
	for i := range n {
		name := fmt.Sprintf("c%02d.vcf", i)
		card := fmt.Sprintf("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c%02d\r\nFN:C %d\r\nNOTE:%s\r\nEND:VCARD\r\n", i, i, note)
		if code, body, _ := raw(t, env, "PUT", book+name, "ann@dav.test", pw, card, "Content-Type", "text/vcard"); code != 201 {
			t.Fatalf("PUT %s: %d %s", name, code, body)
		}
		hrefs.WriteString("<d:href>" + book + name + "</d:href>")
	}
	const limit = 36 << 20 // 32 MiB plus the member that crosses it
	const ns = ` xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"`
	const data = `<d:prop><d:getetag/><card:address-data/></d:prop>`

	code, body, _ := raw(t, env, "REPORT", book, "ann@dav.test", pw,
		`<card:addressbook-multiget`+ns+`>`+data+hrefs.String()+`</card:addressbook-multiget>`, "Depth", "1")
	full, refused := strings.Count(body, "BEGIN:VCARD"), strings.Count(body, "507 Insufficient Storage")
	if code != 207 || len(body) > limit || refused == 0 || full+refused != n {
		t.Fatalf("multiget: %d, %d bytes, %d cards, %d refused", code, len(body), full, refused)
	}

	// sync-collection: two rounds deliver every card exactly once.
	got := map[string]int{}
	token := ""
	for round := 1; ; round++ {
		code, body, _ = raw(t, env, "REPORT", book, "ann@dav.test", pw,
			`<d:sync-collection`+ns+`><d:sync-token>`+token+`</d:sync-token><d:sync-level>1</d:sync-level>`+data+`</d:sync-collection>`)
		if code != 207 || len(body) > limit {
			t.Fatalf("sync round %d: %d, %d bytes", round, code, len(body))
		}
		for _, m := range hrefRe.FindAllStringSubmatch(body, -1) {
			got[m[1]]++
		}
		i := strings.Index(body, "<d:sync-token>")
		if i < 0 {
			t.Fatalf("sync round %d: no token", round)
		}
		token = body[i+len("<d:sync-token>") : strings.Index(body, "</d:sync-token>")]
		truncated := strings.Contains(body, "507 Insufficient Storage")
		if round == 1 && !truncated {
			t.Fatal("the first sync answer was not truncated")
		}
		if !truncated {
			break
		}
		if round > 5 {
			t.Fatal("sync does not finish")
		}
	}
	if len(got) != n {
		t.Fatalf("sync delivered %d of %d cards", len(got), n)
	}
	for name, times := range got {
		if times != 1 {
			t.Fatalf("%s delivered %d times", name, times)
		}
	}

	// A listing or query with data that does not fit is refused or cut; without data it is fine.
	if code, body, _ = raw(t, env, "PROPFIND", book, "ann@dav.test", pw, `<d:propfind`+ns+`>`+data+`</d:propfind>`, "Depth", "1"); code != 507 {
		t.Fatalf("PROPFIND with data: %d, %d bytes", code, len(body))
	}
	if code, body, _ = raw(t, env, "PROPFIND", book, "ann@dav.test", pw, `<d:propfind`+ns+`><d:prop><d:getetag/></d:prop></d:propfind>`, "Depth", "1"); code != 207 ||
		len(hrefRe.FindAllString(body, -1)) != n {
		t.Fatalf("PROPFIND without data: %d, %d bytes", code, len(body))
	}
	code, body, _ = raw(t, env, "REPORT", book, "ann@dav.test", pw, `<card:addressbook-query`+ns+`>`+data+`</card:addressbook-query>`, "Depth", "1")
	if code != 207 || len(body) > limit || !strings.Contains(body, "507 Insufficient Storage") {
		t.Fatalf("addressbook-query with data: %d, %d bytes", code, len(body))
	}
}

// The time range of a recurring event is tested by stepping through its
// occurrences, a bounded number per request: a rule like FREQ=SECONDLY with
// an open-ended range used to be expanded without end.
func TestRecurringEventsInTimeRange(t *testing.T) {
	env := start(t)
	_, calendar := paths(t, env)
	put := func(uid, start, rule string) {
		t.Helper()
		ev := strings.Replace(event(uid, uid, start), "SUMMARY:", "RRULE:"+rule+"\r\nSUMMARY:", 1)
		if code, body, _ := raw(t, env, "PUT", calendar+uid+".ics", "ann@dav.test", pw, ev, "Content-Type", "text/calendar"); code != 201 {
			t.Fatalf("PUT %s: %d %s", uid, code, body)
		}
	}
	query := func(attrs string) string {
		t.Helper()
		q := `<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop><c:filter>` +
			`<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range ` + attrs + `/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`
		code, body, _ := raw(t, env, "REPORT", calendar, "ann@dav.test", pw, q, "Depth", "1")
		if code != 207 {
			t.Fatalf("calendar-query %s: %d %s", attrs, code, body)
		}
		return body
	}
	put("weekly", "20260105T090000Z", "FREQ=WEEKLY")
	put("ended", "20260105T090000Z", "FREQ=DAILY;COUNT=3")
	if body := query(`start="20260301T000000Z" end="20260308T000000Z"`); !strings.Contains(body, "weekly.ics") || strings.Contains(body, "ended.ics") {
		t.Fatalf("a week in March: %s", body)
	}
	if body := query(`start="20260105T000000Z" end="20260106T000000Z"`); !strings.Contains(body, "weekly.ics") || !strings.Contains(body, "ended.ics") {
		t.Fatalf("the first day: %s", body)
	}
	if body := query(`start="20250101T000000Z" end="20250201T000000Z"`); strings.Contains(body, ".ics") {
		t.Fatalf("before the events begin: %s", body)
	}

	put("everysecond", "20200101T000000Z", "FREQ=SECONDLY")
	t0 := time.Now()
	body := query(`start="20300101T000000Z"`) // a billion occurrences before this range
	if d := time.Since(t0); d > 10*time.Second {
		t.Fatalf("the query took %s", d)
	}
	// Too many occurrences to step through: listed rather than hidden.
	if !strings.Contains(body, "everysecond.ics") || !strings.Contains(body, "weekly.ics") || strings.Contains(body, "ended.ics") {
		t.Fatalf("open-ended range: %s", body)
	}

	// Rules that never match: rrule-go looked for the first occurrence of
	// these period by period up to the year 9999, within one step that
	// nothing could interrupt (a CPU stayed busy after the request ended).
	put("never", "20200101T000000Z", "FREQ=SECONDLY;INTERVAL=2;BYSECOND=1")
	put("neverhourly", "20200101T000000Z", "FREQ=HOURLY;INTERVAL=2;BYHOUR=1")
	done := make(chan string, 1)
	go func() { done <- query(`start="20260301T000000Z" end="20260308T000000Z"`) }()
	select {
	case body := <-done:
		if !strings.Contains(body, "never.ics") || !strings.Contains(body, "neverhourly.ics") || !strings.Contains(body, "weekly.ics") {
			t.Fatalf("rules that never match: %s", body)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a calendar-query over rules that never match does not end")
	}
}

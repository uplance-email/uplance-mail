package dav_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/dav"
	"uplancemail/internal/store"
)

// secure_delete is on for the store's connections; before the job's
// checkpoint the replaced pages are still in the WAL, and after the pass
// (checkpoint and the final VACUUM) neither the database file nor the WAL
// holds any of the plaintext, a large card's overflow pages and its address
// rows included.
func TestSealJobCheckpointLeavesNoPlaintext(t *testing.T) {
	s := startSealed(t)
	var writer, reader int
	if err := s.env.App.Store.Write(s.ctx, func(tx *store.Tx) error {
		return tx.QueryRowContext(s.ctx, `PRAGMA secure_delete`).Scan(&writer)
	}); err != nil || writer != 1 {
		t.Fatalf("secure_delete on the writer: %d %v", writer, err)
	}
	if err := s.env.App.Store.Reader().QueryRowContext(s.ctx, `PRAGMA secure_delete`).Scan(&reader); err != nil || reader != 1 {
		t.Fatalf("secure_delete on a reader: %d %v", reader, err)
	}
	card := "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:w1\r\nFN:Wombatname Plain\r\nEMAIL:wombat@wombatmail.test\r\nNOTE:" +
		strings.Repeat("Wombatnote ", 1200) + "\r\nEND:VCARD\r\n" // about 13 KB: overflow pages
	s.davPut(t, s.book+"w1.vcf", card, 201)
	s.davPut(t, s.cal+"w2.ics", event("w2", "Wombatevent", "20261126T100000Z"), 201)
	s.sealOn(t, true)
	if c, err := dav.SealRound(s.ctx, s.env.App); err != nil || c.Objects != 2 {
		t.Fatalf("round: %+v %v", c, err)
	}
	if hits := filesWith(t, s.env.Cfg.DataDir, "Wombatname"); len(hits) == 0 {
		t.Fatal("the plaintext is in no file before the checkpoint: the test does not test")
	}
	s.sealAll(t) // nothing left: the checkpoint
	s.checkpointed(t)
	db := filepath.Join(s.env.Cfg.DataDir, "uplancemail.db")
	for _, f := range []string{db, db + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		for _, m := range []string{"Wombatname", "Wombatnote", "wombatmail", "Wombatevent"} {
			if bytes.Contains(b, []byte(m)) {
				t.Errorf("%s still holds %q", filepath.Base(f), m)
			}
		}
	}
	if hits := filesWith(t, s.env.Cfg.DataDir, "Wombat"); len(hits) > 0 {
		t.Fatalf("plaintext in %v", hits)
	}
	if code, body, _ := raw(t, s.env, "GET", s.book+"w1.vcf", "ann@dav.test", s.app, ""); code != 200 || body != card {
		t.Fatalf("GET after the checkpoint: %d", code)
	}
}

// A failed checkpoint (of any kind) is not retried every round: the job
// waits a minute, then twice as long after each failure in a row, never
// longer than the cap; a success clears the flag and the backoff. (The
// VACUUM fails throughout, so every round falls back to the checkpoint.)
func TestSealJobCheckpointBackoff(t *testing.T) {
	s := startSealed(t)
	vacuums := 0
	dav.SetSealCompact(s.env.App, func(context.Context) error { vacuums++; return errors.New("no room") })
	s.davPut(t, s.book+"b1.vcf", vcardText("b1", "Backoff", "b1@x.test"), 201)
	s.sealOn(t, true)
	clock := time.Now()
	dav.SetSealClock(s.env.App, func() time.Time { return clock })
	calls, fail := 0, true
	dav.SetSealCheckpoint(s.env.App, func(context.Context) error {
		calls++
		if fail {
			return errors.New("database or disk is full")
		}
		return nil
	})
	round := func(wantCalls int) {
		t.Helper()
		if _, err := dav.SealRound(s.ctx, s.env.App); err != nil {
			t.Fatal(err)
		}
		if calls != wantCalls {
			t.Fatalf("at +%s: %d checkpoints, want %d", clock.Sub(time.Time{}).Round(time.Second), calls, wantCalls)
		}
	}
	if c, err := dav.SealRound(s.ctx, s.env.App); err != nil || c.Objects != 1 || calls != 0 {
		t.Fatalf("sealing round: %+v %v, %d checkpoints", c, err, calls)
	}
	round(1) // fails: next try in a minute
	clock = clock.Add(30 * time.Second)
	round(1)
	clock = clock.Add(31 * time.Second)
	round(2) // fails: two minutes
	clock = clock.Add(119 * time.Second)
	round(2)
	clock = clock.Add(2 * time.Second)
	round(3) // fails: four minutes
	if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCheckpointPending); v != "1" {
		t.Fatal("the flag went although the checkpoint failed")
	}
	fail = false
	clock = clock.Add(4*time.Minute + time.Second)
	round(4)
	if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCheckpointPending); v == "1" {
		t.Fatal("flag not cleared after the checkpoint")
	}
	round(4) // nothing pending

	// The wait never grows past the cap.
	fail = true
	if err := s.env.App.Store.SetSetting(s.ctx, dav.SettingSealCheckpointPending, "1"); err != nil {
		t.Fatal(err)
	}
	for i := range 14 {
		round(5 + i)
		clock = clock.Add(dav.SealCheckpointMaxWait + time.Second)
	}
	// The VACUUM backs off on its own: 5 minutes, doubling, at most 6 hours.
	if vacuums < 3 || vacuums > 12 {
		t.Fatalf("%d VACUUM attempts over %s", vacuums, 14*dav.SealCheckpointMaxWait)
	}
}

// The checkpoint is not enough: unused space inside the database's pages
// can still hold pieces of the plaintext after sealing (here, where the
// rows of a user without a key share the pages). The VACUUM once the
// backlog is done removes them. (The first part checks that remnants
// exist, so the test fails without the VACUUM.)
func TestSealJobVacuumRemovesRemnants(t *testing.T) {
	s := startSealed(t, apptest.WithEnv("UPLANCEMAIL_DAV_RATE", "100000"))
	carl := s.env.User("carl@dav.test", pw) // no key: his cards stay as they are
	carlBook := "/dav/addressbooks/" + itoa(carl.ID) + "/contacts/"
	const n = 1200
	for i := range n {
		uid := "m" + itoa(int64(i))
		s.davPut(t, s.book+uid+".vcf", vcardText(uid, "Remnantcard "+uid, uid+"@remnant.test"), 201)
		if i%2 == 0 {
			if code, _, _ := raw(t, s.env, "PUT", carlBook+uid+".vcf", "carl@dav.test", pw, vcardText(uid, "Keepcarl "+uid, uid+"@keep.test")); code != 201 {
				t.Fatalf("carl's PUT: %d", code)
			}
		}
	}
	s.sealOn(t, true)
	failVacuum := true
	dav.SetSealCompact(s.env.App, func(ctx context.Context) error {
		if failVacuum {
			return errors.New("no room")
		}
		return s.env.App.Store.Compact(ctx)
	})
	if got := s.sealAll(t); got.Objects != n {
		t.Fatalf("sealed %+v", got)
	}
	s.checkpointed(t)
	db := filepath.Join(s.env.Cfg.DataDir, "uplancemail.db")
	if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCompactPending); v != "1" {
		t.Fatal("no VACUUM pending after the failed one")
	}
	if b, _ := os.ReadFile(db); !bytes.Contains(b, []byte("Remnantcard")) {
		t.Fatal("after the checkpoint alone no plaintext is left: the test does not test the VACUUM")
	}

	failVacuum = false
	dav.RestartSealJob(s.env.App) // the backoff is over
	s.sealAll(t)
	if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCompactPending); v == "1" {
		t.Fatal("no VACUUM after the backlog was done")
	}
	if v, _, _ := s.env.App.Store.GetSetting(s.ctx, dav.SettingSealCompactLast); v == "" {
		t.Fatal("no VACUUM time recorded")
	}
	for _, f := range []string{db, db + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		for _, m := range []string{"Remnantcard", "remnant.test"} {
			if bytes.Contains(b, []byte(m)) {
				t.Errorf("%s still holds %q after the VACUUM", filepath.Base(f), m)
			}
		}
	}
	if b, _ := os.ReadFile(db); !bytes.Contains(b, []byte("Keepcarl")) {
		t.Fatal("carl's plaintext cards are gone from the file (the scan is broken)")
	}
	// SQLite's temporary files went to the data volume (store's
	// TestCompactTempDirAndSpace checks the setting during the VACUUM).
	if fi, err := os.Stat(filepath.Join(s.env.Cfg.DataDir, "tmp", "sqlite")); err != nil || !fi.IsDir() {
		t.Fatalf("temp dir on the data volume: %v", err)
	}
	if code, body, _ := raw(t, s.env, "GET", s.book+"m7.vcf", "ann@dav.test", s.app, ""); code != 200 || !strings.Contains(body, "Remnantcard m7") {
		t.Fatalf("GET after the VACUUM: %d", code)
	}
}

// A card full of '<' is not inflated by its summary: the sealed summary is
// plain JSON, about as long as the card.
func TestSealJobSummaryNotInflated(t *testing.T) {
	s := startSealed(t)
	card := vcardText("lt", strings.Repeat("<", 250), "lt@x.test")
	s.davPut(t, s.book+"lt.vcf", card, 201)
	s.sealOn(t, true)
	s.sealAll(t)
	o := s.objects(t, s.ann.ID)["contacts/lt.vcf"]
	sum, err := s.keyring(t).Open(bytes.NewReader(o.summary), 8<<10)
	if err != nil {
		t.Fatal(err)
	}
	escaped := string(rune(92)) + "u003c" // what json.Marshal writes for '<'
	if strings.Contains(string(sum), escaped) || !strings.Contains(string(sum), strings.Repeat("<", 250)) || len(sum) > 2*len(card) {
		t.Fatalf("summary of a %d byte card: %d bytes", len(card), len(sum))
	}
}

// Sealing that takes a user over 1.5 times the limit tells every admin
// (EventOverLimit, an alert in internal/notify), with sizes only.
func TestSealJobAlertsAdmins(t *testing.T) {
	s := startSealed(t, apptest.WithEnv("UPLANCEMAIL_DAV_MAX_USER_BYTES", "2500"))
	boss := s.env.Admin("boss@dav.test", pw)
	sub := s.env.App.Bus.Subscribe(boss.ID, 256)
	defer sub.Close()
	for i := range 12 {
		uid := "a" + itoa(int64(i))
		s.davPut(t, s.book+uid+".vcf", vcardText(uid, "Alert "+uid, uid+"@x.test"), 201)
	}
	s.sealOn(t, true)
	s.sealAll(t)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-sub.C:
			if ev.Type != dav.EventOverLimit {
				continue
			}
			d, _ := ev.Data.(map[string]any)
			if d["userId"] != s.ann.ID || d["limit"] != int64(2500) || d["bytes"].(int64) <= 3750 || len(d) != 3 {
				t.Fatalf("event data: %v", d)
			}
			// The account is told too, with what to do.
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				var n int
				s.env.App.Store.Reader().QueryRowContext(context.Background(),
					`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'contacts_over_limit'`, s.ann.ID).Scan(&n)
				if n == 1 {
					break
				}
				if time.Now().After(end) {
					t.Fatalf("contacts notices = %d", n)
				}
			}
			return
		case <-deadline:
			t.Fatal("no over-limit event for the admin")
		}
	}
}

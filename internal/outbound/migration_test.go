package outbound

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"uplancemail/internal/store"
)

// Migration 0006 marks rows written before it: queue entries from, to or
// forwarded for an alias (header From included), and spam entries whose
// envelope sender is one or whose queue entry is hidden. Rejected
// submissions (message_id 0) store no header From, so only their envelope
// sender can be checked; since 0006 the envelope of alias mail is the alias
// (alignEnvelope). header_from holds the bare address (submitTx), never a
// display-name form.
func TestMigration0006Backfill(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", filepath.Join(dir, "uplancemail.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		// Back to before 0006: later migrations first.
		`ALTER TABLE outbound_spam DROP COLUMN consent`,
		`ALTER TABLE outbound_spam DROP COLUMN consent_at`,
		`ALTER TABLE outbound_spam DROP COLUMN consent_until`,
		`DELETE FROM schema_migrations WHERE owner = 'outbound' AND version = 9`,
		`DROP INDEX outbound_messages_pool`,
		`ALTER TABLE outbound_messages DROP COLUMN pool`,
		`ALTER TABLE outbound_messages DROP COLUMN unsub`,
		`ALTER TABLE outbound_rcpts DROP COLUMN wait_ms`,
		`DROP TABLE outbound_pool_active`,
		`DROP TABLE outbound_pool_daily`,
		`DROP TABLE outbound_suppressions`,
		`DELETE FROM schema_migrations WHERE owner = 'outbound' AND version = 8`,
		`DROP INDEX outbound_spam_alias`,
		`ALTER TABLE outbound_spam DROP COLUMN alias`,
		`ALTER TABLE outbound_messages DROP COLUMN hidden`,
		`ALTER TABLE outbound_spam DROP COLUMN hidden`,
		`DELETE FROM schema_migrations WHERE owner = 'outbound' AND version IN (6, 7)`,
		`INSERT INTO aliases_issued (email) VALUES ('quiet.fox.1@ex.test')`,
		`INSERT INTO outbound_messages (id, kind, user_id, mail_from, header_from, size, pending, created_at) VALUES
			(1,'user',5,'Quiet.Fox.1+tag@EX.test','',1,0,1),
			(2,'user',5,'vic@ex.test','Quiet.Fox.1+x@ex.test',1,0,1),
			(3,'user',5,'vic@ex.test','quiet.fox.1@ex.test',1,0,1),
			(4,'system',5,'','',1,0,1),
			(5,'user',5,'vic@ex.test','vic@ex.test',1,0,1),
			(6,'forward',5,'srs@ex.test','',1,0,1)`,
		`UPDATE outbound_messages SET forwarded_for = 'QUIET.FOX.1@ex.test' WHERE id = 6`,
		`INSERT INTO outbound_rcpts (message_id, rcpt, domain, next_attempt_at) VALUES (4, 'quiet.fox.1+x@ex.test', 'ex.test', 0), (5, 'a@b.test', 'b.test', 0)`,
		`INSERT INTO outbound_spam (message_id, user_id, kind, source, verdict, score, reasons, mail_from, rcpts, created_at) VALUES
			(0,5,'user','t','reject',9,'[]','quiet.fox.1+z@ex.test',1,1),
			(3,5,'user','t','hold',9,'[]','vic@ex.test',1,1),
			(0,5,'user','t','reject',9,'[]','vic@ex.test',1,1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	db.Close()
	st, err = store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got := map[string]int{}
	rows, err := st.Reader().Query(`SELECT 'm' || id, hidden FROM outbound_messages UNION ALL SELECT 's' || id, hidden FROM outbound_spam`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		var h int
		rows.Scan(&k, &h)
		got[k] = h
	}
	rows.Close()
	want := map[string]int{"m1": 1, "m2": 1, "m3": 1, "m4": 1, "m5": 0, "m6": 1, "s1": 1, "s2": 1, "s3": 0}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s hidden = %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
}

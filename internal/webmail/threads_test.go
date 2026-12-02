package webmail_test

import (
	"fmt"
	"testing"
	"time"

	"uplancemail/internal/webmail"
)

type threadPage struct {
	Items      []webmail.ThreadDTO
	NextCursor *string
}

func (f *fixture) threads(query string) threadPage {
	f.env.T.Helper()
	var p threadPage
	if st := f.c.Get("/api/threads?"+query, &p); st != 200 {
		f.env.T.Fatalf("threads %s: HTTP %d", query, st)
	}
	return p
}

func msgWith(id, subject, from, irt string) string {
	h := fmt.Sprintf("From: %s\nTo: alice@example.test\nSubject: %s\nMessage-ID: <%s@remote.test>\nDate: %s\n", from, subject, id, time.Now().Format(time.RFC1123Z))
	if irt != "" {
		h += fmt.Sprintf("In-Reply-To: <%s@remote.test>\nReferences: <%s@remote.test>\n", irt, irt)
	}
	return h + "\nbody of " + id + "\n"
}

func TestConversationList(t *testing.T) {
	f := setup(t)
	a1 := f.deliver("inbox", msgWith("a1", "Plans", "Bob <bob@remote.test>", ""))
	time.Sleep(5 * time.Millisecond)
	b1 := f.deliver("inbox", msgWith("b1", "Invoice", "carol@remote.test", ""))
	time.Sleep(5 * time.Millisecond)
	a2 := f.deliver("inbox", msgWith("a2", "Re: Plans", "Dave <dave@remote.test>", "a1"))
	f.deliver("sent", msgWith("a3", "Re: Plans", "alice@example.test", "a2"))   // our reply, in Sent
	f.deliver("trash", msgWith("a4", "Re: Plans", "mallory@remote.test", "a2")) // deleted: not counted in the inbox
	time.Sleep(5 * time.Millisecond)
	c1 := f.deliver("inbox", msgWith("c1", "Lunch", "erin@remote.test", ""))
	if err := f.c.Post("/api/messages/flags", map[string]any{"ids": []int64{a1.ID}, "seen": true}, nil); err != 204 {
		t.Fatalf("flags: %d", err)
	}

	p := f.threads("mailbox=inbox")
	if len(p.Items) != 3 || p.NextCursor != nil {
		t.Fatalf("threads: %+v", p.Items)
	}
	if p.Items[0].ID != c1.ID || p.Items[1].ID != a2.ID || p.Items[2].ID != b1.ID {
		t.Fatalf("order by latest message: %d %d %d", p.Items[0].ID, p.Items[1].ID, p.Items[2].ID)
	}
	plans := p.Items[1]
	if plans.ThreadID != a1.ThreadID || plans.Count != 3 || plans.Unread != 1 || plans.Seen || plans.Subject != "Re: Plans" {
		t.Errorf("thread: %+v", plans)
	}
	if len(plans.MessageIDs) != 2 || plans.MessageIDs[0] != a1.ID || plans.MessageIDs[1] != a2.ID {
		t.Errorf("messageIds: %v", plans.MessageIDs)
	}
	var who []string
	for _, a := range plans.Participants {
		who = append(who, a.Email)
	}
	if fmt.Sprint(who) != "[bob@remote.test dave@remote.test alice@example.test]" {
		t.Errorf("participants: %v", who)
	}
	if p.Items[0].Count != 1 || p.Items[0].Unread != 1 {
		t.Errorf("single message thread: %+v", p.Items[0])
	}

	// Pagination by latest message date.
	var seen []int64
	cursor := ""
	for i := 0; i < 5; i++ {
		q := "mailbox=inbox&limit=1"
		if cursor != "" {
			q += "&cursor=" + cursor
		}
		pg := f.threads(q)
		for _, it := range pg.Items {
			seen = append(seen, it.ThreadID)
		}
		if pg.NextCursor == nil {
			break
		}
		cursor = *pg.NextCursor
	}
	if fmt.Sprint(seen) != fmt.Sprint([]int64{c1.ThreadID, a1.ThreadID, b1.ThreadID}) {
		t.Errorf("paged: %v", seen)
	}
	if st := f.c.Get("/api/threads?mailbox=inbox&cursor=bogus", nil); st != 400 {
		t.Errorf("bad cursor: %d", st)
	}

	// A new reply moves the conversation to the top.
	a5 := f.deliver("inbox", msgWith("a5", "Re: Plans", "bob@remote.test", "a2"))
	if p := f.threads("mailbox=inbox"); p.Items[0].ID != a5.ID || p.Items[0].Count != 4 {
		t.Errorf("after a new reply: %+v", p.Items[0])
	}

	// Bulk actions apply to the whole thread: archive its messageIds.
	p = f.threads("mailbox=inbox")
	var res webmail.MoveResultDTO
	if st := f.c.Post("/api/messages/archive", map[string]any{"ids": p.Items[0].MessageIDs}, &res); st != 200 || len(res.Moved) != 3 {
		t.Fatalf("archive thread: %d %+v", st, res)
	}
	if p := f.threads("mailbox=inbox"); len(p.Items) != 2 || p.Items[0].ID != c1.ID {
		t.Errorf("inbox after archiving the thread: %+v", p.Items)
	}
	if p := f.threads("mailbox=archive"); len(p.Items) != 1 || p.Items[0].Count != 4 || len(p.Items[0].MessageIDs) != 3 {
		t.Errorf("archive: %+v", p.Items)
	}
	// Mark a whole thread read, then delete it.
	p = f.threads("mailbox=archive")
	if st := f.c.Post("/api/messages/flags", map[string]any{"ids": p.Items[0].MessageIDs, "seen": true}, nil); st != 204 {
		t.Fatalf("flags: %d", st)
	}
	if p := f.threads("mailbox=archive"); p.Items[0].Unread != 0 || !p.Items[0].Seen {
		t.Errorf("read thread: %+v", p.Items[0])
	}
	if st := f.c.Post("/api/messages/delete", map[string]any{"ids": p.Items[0].MessageIDs}, nil); st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if p := f.threads("mailbox=archive"); len(p.Items) != 0 {
		t.Errorf("archive after delete: %+v", p.Items)
	}
	if p := f.threads("mailbox=trash"); len(p.Items) != 1 || len(p.Items[0].MessageIDs) != 4 {
		t.Errorf("trash: %+v", p.Items)
	}
}

// Two threads that a later message connects become one row.
func TestConversationMerge(t *testing.T) {
	f := setup(t)
	f.deliver("inbox", msgWith("x1", "One", "bob@remote.test", ""))
	f.deliver("inbox", msgWith("x2", "Two", "bob@remote.test", "x0")) // answers a message we never got
	if p := f.threads("mailbox=inbox"); len(p.Items) != 2 {
		t.Fatalf("before: %+v", p.Items)
	}
	raw := "From: bob@remote.test\nTo: alice@example.test\nSubject: Both\nMessage-ID: <x3@remote.test>\nReferences: <x1@remote.test> <x0@remote.test>\n\nboth\n"
	x3 := f.deliver("inbox", raw)
	p := f.threads("mailbox=inbox")
	if len(p.Items) != 1 || p.Items[0].ID != x3.ID || p.Items[0].Count != 3 {
		t.Fatalf("after merge: %+v", p.Items)
	}
}

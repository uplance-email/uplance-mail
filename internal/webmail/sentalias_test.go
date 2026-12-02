package webmail_test

import (
	"fmt"
	"net/http"
	"testing"

	"uplancemail/internal/aliases"
	"uplancemail/internal/apptest"
	"uplancemail/internal/webmail"
)

// A follow-up (reply, forward) on the user's own Sent mail from an alias
// that is now disabled or deleted used to go out from the account address:
// a Sent copy has no delivered-to address, and nothing else was checked
// (verification audit v3, N5). Its From decides now.
func TestFollowUpOnSentFromLostAlias(t *testing.T) {
	f := setupAlias(t)
	sent := f.deliver("sent", fmt.Sprintf("From: %s\nTo: bob@remote.test\nSubject: order\nMessage-ID: <s1@uplance.test>\n\nhello\n", f.alias))
	var ids struct {
		Items []aliases.AliasDTO `json:"items"`
	}
	f.c.Get("/api/aliases", &ids)
	alias := fmt.Sprintf("/api/aliases/%d", ids.Items[0].ID)
	state := func() string {
		var d webmail.MessageDetailDTO
		if st := f.c.Get(fmt.Sprintf("/api/messages/%d", sent.ID), &d); st != http.StatusOK {
			t.Fatalf("message: %d", st)
		}
		return d.FromAliasState
	}
	send := func(from string, ref map[string]any) (int, string) {
		body := map[string]any{"from": from, "to": []map[string]string{{"email": "bob@remote.test"}}, "subject": "Re: order", "text": "more"}
		for k, v := range ref {
			body[k] = v
		}
		var e apptest.APIError
		st := f.c.Do(http.MethodPost, "/api/send", body, nil, &e)
		return st, e.Error.Code
	}
	if s := state(); s != aliases.StateActive {
		t.Fatalf("fromAliasState = %q, want active", s)
	}
	if st, code := send(f.alias, map[string]any{"replyToId": sent.ID}); st != http.StatusOK {
		t.Fatalf("follow-up from the live alias: %d %s", st, code)
	}

	if st := f.c.Patch(alias, map[string]any{"enabled": false}, nil); st != http.StatusOK {
		t.Fatalf("disable: %d", st)
	}
	if s := state(); s != aliases.StateDisabled {
		t.Fatalf("fromAliasState = %q, want disabled", s)
	}
	for _, c := range []struct {
		from string
		ref  map[string]any
	}{
		{"", map[string]any{"replyToId": sent.ID}},
		{"alice@example.test", map[string]any{"replyToId": sent.ID}},
		{"Alice <alice+x@example.test>", map[string]any{"replyToId": sent.ID}},
		{"", map[string]any{"forwardOfId": sent.ID}},
	} {
		if st, code := send(c.from, c.ref); st != http.StatusConflict || code != "alias_lost" {
			t.Fatalf("from %q %v: %d %s", c.from, c.ref, st, code)
		}
	}

	// Deleted: aliases_issued records no owner, so a From alone never reads
	// as "deleted" (it would tell anyone who files mail with a forged From
	// that the address was once a hide-my-email alias). Sent mail whose From
	// is no current identity of the user's reads "gone" instead, whoever the
	// address belonged to: no From is preselected, and the account address
	// (or the default) is refused. Another identity, chosen deliberately, is
	// allowed.
	if st := f.c.Delete(alias); st/100 != 2 {
		t.Fatalf("delete: %d", st)
	}
	if s := state(); s != aliases.StateGone {
		t.Fatalf("fromAliasState = %q after the delete, want gone", s)
	}
	for _, c := range []struct {
		from string
		ref  map[string]any
	}{
		{"", map[string]any{"replyToId": sent.ID}},
		{"alice@example.test", map[string]any{"replyToId": sent.ID}},
		{"Alice <alice+x@example.test>", map[string]any{"forwardOfId": sent.ID}},
	} {
		if st, code := send(c.from, c.ref); st != http.StatusConflict || code != "alias_lost" {
			t.Fatalf("after the delete, from %q %v: %d %s", c.from, c.ref, st, code)
		}
	}
	var other aliases.AliasDTO
	if st := f.c.Post("/api/aliases", map[string]any{"label": "other"}, &other); st != http.StatusCreated {
		t.Fatalf("second alias: %d", st)
	}
	if st, code := send(other.Email, map[string]any{"replyToId": sent.ID}); st != http.StatusOK {
		t.Fatalf("follow-up from a chosen identity: %d %s", st, code)
	}

	// Mail from someone else's live alias, filed without an envelope (IMAP
	// APPEND) in the inbox, is not the user's: answered as before.
	f.env.User("ben@example.test", pw)
	ben := f.env.Login("ben@example.test", pw)
	var b aliases.AliasDTO
	if st := ben.Post("/api/aliases", map[string]any{"label": "x"}, &b); st != http.StatusCreated {
		t.Fatalf("ben's alias: %d", st)
	}
	in := f.deliver("inbox", simple("hi", b.Email, "from ben's alias"))
	if st, code := send("", map[string]any{"replyToId": in.ID}); st != http.StatusOK {
		t.Fatalf("reply to another user's alias: %d %s", st, code)
	}

	// A forged From in an appended Sent message reads "gone" the same for
	// someone else's deleted alias and for a random address: nothing tells
	// the user an address was ever an alias.
	if st := ben.Delete(fmt.Sprintf("/api/aliases/%d", b.ID)); st/100 != 2 {
		t.Fatalf("delete ben's alias: %d", st)
	}
	for i, from := range []string{b.Email, "nobody.random.77@example.test", "carol@remote.test"} {
		probe := f.deliver("sent", fmt.Sprintf("From: %s\nTo: bob@remote.test\nSubject: probe\nMessage-ID: <p%d@uplance.test>\n\nhello\n", from, i))
		var pd webmail.MessageDetailDTO
		if st := f.c.Get(fmt.Sprintf("/api/messages/%d", probe.ID), &pd); st != http.StatusOK || pd.FromAliasState != aliases.StateGone {
			t.Fatalf("probe from %s: %d %q, want gone", from, st, pd.FromAliasState)
		}
		if st, code := send("", map[string]any{"replyToId": probe.ID}); st != http.StatusConflict || code != "alias_lost" {
			t.Fatalf("follow-up on the probe from %s: %d %s", from, st, code)
		}
	}
}

// Sent mail from the account address carries no flag and is answered from
// it; old inbound mail without a delivered-to address, in the inbox, is
// unaffected by the Sent check.
func TestFollowUpOnSentFromAccount(t *testing.T) {
	f := setupAlias(t)
	sent := f.deliver("sent", "From: Alice <alice+news@example.test>\nTo: bob@remote.test\nSubject: plain\nMessage-ID: <a1@uplance.test>\n\nhello\n")
	in := f.deliver("inbox", simple("old", "carol@remote.test", "older than delivered_to"))
	for _, id := range []int64{sent.ID, in.ID} {
		var d webmail.MessageDetailDTO
		if st := f.c.Get(fmt.Sprintf("/api/messages/%d", id), &d); st != http.StatusOK || d.FromAliasState != "" {
			t.Fatalf("message %d: %d %q, want no flag", id, st, d.FromAliasState)
		}
		body := map[string]any{"from": "alice@example.test", "to": []map[string]string{{"email": "bob@remote.test"}}, "subject": "Re", "text": "more", "replyToId": id}
		var e apptest.APIError
		if st := f.c.Do(http.MethodPost, "/api/send", body, nil, &e); st != http.StatusOK {
			t.Fatalf("reply from the account address to %d: %d %s", id, st, e.Error.Code)
		}
	}
}

// A plain draft (saved by the server) used to lose replyToId and
// forwardOfId: reopened and sent, the reply skipped every check on the
// message it answers (verification audit v3).
func TestPlainDraftKeepsItsReference(t *testing.T) {
	f := setup(t)
	in := f.deliver("inbox", simple("hi", "bob@remote.test", "hello"))
	var d webmail.MessageDTO
	body := map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "subject": "Re: hi", "text": "draft", "replyToId": in.ID}
	if st := f.c.Post("/api/drafts", body, &d); st != http.StatusOK {
		t.Fatalf("save draft: %d", st)
	}
	body["text"] = "draft, again"
	if st := f.c.Put(fmt.Sprintf("/api/drafts/%d", d.ID), body, &d); st != http.StatusOK {
		t.Fatalf("save draft again: %d", st)
	}
	var got webmail.MessageDetailDTO
	if st := f.c.Get(fmt.Sprintf("/api/messages/%d", d.ID), &got); st != http.StatusOK {
		t.Fatalf("draft: %d", st)
	}
	if got.ReplyToID != in.ID || got.ForwardOfID != 0 {
		t.Fatalf("draft refs = %d / %d, want %d / 0", got.ReplyToID, got.ForwardOfID, in.ID)
	}
	fwd := map[string]any{"subject": "Fwd: hi", "text": "fwd", "forwardOfId": in.ID}
	if st := f.c.Post("/api/drafts", fwd, &d); st != http.StatusOK {
		t.Fatalf("save forward draft: %d", st)
	}
	got = webmail.MessageDetailDTO{}
	f.c.Get(fmt.Sprintf("/api/messages/%d", d.ID), &got)
	if got.ForwardOfID != in.ID || got.ReplyToID != 0 {
		t.Fatalf("forward draft refs = %d / %d", got.ReplyToID, got.ForwardOfID)
	}
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignDocumentsVersions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	d1, err := f.s.SaveSignDocument(ctx, "", "Verpflichtung auf das Fernmeldegeheimnis", "# Text\r\n\nv1", true, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d1.Slug != "verpflichtung-auf-das-fernmeldegeheimnis" || d1.Version != 1 || !d1.Current() || d1.SHA256 != DocumentSHA256("# Text\r\n\nv1") {
		t.Fatalf("first version %+v", d1)
	}
	// The same again is no new version; a change is.
	same, err := f.s.SaveSignDocument(ctx, d1.Slug, d1.Title, d1.Body, true, f.user.ID)
	if err != nil || same.ID != d1.ID {
		t.Fatalf("unchanged: %+v %v", same, err)
	}
	d2, err := f.s.SaveSignDocument(ctx, d1.Slug, d1.Title, "# Text\n\nv2", true, f.user.ID)
	if err != nil || d2.Version != 2 || d2.Slug != d1.Slug {
		t.Fatalf("second version: %+v %v", d2, err)
	}
	if old, _ := f.s.SignDocumentByID(ctx, d1.ID); old.Current() || old.Body != "# Text\r\n\nv1" {
		t.Fatalf("old version %+v", old)
	}
	// Another document with the same title gets its own key.
	other, err := f.s.SaveSignDocument(ctx, "", d1.Title, "x", false, 0)
	if err != nil || other.Slug != d1.Slug+"-2" {
		t.Fatalf("second document %+v %v", other, err)
	}
	if _, err := f.s.SaveSignDocument(ctx, "nope", "T", "x", false, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("version of a missing document: %v", err)
	}
	for _, bad := range [][2]string{{"", "x"}, {"a\nb", "x"}, {strings.Repeat("t", MaxSignTitle+1), "x"}, {"T", " "}, {"T", strings.Repeat("x", MaxSignBody+1)}} {
		if _, err := f.s.SaveSignDocument(ctx, "", bad[0], bad[1], false, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad[0], err)
		}
	}
	list, err := f.s.SignDocuments(ctx)
	if err != nil || len(list) != 3 || list[0].Version != 2 || list[0].Body != "" {
		t.Fatalf("list %+v %v", list, err)
	}
	// A version cannot be changed or deleted, not even with plain SQL.
	err = f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE esign_documents SET body = 'forged' WHERE id = ?`, d2.ID)
		return err
	})
	if err == nil {
		t.Fatal("a document body was changed")
	}
	err = f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM esign_documents WHERE id = ?`, d1.ID)
		return err
	})
	if err == nil {
		t.Fatal("a document version was deleted")
	}
}

func TestSignFlow(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	owner := f.user
	bob, err := f.s.CreateUser(ctx, CreateUserParams{Email: "bob@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	if missing, err := f.s.MissingSignatures(ctx, bob.ID); err != nil || len(missing) != 0 {
		t.Fatalf("nothing required yet: %v %v", missing, err)
	}
	doc, err := f.s.SaveSignDocument(ctx, "", "Commitment", "Body", true, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if missing, _ := f.s.MissingSignatures(ctx, bob.ID); len(missing) != 1 || missing[0].ID != doc.ID {
		t.Fatalf("missing %v", missing)
	}
	q, err := f.s.CreateSignRequest(ctx, doc.ID, bob.ID, owner.ID)
	if err != nil || q.Status != SignPending || q.Email != "bob@example.org" {
		t.Fatalf("request %+v %v", q, err)
	}
	if _, err := f.s.CreateSignRequest(ctx, doc.ID, bob.ID, owner.ID); !errors.Is(err, ErrExists) {
		t.Fatalf("second open request: %v", err)
	}
	in := SignInput{Name: "Bob Builder", Email: "bob@example.org", Method: SignMethodPassword, Lang: "de"}
	if _, err := f.s.Sign(ctx, q.ID, owner.ID, doc.SHA256, in); !errors.Is(err, ErrNotFound) {
		t.Fatalf("someone else signs: %v", err)
	}
	if _, err := f.s.Sign(ctx, q.ID, bob.ID, DocumentSHA256("other"), in); !errors.Is(err, ErrSignChanged) {
		t.Fatalf("other hash: %v", err)
	}
	if _, err := f.s.Countersign(ctx, q.ID, owner.ID, in); !errors.Is(err, ErrSignState) {
		t.Fatalf("countersign before signing: %v", err)
	}
	signed, err := f.s.Sign(ctx, q.ID, bob.ID, strings.ToUpper(doc.SHA256), in)
	if err != nil || signed.Status != SignSigned || signed.SignerName != "Bob Builder" || signed.SignedAt.IsZero() {
		t.Fatalf("sign: %+v %v", signed, err)
	}
	// The evidence is canonical JSON, and its hash is the stored one.
	var ev map[string]any
	if err := json.Unmarshal([]byte(signed.Evidence), &ev); err != nil {
		t.Fatal(err)
	}
	if _, sum, _ := CanonicalJSON(ev); sum != signed.EvidenceSHA256 {
		t.Fatalf("evidence hash %s, recomputed %s: %s", signed.EvidenceSHA256, sum, signed.Evidence)
	}
	if !strings.Contains(signed.Evidence, `"sha256":"`+doc.SHA256+`"`) || strings.Contains(signed.Evidence, "\n") {
		t.Fatalf("evidence %s", signed.Evidence)
	}
	if _, err := f.s.Sign(ctx, q.ID, bob.ID, doc.SHA256, in); !errors.Is(err, ErrSignState) {
		t.Fatalf("signed twice: %v", err)
	}
	if _, err := f.s.WithdrawSignRequest(ctx, q.ID); !errors.Is(err, ErrSignState) {
		t.Fatalf("withdraw a signature: %v", err)
	}
	if missing, _ := f.s.MissingSignatures(ctx, bob.ID); len(missing) != 1 {
		t.Fatalf("signed but not countersigned counts as missing: %v", missing)
	}
	cs, err := f.s.Countersign(ctx, q.ID, owner.ID, SignInput{Name: "Olga Owner", Email: owner.Email, Method: SignMethodKey})
	if err != nil || cs.Status != SignCountersigned || cs.CountersignerName != "Olga Owner" ||
		!strings.Contains(cs.CountersignEvidence, signed.EvidenceSHA256) || cs.CountersignSHA256 == "" {
		t.Fatalf("countersign: %+v %v", cs, err)
	}
	if missing, _ := f.s.MissingSignatures(ctx, bob.ID); len(missing) != 0 {
		t.Fatalf("countersigned: still missing %v", missing)
	}
	// A new version needs a new signature; the old one stays.
	if _, err := f.s.SaveSignDocument(ctx, doc.Slug, doc.Title, "Body v2", true, owner.ID); err != nil {
		t.Fatal(err)
	}
	if missing, _ := f.s.MissingSignatures(ctx, bob.ID); len(missing) != 1 || missing[0].Version != 2 {
		t.Fatalf("after a new version: %v", missing)
	}
	if _, err := f.s.CreateSignRequest(ctx, doc.ID, bob.ID, owner.ID); !errors.Is(err, ErrSignChanged) {
		t.Fatalf("request for a retired version: %v", err)
	}

	// A signature cannot be changed or deleted, and outlives the account.
	err = f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE esign_requests SET signer_name = 'Mallory' WHERE id = ?`, q.ID)
		return err
	})
	if err == nil {
		t.Fatal("a signature was changed")
	}
	err = f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM esign_requests WHERE id = ?`, q.ID)
		return err
	})
	if err == nil {
		t.Fatal("a signature was deleted")
	}
	if err := f.s.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	kept, err := f.s.SignRequestByID(ctx, q.ID)
	if err != nil || kept.UserID != 0 || kept.SignerEmail != "bob@example.org" || kept.SignerName != "Bob Builder" ||
		kept.Status != SignCountersigned || kept.EvidenceSHA256 != signed.EvidenceSHA256 {
		t.Fatalf("after deleting the account: %+v %v", kept, err)
	}
}

func TestSignWithdraw(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	doc, err := f.s.SaveSignDocument(ctx, "", "Doc", "Body", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	q, err := f.s.CreateSignRequest(ctx, doc.ID, f.user.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if w, err := f.s.WithdrawSignRequest(ctx, q.ID); err != nil || w.Status != SignWithdrawn || w.WithdrawnAt.IsZero() {
		t.Fatalf("withdraw %+v %v", w, err)
	}
	in := SignInput{Name: "Alice A", Email: f.user.Email, Method: SignMethodPassword, Lang: "en"}
	if _, err := f.s.Sign(ctx, q.ID, f.user.ID, doc.SHA256, in); !errors.Is(err, ErrSignState) {
		t.Fatalf("sign a withdrawn request: %v", err)
	}
	if list, _ := f.s.SignRequests(ctx, f.user.ID, false); len(list) != 0 {
		t.Fatalf("withdrawn listed: %+v", list)
	}
	if list, _ := f.s.SignRequests(ctx, 0, true); len(list) != 1 {
		t.Fatalf("withdrawn not listed when asked: %+v", list)
	}
	// After withdrawing, the account can be asked again.
	if _, err := f.s.CreateSignRequest(ctx, doc.ID, f.user.ID, 0); err != nil {
		t.Fatal(err)
	}
}

func TestSlugFor(t *testing.T) {
	for in, want := range map[string]string{
		"Verpflichtung: Fernmeldegeheimnis": "verpflichtung-fernmeldegeheimnis",
		"Größe & Maß":                       "groesse-mass",
		"  ---  ":                           "document",
		"日本":                                "document",
	} {
		if got := SlugFor(in); got != want {
			t.Errorf("SlugFor(%q) = %q, want %q", in, got, want)
		}
	}
}

// The limits count characters, as the forms do: 200 umlauts are a title
// and a name, 201 are not.
func TestValidSignCountsCharacters(t *testing.T) {
	if !ValidSignTitle(strings.Repeat("Ä", MaxSignTitle)) || ValidSignTitle(strings.Repeat("Ä", MaxSignTitle+1)) {
		t.Fatal("title limit is not in characters")
	}
	if !ValidSignName(strings.Repeat("ö", MaxSignName)) || ValidSignName(strings.Repeat("ö", MaxSignName+1)) {
		t.Fatal("name limit is not in characters")
	}
	if ValidSignName(" Ö ") || !ValidSignName("Öz") {
		t.Fatal("a name needs two characters")
	}
}

// The database keeps a signed row as it is, beyond the triggers on single
// columns: no move to another account together with a status change, no
// INSERT OR REPLACE over it. Countersigning and deleting an account (the
// references go to NULL) still work.
func TestSignRowProtected(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	owner := f.user
	bob, err := f.s.CreateUser(ctx, CreateUserParams{Email: "bob@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	eve, err := f.s.CreateUser(ctx, CreateUserParams{Email: "eve@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := f.s.SaveSignDocument(ctx, "", "Commitment", "Body", true, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	q, err := f.s.CreateSignRequest(ctx, doc.ID, bob.ID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := f.s.Sign(ctx, q.ID, bob.ID, doc.SHA256, SignInput{Name: "Bob Builder", Email: bob.Email, Method: SignMethodPassword, Lang: "en"})
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) error {
		return f.s.Write(ctx, func(tx *Tx) error {
			_, err := tx.ExecContext(ctx, query, args...)
			return err
		})
	}
	for name, attack := range map[string]func() error{
		"countersigned for another account": func() error {
			return exec(`UPDATE esign_requests SET status = 'countersigned', user_id = ? WHERE id = ?`, eve.ID, q.ID)
		},
		"moved to another account": func() error {
			return exec(`UPDATE esign_requests SET user_id = ? WHERE id = ?`, eve.ID, q.ID)
		},
		"countersigned without a countersignature": func() error {
			return exec(`UPDATE esign_requests SET status = 'countersigned' WHERE id = ?`, q.ID)
		},
		"status changed": func() error {
			return exec(`UPDATE esign_requests SET status = 'withdrawn', withdrawn_at = 1 WHERE id = ?`, q.ID)
		},
		"replaced": func() error {
			return exec(`INSERT OR REPLACE INTO esign_requests (id, document_id, user_id, email, requested_at, status, signed_at, signer_name)
				VALUES (?, ?, ?, 'eve@example.org', 1, 'countersigned', 1, 'Eve')`, q.ID, doc.ID, eve.ID)
		},
		"replaced by plain insert": func() error {
			return exec(`INSERT INTO esign_requests (id, document_id, user_id, email, requested_at) VALUES (?, ?, ?, 'eve@example.org', 1)`, q.ID, doc.ID, eve.ID)
		},
	} {
		if err := attack(); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	if got, err := f.s.SignRequestByID(ctx, q.ID); err != nil || got.UserID != bob.ID || got.Status != SignSigned || got.Evidence != signed.Evidence {
		t.Fatalf("after the attacks: %+v %v", got, err)
	}

	cs, err := f.s.Countersign(ctx, q.ID, owner.ID, SignInput{Name: "Olga Owner", Email: owner.Email, Method: SignMethodKey})
	if err != nil || cs.Status != SignCountersigned {
		t.Fatalf("countersign: %+v %v", cs, err)
	}
	if err := exec(`UPDATE esign_requests SET countersigner_name = 'Mallory' WHERE id = ?`, q.ID); err == nil {
		t.Fatal("a countersignature was changed")
	}
	if err := exec(`UPDATE esign_requests SET status = 'signed', countersigned_at = 0 WHERE id = ?`, q.ID); err == nil {
		t.Fatal("a countersignature was taken back")
	}
	// The countersigner's and the signer's accounts go: the row stays,
	// without them.
	if err := f.s.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	if err := exec(`DELETE FROM users WHERE id = ?`, owner.ID); err != nil {
		t.Fatal(err)
	}
	kept, err := f.s.SignRequestByID(ctx, q.ID)
	if err != nil || kept.UserID != 0 || kept.CountersignerID != 0 || kept.RequestedBy != 0 || kept.Status != SignCountersigned ||
		kept.Evidence != signed.Evidence || kept.CountersignSHA256 != cs.CountersignSHA256 {
		t.Fatalf("after deleting the accounts: %+v %v", kept, err)
	}
}

// A new version withdraws the open requests for older ones (reason
// new_version), and an account that signed a version is not asked again.
func TestSignNewVersionAndAskedTwice(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	bob, err := f.s.CreateUser(ctx, CreateUserParams{Email: "bob@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := f.s.SaveSignDocument(ctx, "", "Doc", "v1", true, 0)
	if err != nil {
		t.Fatal(err)
	}
	signedQ, err := f.s.CreateSignRequest(ctx, doc.ID, f.user.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Sign(ctx, signedQ.ID, f.user.ID, doc.SHA256, SignInput{Name: "Alice A", Email: f.user.Email, Method: SignMethodPassword, Lang: "de"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CreateSignRequest(ctx, doc.ID, f.user.ID, 0); !errors.Is(err, ErrSignDone) {
		t.Fatalf("asked again after signing: %v", err)
	}
	open, err := f.s.CreateSignRequest(ctx, doc.ID, bob.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := f.s.SaveSignDocument(ctx, doc.Slug, doc.Title, "v2", true, 0)
	if err != nil || v2.Withdrew != 1 {
		t.Fatalf("v2 %+v %v", v2, err)
	}
	got, err := f.s.SignRequestByID(ctx, open.ID)
	if err != nil || got.Status != SignWithdrawn || got.WithdrawnReason != SignWithdrawnNewVersion || got.WithdrawnAt.IsZero() {
		t.Fatalf("old request %+v %v", got, err)
	}
	if kept, _ := f.s.SignRequestByID(ctx, signedQ.ID); kept.Status != SignSigned {
		t.Fatalf("a signature was withdrawn: %+v", kept)
	}
	// The new version may be asked for, also of the account that signed v1.
	if _, err := f.s.CreateSignRequest(ctx, v2.ID, f.user.ID, 0); err != nil {
		t.Fatal(err)
	}
	if w, err := f.s.WithdrawSignRequest(ctx, open.ID); !errors.Is(err, ErrSignState) {
		t.Fatalf("withdraw twice: %+v %v", w, err)
	}
}

// Deleting an account deletes its unsigned requests (pending and
// withdrawn); its signatures stay.
func TestDeleteUserSignRequests(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	bob, err := f.s.CreateUser(ctx, CreateUserParams{Email: "bob@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, title := range []string{"A", "B", "C"} {
		d, err := f.s.SaveSignDocument(ctx, "", title, "Body "+title, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		q, err := f.s.CreateSignRequest(ctx, d.ID, bob.ID, 0)
		if err != nil {
			t.Fatal(err)
		}
		switch title {
		case "A":
			_, err = f.s.Sign(ctx, q.ID, bob.ID, d.SHA256, SignInput{Name: "Bob B", Email: bob.Email, Method: SignMethodPassword, Lang: "de"})
		case "B":
			_, err = f.s.WithdrawSignRequest(ctx, q.ID)
		}
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, q.ID)
	}
	if err := f.s.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	if q, err := f.s.SignRequestByID(ctx, ids[0]); err != nil || q.Status != SignSigned || q.UserID != 0 {
		t.Fatalf("signature after deletion: %+v %v", q, err)
	}
	for _, id := range ids[1:] {
		if _, err := f.s.SignRequestByID(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("unsigned request %d kept: %v", id, err)
		}
	}
}

// The proof page checks the confirmation in the evidence against its own
// copy of the statements (web/.../documents/evidence.ts): the two stay equal.
func TestSignStatementsMatchWeb(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "features", "settings", "documents", "evidence.ts"))
	if err != nil {
		t.Skip("no web sources:", err)
	}
	for lang, text := range SignStatements {
		if !strings.Contains(string(src), lang+`: "`+text+`"`) {
			t.Errorf("evidence.ts lacks %s: %q", lang, text)
		}
	}
}

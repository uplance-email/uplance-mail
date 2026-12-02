package dav

import (
	"bytes"
	"context"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
)

// DAV listings and syncs keep nothing of what is stored: no data, no sealed
// summary, not even the head read to see whom an object is sealed to. A
// collection near the limits must not cost its whole size in RAM per
// PROPFIND.
func TestListingsHoldNoData(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	env.Domain("dav.test")
	u := env.User("ann@dav.test", "correct horse battery staple")
	res, err := env.App.Keys.Login(ctx, u, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	kr, err := env.App.Keys.Keyring(ctx, u.ID, res.Unlocked)
	if err != nil || kr == nil {
		t.Fatalf("keyring: %v", err)
	}
	v, _ := modules.Load(env.App)
	m := v.(*module)
	book, err := m.collectionByName(ctx, u.ID, kindAddressBook, defaultBookName)
	if err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("x"), 3000)
	for _, uid := range []string{"a", "b"} {
		o, err := parseVCard(uid+".vcf", []byte("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:"+uid+"\r\nFN:"+uid+"\r\nNOTE:"+string(big)+"\r\nEND:VCARD\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.seal(ctx, u.ID, o); err != nil || !o.Sealed || len(o.EncSummary) == 0 {
			t.Fatalf("seal: %v", err)
		}
		if _, err := m.putObject(ctx, book, o, putCond{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.putObject(ctx, book, &object{Name: "p.vcf", UID: "p", Component: "VCARD", Data: []byte("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:p\r\nFN:p\r\nEND:VCARD\r\n")}, putCond{}); err != nil {
		t.Fatal(err)
	}
	kctx := crypt.WithKeyring(ctx, kr)
	objs, err := m.listObjects(kctx, book.ID, false)
	if err != nil || len(objs) != 3 {
		t.Fatalf("listing: %d %v", len(objs), err)
	}
	changes, err := m.changesSince(kctx, book, 0, false)
	if err != nil || len(changes) != 3 {
		t.Fatalf("sync: %d %v", len(changes), err)
	}
	for _, c := range changes {
		objs = append(objs, c.obj)
	}
	for _, o := range objs {
		if o.Data != nil || o.EncSummary != nil || o.head != nil {
			t.Errorf("%s: a listing kept %d bytes of data, %d of summary, %d of head", o.Name, len(o.Data), len(o.EncSummary), len(o.head))
		}
	}
	// Without the keyring the sealed ones are left out (and nothing is kept
	// of them either).
	if objs, _ := m.listObjects(ctx, book.ID, false); len(objs) != 1 || objs[0].Name != "p.vcf" {
		t.Fatalf("without the key: %+v", objs)
	}
}

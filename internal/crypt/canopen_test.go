package crypt

import (
	"testing"
	"time"
)

// CanOpen tells from the first packets alone whether the keyring holds a
// key a message is sealed to: listings of sealed contacts leave the others
// out without decrypting anything.
func TestKeyringCanOpen(t *testing.T) {
	key := func(gen int) (*PublicKey, *Keyring) {
		ak := NewAK()
		k, err := GenerateKey(7, gen, "", "anna@example.org", ak, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ParsePublic(k.Public)
		if err != nil {
			t.Fatal(err)
		}
		ent, err := OpenPrivate(7, gen, k.Fingerprint, ak, k.SealedPrivate)
		if err != nil {
			t.Fatal(err)
		}
		return pub, NewKeyring(7, ent)
	}
	pub1, kr1 := key(1)
	pub2, _ := key(2)
	msg1, err := pub1.SealBytes([]byte("BEGIN:VCARD\r\nFN:A\r\nEND:VCARD\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	msg2, _ := pub2.SealBytes([]byte("other generation"))
	if !kr1.CanOpen(msg1) || !kr1.CanOpen(msg1[:min(len(msg1), 200)]) {
		t.Fatal("a message to the keyring's key does not open (whole or its head)")
	}
	if kr1.CanOpen(msg2) {
		t.Fatal("a message to another key opens")
	}
	if kr1.CanOpen([]byte("BEGIN:VCARD")) || kr1.CanOpen(nil) || (*Keyring)(nil).CanOpen(msg1) {
		t.Fatal("not a message, or no keyring, but CanOpen")
	}
}

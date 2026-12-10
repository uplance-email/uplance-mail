package backup

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// A hybrid post-quantum key (ML-KEM-768 + X25519) works end to end: the
// archive is made for it, only its identity opens it, and Restore verifies it.
func TestPostQuantumRoundTrip(t *testing.T) {
	env, _ := readyEnv(t)
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	env[EnvRecipients] = id.Recipient().String()
	cfg := LoadConfig(envMap(env))
	if !cfg.Ready() || len(cfg.Problems) != 0 {
		t.Fatalf("hybrid key not accepted: %+v", cfg.Problems)
	}
	if _, ok := cfg.Recipients[0].(*age.HybridRecipient); !ok {
		t.Fatalf("recipient is %T, want *age.HybridRecipient", cfg.Recipients[0])
	}

	b := NewMemBucket()
	r := &Runner{Cfg: cfg, Bucket: b, DataDir: makeDataDir(t), Host: "mail.example.test", Version: "test",
		Now: func() time.Time { return time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC) }}
	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rc, err := b.Get(context.Background(), res.Key)
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	raw.ReadFrom(rc)
	if !bytes.Contains(raw.Bytes(), []byte("mlkem768x25519")) {
		t.Fatal("archive header has no post-quantum stanza")
	}

	classic, _ := age.GenerateX25519Identity()
	if _, err := Restore(context.Background(), bytes.NewReader(raw.Bytes()), []age.Identity{classic}, t.TempDir()); err == nil {
		t.Fatal("decrypted with an unrelated classic key")
	}
	if _, err := Restore(context.Background(), bytes.NewReader(raw.Bytes()), []age.Identity{id}, t.TempDir()); err != nil {
		t.Fatalf("restore with the hybrid identity: %v", err)
	}

	// The identity file the owner keeps (AGE-SECRET-KEY-PQ-1...) parses for restore.
	ids, err := age.ParseIdentities(strings.NewReader(id.String() + "\n"))
	if err != nil || len(ids) != 1 {
		t.Fatalf("identity file: %v %d", err, len(ids))
	}
}

// Mixing a post-quantum and a classic key is reported at config time, since
// age refuses to encrypt to both (the classic key would stay quantum-weak).
func TestPostQuantumNoMixing(t *testing.T) {
	env, classic := readyEnv(t)
	pq, _ := age.GenerateHybridIdentity()
	env[EnvRecipients] = pq.Recipient().String() + "," + classic.Recipient().String()
	cfg := LoadConfig(envMap(env))
	found := false
	for _, p := range cfg.Problems {
		if strings.Contains(p, "can't be mixed") {
			found = true
		}
	}
	if !found || cfg.Ready() {
		t.Fatalf("mixed keys not reported: ready=%v problems=%v", cfg.Ready(), cfg.Problems)
	}
}

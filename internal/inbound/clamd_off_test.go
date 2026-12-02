package inbound

import (
	"context"
	"testing"
)

// A database restored from a host with clamd must not switch virus scanning
// back on where UPLANCEMAIL_INBOUND_CLAMD_ADDR=off says there is no scanner.
func TestClamdForcedOff(t *testing.T) {
	e := start(t, nil)
	ctx := context.Background()
	if err := e.svc.st.SetSetting(ctx, settingsKey, `{"clamdAddr":"clamav:3310","virusTempFailOnError":true}`); err != nil {
		t.Fatal(err)
	}
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == envClamd {
				return v
			}
			return ""
		}
	}
	s, err := loadSettings(ctx, e.svc.st, env("off"))
	if err != nil {
		t.Fatal(err)
	}
	if s.ClamdAddr != "" {
		t.Fatalf("forced off: clamd = %q, want none", s.ClamdAddr)
	}
	if s, _ := loadSettings(ctx, e.svc.st, env("")); s.ClamdAddr != "clamav:3310" {
		t.Fatalf("not forced: clamd = %q, want the stored address", s.ClamdAddr)
	}
	if d := defaultSettings(env("NONE")); d.ClamdAddr != "" {
		t.Fatalf("default with NONE: %q", d.ClamdAddr)
	}
}

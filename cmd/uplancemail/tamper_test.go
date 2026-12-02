package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tamper snapshot writes the devices with their identities; -merge adds
// them to a paths-only list from boot without adding new devices.
func TestTamperSnapshot(t *testing.T) {
	sys := t.TempDir()
	tablet := "/devices/pci0000_00/usb1/1-1"
	stick := "/devices/pci0000_00/usb1/1-2"
	for p, vid := range map[string]string{tablet: "0627", stick: "0781"} {
		dir := filepath.Join(sys, filepath.FromSlash(p))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]string{"uevent": "", "subsystem": "../../bus/usb", "idVendor": vid, "idProduct": "0001"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	out := filepath.Join(t.TempDir(), "devices.start")
	cmd := func(wantCode int, args ...string) {
		t.Helper()
		var o, e bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &o, &e, func(string) string { return "" }); code != wantCode {
			t.Fatalf("%v: exit %d, want %d: %s%s", args, code, wantCode, &o, &e)
		}
	}
	read := func() string {
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	cmd(2, "tamper", "snapshot", "-sysfs", sys)
	cmd(0, "tamper", "snapshot", "-sysfs", sys, "-out", out)
	if got := read(); !strings.Contains(got, tablet+" usb=0627:0001:\n") || !strings.Contains(got, stick+" usb=0781:0001:\n") {
		t.Fatalf("snapshot:\n%s", got)
	}

	if err := os.WriteFile(out, []byte("# paths only\n"+tablet+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd(0, "tamper", "snapshot", "-merge", "-sysfs", sys, "-out", out)
	if got := read(); got != tablet+" usb=0627:0001:\n" {
		t.Fatalf("merge:\n%s", got)
	}
	// A list with identities is left alone.
	cmd(0, "tamper", "snapshot", "-merge", "-sysfs", filepath.Join(sys, "missing"), "-out", out)
	if got := read(); got != tablet+" usb=0627:0001:\n" {
		t.Fatalf("merge of an id list:\n%s", got)
	}
	cmd(1, "tamper", "snapshot", "-merge", "-sysfs", sys, "-out", out+".missing")
}

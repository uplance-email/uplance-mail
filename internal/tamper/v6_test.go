package tamper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Verification v6 of the tamper watcher (docs/RAMOS.md §13).

func writeAttr(t *testing.T, root, devpath, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(devpath), name), []byte(value+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeStart(t *testing.T, r *rig, data string) {
	t.Helper()
	if err := os.MkdirAll(r.cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.cfg.StateDir, fileStart), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// L5: luksSuspend fails: no stop/kill/sync/cache steps, a short message,
// then poweroff -f at once, in lock and poweroff mode.
func TestV6SuspendFailureFastPoweroff(t *testing.T) {
	for _, mode := range []Mode{ModeLock, ModePoweroff} {
		r := newRig(t, mode)
		r.rec.errs = map[string]error{"cryptsetup": errTimeout}
		r.run(t, evNewUSB)
		want := []string{"exec cryptsetup luksSuspend uplance-data", "notify", "exec poweroff -f"}
		if strings.Join(r.rec.calls, "\n") != strings.Join(want, "\n") {
			t.Fatalf("%s: calls %v", mode, r.rec.calls)
		}
		if len(r.rec.waits) != 1 || r.rec.waits[0] != fastNotify {
			t.Fatalf("%s: notify timeouts %v", mode, r.rec.waits)
		}
		if !strings.Contains(readState(t, r, fileTripped), "usb 1-2") || !strings.Contains(readState(t, r, fileState), "lock=FAILED") {
			t.Fatalf("%s: state not kept", mode)
		}
	}
	// curl gets whole seconds and is killed a second later at the latest:
	// the message delays the power off by at most 3 s.
	if fastNotify+time.Second > 3*time.Second {
		t.Fatalf("fastNotify %s is too long", fastNotify)
	}
	// A successful lock still runs every step with the normal timeout.
	r := newRig(t, ModeLock)
	r.run(t, evNewUSB)
	if !r.rec.has("exec sync") || len(r.rec.waits) != 1 || r.rec.waits[0] != notifyTimeout {
		t.Fatalf("lock: calls %v waits %v", r.rec.calls, r.rec.waits)
	}
}

// L3: a different device on a known port, or a medium inserted, during the
// grace window is reported (by identity), not only new paths.
func TestV6GraceWindowSwap(t *testing.T) {
	r := newRig(t, ModeLock)
	writeAttr(t, r.cfg.Sysfs, usbTablet, "idVendor", "0627")
	writeAttr(t, r.cfg.Sysfs, usbTablet, "idProduct", "0001")
	writeAttr(t, r.cfg.Sysfs, sr0, "removable", "1")
	writeAttr(t, r.cfg.Sysfs, sr0, "size", "0")
	devs, err := Scan(r.cfg.Sysfs)
	if err != nil {
		t.Fatal(err)
	}
	writeStart(t, r, BaselineOf(devs).Lines())
	// During the window: another device on the tablet's port, an ISO.
	writeAttr(t, r.cfg.Sysfs, usbTablet, "idVendor", "0781")
	writeAttr(t, r.cfg.Sysfs, usbTablet, "idProduct", "5567")
	writeAttr(t, r.cfg.Sysfs, sr0, "size", "2048")
	r.run(t, "")
	if r.rec.has("exec cryptsetup luksSuspend uplance-data") {
		t.Fatalf("locked: %v", r.rec.calls)
	}
	want := "⚠️ Uplance Mail: anderes Gerät oder Medium am selben Anschluss während der Scharfschaltung: block sr0, usb 1-1. "
	if len(r.rec.dms) != 1 || !strings.HasPrefix(r.rec.dms[0], want) {
		t.Fatalf("dms %q", r.rec.dms)
	}
	logged := false
	for _, l := range r.rec.logs {
		logged = logged || strings.Contains(l, "usb 1-1 (different device on a known port (was usb=0627:0001:, now usb=0781:5567:))") &&
			strings.Contains(l, "block sr0 (medium changed (was media=none, now media=disc:2048))")
	}
	if !logged {
		t.Fatalf("logs %v", r.rec.logs)
	}
	// The next window compares with the new identities: nothing to report.
	_ = os.Remove(filepath.Join(r.cfg.StateDir, fileBaseline))
	r.rec.dms = nil
	r.run(t, "")
	if len(r.rec.dms) != 0 {
		t.Fatalf("second arm: %q", r.rec.dms)
	}
}

// L3: both kinds in one message; a paths-only list (boot, no binary) is
// compared by path only and says so in the log.
func TestV6GraceWindowAddedAndPathsOnly(t *testing.T) {
	r := newRig(t, ModeLock)
	writeAttr(t, r.cfg.Sysfs, usbTablet, "idVendor", "0627")
	devs, err := Scan(r.cfg.Sysfs)
	if err != nil {
		t.Fatal(err)
	}
	writeStart(t, r, BaselineOf(devs).Lines())
	writeAttr(t, r.cfg.Sysfs, usbTablet, "idVendor", "0781")
	addDevice(t, r.cfg.Sysfs, usbNew, "usb")
	r.run(t, "")
	want := "⚠️ Uplance Mail: Gerät während der Scharfschaltung aufgetaucht: usb 1-2; anderes Gerät oder Medium am selben Anschluss während der Scharfschaltung: usb 1-1. "
	if len(r.rec.dms) != 1 || !strings.HasPrefix(r.rec.dms[0], want) {
		t.Fatalf("dms %q", r.rec.dms)
	}

	r = newRig(t, ModeLock)
	writeAttr(t, r.cfg.Sysfs, usbTablet, "idVendor", "0627")
	var paths strings.Builder
	paths.WriteString(PathsOnlyMark + "\n")
	for _, p := range []string{usbHub, usbTablet, sda, sr0, loop0, dm0} {
		paths.WriteString(p + "\n")
	}
	writeStart(t, r, paths.String())
	writeAttr(t, r.cfg.Sysfs, usbTablet, "idVendor", "0781")
	r.run(t, "")
	if len(r.rec.dms) != 0 {
		t.Fatalf("paths-only list: dms %q", r.rec.dms)
	}
	noted := false
	for _, l := range r.rec.logs {
		noted = noted || strings.Contains(l, "has paths only")
	}
	if !noted {
		t.Fatalf("logs %v", r.rec.logs)
	}
}

// L3: the paths-only list from boot gets identities as soon as the binary
// is there; devices it does not list stay out (they are to be reported).
func TestV6UpgradeSnapshot(t *testing.T) {
	old := PathsOnlyMark + "\n" + usbTablet + "\n" + sda + "\n" + usbHub + "/gone\n"
	if !PathsOnly(old) || PathsOnly(usbTablet+" usb=0627:0001:\n") || PathsOnly("") {
		t.Fatal("PathsOnly")
	}
	if b := ParseBaseline(old); len(b) != 3 {
		t.Fatalf("the mark is not a device: %v", b)
	}
	devs := []Device{
		{DevPath: usbTablet, Subsystem: "usb", ID: "usb=0627:0001:"},
		{DevPath: sda, Subsystem: "block"},
		{DevPath: usbNew, Subsystem: "usb", ID: "usb=0781:5567:"},
	}
	got := UpgradeSnapshot(old, devs)
	want := sda + "\n" + usbTablet + " usb=0627:0001:\n" + usbHub + "/gone\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if PathsOnly(got) {
		t.Fatal("still marked paths-only")
	}
}

// M1: uplance-unlock tells the owner through the watcher (it holds the bot)
// when a device appeared after luksResume; the watcher is tripped then.
func TestV6RefusedCommand(t *testing.T) {
	r := newRig(t, ModeLock)
	r.run(t, evNewUSB+"!refused usb 1-5\n\n!refused-failed usb 1-5\n\n!refused\n\n")
	out := r.out.String()
	if strings.Count(out, ": message sent") != 3 {
		t.Fatalf("replies:\n%s", out)
	}
	if !r.rec.dm("🚨 Uplance Mail: Gerät während uplance-unlock aufgetaucht (usb 1-5). Das Volume wurde sofort wieder gesperrt") ||
		!r.rec.dm("(usb 1-5). Erneutes SPERREN FEHLGESCHLAGEN, der Server wird hart ausgeschaltet.") ||
		!r.rec.dm("aufgetaucht (?).") {
		t.Fatalf("dms:\n%s", r.rec.dmsJoined())
	}
	if !strings.Contains(readState(t, r, fileState), "state=tripped") {
		t.Fatal("not tripped")
	}
}

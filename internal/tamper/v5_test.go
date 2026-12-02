package tamper

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Regression tests for verification audit v5 (findings 4 to 9).

const usbDecoy = "/devices/pci0000_00/0000_00_01.2/usb1/1-3"

func setAttr(t *testing.T, root, devpath, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(devpath), name), []byte(value+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readState(t *testing.T, r *rig, name string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(r.cfg.StateDir, name))
	return string(b)
}

func (r *recorder) has(call string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if c == call {
			return true
		}
	}
	return false
}

func (r *recorder) dm(substr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.dms {
		if strings.Contains(d, substr) {
			return true
		}
	}
	return false
}

// Finding 4 (the auditor's proof): the baseline tablet is removed and a
// different device is plugged in at the same path.
func TestV5SwapOnBaselinePortAfterRemove(t *testing.T) {
	r := newRig(t, ModeLock)
	r.cfg.Sysfs = fakeSysfs(t, map[string]string{usbHub: "usb", usbTablet: "usb", usbTablet + "/1-1_1.0": "usb", sda: "block"})
	r.run(t, "remove@"+usbTablet+"/1-1_1.0\nSUBSYSTEM=usb\n\nremove@"+usbTablet+"\nSUBSYSTEM=usb\n\n")
	if len(r.rec.calls) != 0 {
		t.Fatalf("a remove alone acted: %v", r.rec.calls)
	}
	// Dropped from the persisted baseline (with its interface), so a restart
	// in between does not forget it either.
	base := ParseBaseline(readState(t, r, fileBaseline))
	if base.Has(usbTablet) || base.Has(usbTablet+"/1-1_1.0") || !base.Has(usbHub) {
		t.Fatalf("persisted baseline after the remove: %v", base)
	}
	r.run(t, "add@"+usbTablet+"\nSUBSYSTEM=usb\nDEVTYPE=usb_device\nPRODUCT=1234/5678/100\n\n"+
		"add@"+usbTablet+"/1-1_1.0\nSUBSYSTEM=usb\nDEVTYPE=usb_interface\nINTERFACE=3/1/1\n\n"+
		"add@/devices/virtual/input/input9\nSUBSYSTEM=input\n\n")
	if len(r.rec.calls) == 0 || r.rec.calls[0] != "exec cryptsetup luksSuspend uplance-data" {
		t.Fatalf("device swapped in on the baseline port: %v", r.rec.calls)
	}
}

// Finding 4: a different device at a known path trips by its identity even
// when the remove was missed.
func TestV5SwapDetectedByID(t *testing.T) {
	r := newRig(t, ModeLock)
	setAttr(t, r.cfg.Sysfs, usbTablet, "idVendor", "0627")
	setAttr(t, r.cfg.Sysfs, usbTablet, "idProduct", "0001")
	setAttr(t, r.cfg.Sysfs, usbTablet, "serial", "42")
	r.run(t, "")
	if id, _ := ParseBaseline(readState(t, r, fileBaseline)).Get(usbTablet); id != "usb=0627:0001:42" {
		t.Fatalf("baseline id %q", id)
	}

	// The same tablet re-added (driver re-probe): nothing.
	r.run(t, "add@"+usbTablet+"\nSUBSYSTEM=usb\nDEVTYPE=usb_device\nPRODUCT=627/1/0\n\n")
	if len(r.rec.calls) != 0 {
		t.Fatalf("same device re-added: %v", r.rec.calls)
	}

	// Another device whose sysfs attributes differ.
	setAttr(t, r.cfg.Sysfs, usbTablet, "idVendor", "046d")
	setAttr(t, r.cfg.Sysfs, usbTablet, "idProduct", "c31c")
	r.run(t, "add@"+usbTablet+"\nSUBSYSTEM=usb\nDEVTYPE=usb_device\n\n")
	if !r.rec.has("exec cryptsetup luksSuspend uplance-data") {
		t.Fatalf("different device by sysfs id: %v", r.rec.calls)
	}
	if !strings.Contains(readState(t, r, fileState), "different device on a known port (was usb=0627:0001:42, now usb=046d:c31c:42)") {
		t.Fatalf("state: %s", readState(t, r, fileState))
	}
}

func TestV5DecideProductFallback(t *testing.T) {
	base := Baseline{usbTablet: "usb=0627:0001:42", sr0: "media=none"}
	ev := func(product string) Event {
		return Event{Action: "add", DevPath: usbTablet, Subsystem: "usb", Env: map[string]string{"PRODUCT": product}}
	}
	if v := Decide(ev("627/1/0"), base); v.Trigger {
		t.Fatalf("same vid/pid: %v", v)
	}
	if v := Decide(ev("1234/5678/100"), base); !v.Trigger || !strings.Contains(v.Why, "now usb=1234:5678") {
		t.Fatalf("different PRODUCT: %v", v)
	}
	if v := Decide(ev(""), base); v.Trigger {
		t.Fatalf("unknown identity tripped: %v", v)
	}
	if v := Decide(Event{Action: "add", DevPath: sr0, Subsystem: "block", DevName: "sr0", ID: "media=disc:2048"}, base); !v.Trigger || !strings.HasPrefix(v.Why, "medium changed") {
		t.Fatalf("medium: %v", v)
	}
}

// Finding 5: after the trip, a decoy and the real device. The persisted state
// lets uplance-unlock (tamper check) refuse while any of them is attached.
func TestV5DecoyRecordedAndCheckedFromPersistedState(t *testing.T) {
	r := newRig(t, ModeLock)
	setAttr(t, r.cfg.Sysfs, sr0, "removable", "1")
	setAttr(t, r.cfg.Sysfs, sr0, "size", "0")
	r.run(t, "")

	addDevice(t, r.cfg.Sysfs, usbNew, "usb")
	addDevice(t, r.cfg.Sysfs, usbDecoy, "usb")
	setAttr(t, r.cfg.Sysfs, sr0, "size", "2048")
	r.run(t, evNewUSB+"add@"+usbDecoy+"\nSUBSYSTEM=usb\nDEVTYPE=usb_device\n\n"+evMedia)
	tripped := readState(t, r, fileTripped)
	for _, want := range []string{"add " + usbNew + " usb 1-2", "add " + usbDecoy + " usb 1-3", "media " + sr0 + " block sr0"} {
		if !strings.Contains(tripped, want+"\n") {
			t.Fatalf("tripped file lacks %q:\n%s", want, tripped)
		}
	}
	if strings.Count(r.rec.dmsJoined(), "neues Gerät") != 1 {
		t.Fatalf("more than one lock: %v", r.rec.dms)
	}

	check := func() []string {
		devs, err := Scan(r.cfg.Sysfs)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, f := range Foreign(devs, ParseBaseline(readState(t, r, fileBaseline))) {
			names = append(names, f.Name)
		}
		return names
	}
	// The owner removes the device named in the first message only.
	os.RemoveAll(filepath.Join(r.cfg.Sysfs, filepath.FromSlash(usbNew)))
	if got := strings.Join(check(), ","); got != "block sr0,usb 1-3" {
		t.Fatalf("check with decoy and medium left: %q", got)
	}
	os.RemoveAll(filepath.Join(r.cfg.Sysfs, filepath.FromSlash(usbDecoy)))
	setAttr(t, r.cfg.Sysfs, sr0, "size", "0")
	if got := check(); len(got) != 0 {
		t.Fatalf("check after cleaning up: %v", got)
	}

	// A restart in the tripped state keeps the list and does not add twice.
	r.run(t, "add@"+usbDecoy+"\nSUBSYSTEM=usb\n\n")
	if strings.Count(readState(t, r, fileTripped), usbDecoy) != 1 {
		t.Fatalf("decoy recorded twice:\n%s", readState(t, r, fileTripped))
	}
}

func (r *recorder) dmsJoined() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.dms, "\n")
}

// Finding 6: luksSuspend fails: the message says so and the server is
// powered off hard, in dry-run output.
func TestV5SuspendFailureDryRun(t *testing.T) {
	r := newRig(t, ModeLock)
	r.cfg.DryRun = true
	var out bytes.Buffer
	d := NewDryRun(&out)
	d.Fail("cryptsetup")
	if err := New(r.cfg, d, &out).Run(context.Background(), OpenFile(strings.NewReader(evNewUSB))); err != nil {
		t.Fatal(err)
	}
	var acts []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.HasPrefix(l, "dry-run: ") {
			acts = append(acts, l)
		}
	}
	got := strings.Join(acts, "\n")
	if !strings.HasPrefix(got, "dry-run: exec cryptsetup luksSuspend uplance-data (simulated failure)\n") ||
		!strings.HasSuffix(got, "\ndry-run: exec poweroff -f") {
		t.Fatalf("actions:\n%s", got)
	}
	if !strings.Contains(got, "SPERREN FEHLGESCHLAGEN (cryptsetup luksSuspend: Fehler)") || strings.Contains(got, "Server gesperrt") {
		t.Fatalf("message:\n%s", got)
	}
	if !strings.Contains(out.String(), "log: lock FAILED: suspend=FAILED(simulated_failure) telegram=ok; forcing power off now (poweroff -f)") {
		t.Fatalf("no log of the escalation:\n%s", out.String())
	}
}

func TestV5SuspendFailureReasons(t *testing.T) {
	for _, c := range []struct {
		mode Mode
		err  error
		why  string
	}{
		{ModeLock, errTimeout, "Zeitüberschreitung"},
		{ModeLock, exitError(5), "Exit-Code 5"},
		{ModePoweroff, errTimeout, "Zeitüberschreitung"},
	} {
		r := newRig(t, c.mode)
		r.rec.errs = map[string]error{"cryptsetup": c.err}
		r.run(t, evNewUSB)
		n := len(r.rec.calls)
		if r.rec.calls[n-1] != "exec poweroff -f" || r.rec.has("exec poweroff") {
			t.Fatalf("%s: calls %v", c.mode, r.rec.calls)
		}
		if len(r.rec.dms) != 1 || !strings.Contains(r.rec.dms[0], "SPERREN FEHLGESCHLAGEN (cryptsetup luksSuspend: "+c.why+")") {
			t.Fatalf("%s: dms %q", c.mode, r.rec.dms)
		}
		if !strings.Contains(readState(t, r, fileState), "lock=FAILED") {
			t.Fatalf("%s: state %s", c.mode, readState(t, r, fileState))
		}
	}
}

// Finding 7: devices that appeared between the snapshot from before the
// unlock and the baseline are reported, not locked.
func TestV5GraceWindowMessage(t *testing.T) {
	r := newRig(t, ModeLock)
	devs, err := Scan(r.cfg.Sysfs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(r.cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.cfg.StateDir, fileStart), []byte(BaselineOf(devs).Lines()), 0o600); err != nil {
		t.Fatal(err)
	}
	addDevice(t, r.cfg.Sysfs, usbNew, "usb")
	addDevice(t, r.cfg.Sysfs, usbNew+"/1-2_1.0", "usb")
	addDevice(t, r.cfg.Sysfs, "/devices/virtual/block/loop5", "block")
	r.run(t, "")
	if r.rec.has("exec cryptsetup luksSuspend uplance-data") {
		t.Fatalf("locked: %v", r.rec.calls)
	}
	want := "⚠️ Uplance Mail: Gerät während der Scharfschaltung aufgetaucht: usb 1-2. "
	if len(r.rec.dms) != 1 || !strings.HasPrefix(r.rec.dms[0], want) {
		t.Fatalf("dms %q", r.rec.dms)
	}
	logged := false
	for _, l := range r.rec.logs {
		logged = logged || strings.Contains(l, "grace window") && strings.Contains(l, "usb 1-2, usb 1-2_1.0")
	}
	if !logged {
		t.Fatalf("logs %v", r.rec.logs)
	}
	// The snapshot now holds the baseline: the next arm reports nothing new.
	if !ParseBaseline(readState(t, r, fileStart)).Has(usbNew) {
		t.Fatal("devices.start not updated")
	}
	os.Remove(filepath.Join(r.cfg.StateDir, fileBaseline))
	r.rec.dms = nil
	r.run(t, "")
	if len(r.rec.dms) != 0 {
		t.Fatalf("second arm: %q", r.rec.dms)
	}
}

// Finding 7: taking the baseline fails: retries, tells the owner, shows the
// error, and arms once sysfs can be read.
func TestV5ArmRetry(t *testing.T) {
	r := newRig(t, ModeLock)
	good := r.cfg.Sysfs
	r.cfg.Sysfs = filepath.Join(t.TempDir(), "sys")
	r.cfg.ArmRetry = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	src := make(chan Input)
	done := make(chan error, 1)
	go func() { done <- New(r.cfg, r.rec, r.out).Run(ctx, src) }()

	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				cancel()
				t.Fatalf("timed out waiting for %s; logs %v", what, r.rec.logs)
			}
		}
	}
	waitFor("the arming DM", func() bool { return r.rec.dm("Wächter konnte nicht scharfschalten") })
	src <- Input{Cmd: "status"}
	if err := os.Rename(good, r.cfg.Sysfs); err != nil {
		t.Fatal(err)
	}
	waitFor("armed", func() bool { return strings.Contains(readState(t, r, fileState), "state=armed") })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	st := r.out.String()
	if !strings.Contains(st, "state=arming") || !strings.Contains(st, "arm_attempts=") || !strings.Contains(st, "error=") {
		t.Fatalf("status while failing: %s", st)
	}
	if strings.Count(r.rec.dmsJoined(), "Wächter konnte nicht scharfschalten") != 1 {
		t.Fatalf("dms %q", r.rec.dms)
	}
	if strings.Contains(readState(t, r, fileState), "error=") {
		t.Fatalf("error kept after arming: %s", readState(t, r, fileState))
	}
}

type exitError int

func (e exitError) Error() string { return "exit status " + string(rune('0'+int(e))) }
func (e exitError) ExitCode() int { return int(e) }

// Finding 9: fuser exit 1 means "nothing used it"; other codes are errors.
func TestV5FuserExitCodes(t *testing.T) {
	for code, want := range map[int]string{1: "fuser=ok", 2: "fuser=FAILED(exit_status_2)"} {
		r := newRig(t, ModeLock)
		r.rec.errs = map[string]error{"fuser": exitError(code)}
		r.run(t, evNewUSB)
		var locked string
		warned := false
		for _, l := range r.rec.logs {
			if strings.HasPrefix(l, "locked: ") {
				locked = l
			}
			warned = warned || strings.HasPrefix(l, "warning: fuser")
		}
		if !strings.Contains(locked, " "+want+" ") || warned != (code != 1) {
			t.Fatalf("exit %d: %q, warned=%v", code, locked, warned)
		}
	}
}

// Finding 9: test in dry-run, keep message, own bot.
func TestV5DryRunTestAndKeep(t *testing.T) {
	r := newRig(t, ModeLock)
	r.cfg.DryRun = true
	r.run(t, "!test\n\n!keep usb 1-2, block sr0\n\n")
	if !strings.Contains(r.out.String(), "ctl test: dry run: no message sent") {
		t.Fatalf("out: %s", r.out.String())
	}
	if !r.rec.dm("Entsperrt trotz fremder Geräte: usb 1-2, block sr0 (uplance-unlock --keep-devices).") {
		t.Fatalf("dms %q", r.rec.dms)
	}
}

func TestV5OwnTamperBot(t *testing.T) {
	const own = "987654321:BBH-own-tamper-bot-token_value"
	r := newRig(t, ModeLock)
	r.cfg.TelegramFile = filepath.Join(t.TempDir(), "uplance-tamper")
	if err := os.WriteFile(r.cfg.TelegramFile, []byte("TAMPER_MODE=lock\nTAMPER_TELEGRAM_TOKEN=\""+own+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.run(t, evNewUSB)
	strict := runtime.GOOS == "linux" && os.Geteuid() != 0 // owned by the test user: refused
	if len(r.rec.tgs) != 1 {
		t.Fatalf("tgs %v", r.rec.tgs)
	}
	switch tg := r.rec.tgs[0]; {
	case strict && tg.Token != testToken:
		t.Fatalf("non-root file accepted: %q", tg.Token)
	case !strict && (tg.Token != own || tg.Chat != "4242"):
		t.Fatalf("own bot not used: %+v", tg)
	}
	for _, l := range r.rec.logs {
		if strings.Contains(l, own) || strings.Contains(l, "BBH-") {
			t.Fatalf("token in log: %q", l)
		}
	}

	// Not set: the app's bot.
	os.WriteFile(r.cfg.TelegramFile, []byte("TAMPER_TELEGRAM_TOKEN=\n"), 0o600)
	tg, set, why := LoadTamperTelegram(r.cfg.TelegramFile)
	if set || why != "" || tg.Token != "" {
		t.Fatalf("empty token: %+v %v %q", tg, set, why)
	}
	os.WriteFile(r.cfg.TelegramFile, []byte("TAMPER_TELEGRAM_TOKEN=bad\n"), 0o600)
	if _, set, why := LoadTamperTelegram(r.cfg.TelegramFile); !set || why == "" || strings.Contains(why, "bad\n") {
		t.Fatalf("bad token: %v %q", set, why)
	}
}

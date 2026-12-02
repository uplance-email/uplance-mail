package tamper

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// No colons (sysfs has them; Windows paths cannot).
const (
	usbHub    = "/devices/pci0000_00/0000_00_01.2/usb1"
	usbTablet = "/devices/pci0000_00/0000_00_01.2/usb1/1-1"
	usbNew    = "/devices/pci0000_00/0000_00_01.2/usb1/1-2"
	sda       = "/devices/pci0000_00/0000_00_01.1/ata1/host0/target0_0_0/0_0_0_0/block/sda"
	sr0       = "/devices/pci0000_00/0000_00_01.1/ata2/host1/target1_0_0/1_0_0_0/block/sr0"
	loop0     = "/devices/virtual/block/loop0"
	dm0       = "/devices/virtual/block/dm-0"
)

func kernelMsg(head string, kv ...string) []byte {
	return []byte(head + "\x00" + strings.Join(kv, "\x00") + "\x00")
}

func TestParseUevent(t *testing.T) {
	ev, err := ParseUevent(kernelMsg("add@"+usbNew, "ACTION=add", "DEVPATH="+usbNew, "SUBSYSTEM=usb",
		"DEVNAME=bus/usb/001/003", "DEVTYPE=usb_device", "PRODUCT=781/5567/100", "SEQNUM=1234"))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Action != "add" || ev.DevPath != usbNew || ev.Subsystem != "usb" || ev.DevType != "usb_device" {
		t.Fatalf("parsed %+v", ev)
	}
	if ev.Name() != "1-2" || ev.String() != "usb 1-2" {
		t.Fatalf("name %q, string %q", ev.Name(), ev.String())
	}
	if ev.Env["PRODUCT"] != "781/5567/100" {
		t.Fatalf("env %v", ev.Env)
	}

	blk, err := ParseUevent(kernelMsg("change@"+sr0, "ACTION=change", "SUBSYSTEM=block", "DEVNAME=sr0", "DEVTYPE=disk", "DISK_MEDIA_CHANGE=1"))
	if err != nil || blk.Name() != "sr0" || !blk.mediaChange() {
		t.Fatalf("block event %+v %v", blk, err)
	}

	if _, err := ParseUevent([]byte("libudev\x00\xfe\xed\xca\xfe")); err != ErrNotKernel {
		t.Fatalf("libudev message: %v", err)
	}
	for _, bad := range []string{"", "add", "@/devices/x", "add@"} {
		if _, err := ParseUevent([]byte(bad + "\x00")); err == nil {
			t.Errorf("ParseUevent(%q) accepted", bad)
		}
	}
	// Header only (old kernels / minimal events): action and path still known.
	ev, err = ParseUevent([]byte("remove@/devices/x/y"))
	if err != nil || ev.Action != "remove" || ev.DevPath != "/devices/x/y" {
		t.Fatalf("header only: %+v %v", ev, err)
	}
	// Names are sanitised for logs and messages.
	odd := Event{Subsystem: "usb", DevPath: "/devices/a/b c\n<x>"}
	if s := odd.String(); s != "usb b_c__x_" {
		t.Fatalf("clean: %q", s)
	}
}

func TestDecide(t *testing.T) {
	base := Baseline{usbHub: "", usbTablet: "", sda: "", sr0: "", loop0: "", dm0: ""}
	ev := func(action, devpath, subsystem string, env ...string) Event {
		e := Event{Action: action, DevPath: devpath, Subsystem: subsystem, Env: map[string]string{}}
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			e.Env[k] = v
		}
		if subsystem == "block" {
			e.DevName = filepath.Base(devpath)
		}
		return e
	}
	cases := []struct {
		name string
		ev   Event
		want bool
	}{
		{"new usb device", ev("add", usbNew, "usb"), true},
		{"new usb interface", ev("add", usbNew+"/1-2:1.0", "usb"), true},
		{"baseline usb device re-added", ev("add", usbTablet, "usb"), false},
		{"usb remove", ev("remove", usbNew, "usb"), false},
		{"baseline remove", ev("remove", usbTablet, "usb"), false},
		{"usb bind", ev("bind", usbNew, "usb"), false},
		{"new disk", ev("add", "/devices/pci0000:00/0000:00:05.0/virtio2/block/vdb", "block"), true},
		{"new partition", ev("add", sda+"/sda3", "block"), true},
		{"new scsi host", ev("add", "/devices/pci0000:00/0000:00:01.2/usb1/1-2/1-2:1.0/host2", "scsi"), true},
		{"new nvme", ev("add", "/devices/pci0000:00/0000:00:06.0/nvme/nvme0", "nvme"), true},
		{"pci hotplug", ev("add", "/devices/pci0000:00/0000:00:07.0", "pci"), true},
		{"firewire", ev("add", "/devices/pci0000:00/0000:00:08.0/fw0", "firewire"), true},
		{"thunderbolt", ev("add", "/devices/pci0000:00/0000:00:09.0/domain0/0-0", "thunderbolt"), true},
		{"unwatched subsystem", ev("add", "/devices/virtual/net/veth0", "net"), false},
		{"input device", ev("add", usbNew+"/1-2:1.0/input/input9", "input"), false},
		{"new loop", ev("add", "/devices/virtual/block/loop8", "block"), false},
		{"new ram disk", ev("add", "/devices/virtual/block/ram0", "block"), false},
		{"new zram", ev("add", "/devices/virtual/block/zram0", "block"), false},
		{"new dm", ev("add", "/devices/virtual/block/dm-1", "block"), false},
		{"loop media change", ev("change", "/devices/virtual/block/loop3", "block", "DISK_MEDIA_CHANGE=1"), false},
		{"dm change (luksSuspend)", ev("change", dm0, "block"), false},
		{"medium inserted in sr0", ev("change", sr0, "block", "DISK_MEDIA_CHANGE=1"), true},
		{"sr0 eject request", ev("change", sr0, "block", "DISK_EJECT_REQUEST=1"), false},
		{"plain block change", ev("change", sda, "block"), false},
		{"media change remove", ev("remove", sr0, "block", "DISK_MEDIA_CHANGE=1"), false},
		{"scsi media change (not block)", ev("change", sr0, "scsi", "DISK_MEDIA_CHANGE=1"), false},
	}
	for _, c := range cases {
		if got := Decide(c.ev, base); got.Trigger != c.want {
			t.Errorf("%s: Trigger=%v (%s), want %v", c.name, got.Trigger, got.Why, c.want)
		}
	}
}

func TestBaselineLines(t *testing.T) {
	b := Baseline{usbTablet: "", sda: "usb=0627:0001:"}
	got := ParseBaseline(b.Lines() + "garbage\n\n")
	if len(got) != 2 || !got.Has(usbTablet) || !got.Has(sda) || got.Has(usbNew) || got[sda] != "usb=0627:0001:" {
		t.Fatalf("round trip: %v", got)
	}
}

// fakeSysfs creates devices (directories with a uevent file) and, where the
// platform allows, their subsystem links.
func fakeSysfs(t *testing.T, devs map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, sub := range devs {
		addDevice(t, root, p, sub)
	}
	return root
}

func addDevice(t *testing.T, root, devpath, subsystem string) {
	t.Helper()
	dir := filepath.Join(root, filepath.FromSlash(devpath))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "uevent"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if subsystem != "" {
		link := filepath.Join(dir, "subsystem")
		if os.Symlink("../../../bus/"+subsystem, link) != nil {
			// No symbolic links here: a plain file with the target (subsystemOf).
			if err := os.WriteFile(link, []byte("../../../bus/"+subsystem), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestScan(t *testing.T) {
	root := fakeSysfs(t, map[string]string{usbTablet: "usb", sda: "block", "/devices/virtual/net/lo": "net"})
	// A directory without uevent is not a device.
	_ = os.MkdirAll(filepath.Join(root, "devices", "system", "cpu", "power"), 0o755)
	devs, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	b := BaselineOf(devs)
	if len(b) != 3 || !b.Has(usbTablet) || !b.Has(sda) {
		t.Fatalf("scan: %v", devs)
	}
	for _, d := range devs {
		if d.DevPath == usbTablet && d.Subsystem != "usb" {
			t.Fatalf("subsystem of %s: %q", d.DevPath, d.Subsystem)
		}
	}
	if _, err := Scan(filepath.Join(root, "missing")); err == nil {
		t.Fatal("scan of a missing sysfs succeeded")
	}
}

// recorder records actions in order.
type recorder struct {
	mu    sync.Mutex
	calls []string
	logs  []string
	dms   []string
	tgs   []Telegram
	waits []time.Duration  // Notify timeouts
	errs  map[string]error // Exec of this command fails
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, s)
}

func (r *recorder) Exec(_ time.Duration, stdin, name string, args ...string) error {
	r.add("exec " + strings.Join(append([]string{name}, args...), " "))
	return r.errs[name]
}

func (r *recorder) Start(name string, args ...string) func(time.Duration) error {
	r.add("start " + strings.Join(append([]string{name}, args...), " "))
	return func(time.Duration) error { return nil }
}
func (r *recorder) KillUser(u string) (int, error) { r.add("kill " + u); return 2, nil }
func (r *recorder) WriteFile(p, d string, _ time.Duration) error {
	r.add("write " + p + " " + strings.TrimSpace(d))
	return nil
}
func (r *recorder) Remove(p string) error { r.add("remove " + p); return nil }
func (r *recorder) Notify(tg Telegram, text string, timeout time.Duration) error {
	if !tg.OK() {
		return errNoTelegram
	}
	r.add("notify")
	r.mu.Lock()
	r.dms = append(r.dms, text)
	r.tgs = append(r.tgs, tg)
	r.waits = append(r.waits, timeout)
	r.mu.Unlock()
	return nil
}
func (r *recorder) Sleep(time.Duration) {}
func (r *recorder) Log(m string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.logs = append(r.logs, m)
}

const testToken = "123456789:AAH-very-secret-token-value_x"

type rig struct {
	cfg Config
	rec *recorder
	out *bytes.Buffer
}

func newRig(t *testing.T, mode Mode) *rig {
	t.Helper()
	sys := fakeSysfs(t, map[string]string{usbHub: "usb", usbTablet: "usb", sda: "block", sr0: "block", loop0: "block", dm0: "block"})
	dir := t.TempDir()
	env := filepath.Join(dir, "env")
	if err := os.WriteFile(env, []byte("UPLANCEMAIL_HOSTNAME=mail.example\nUPLANCEMAIL_TELEGRAM_BOT_TOKEN=old\nUPLANCEMAIL_TELEGRAM_BOT_TOKEN="+testToken+"\r\nUPLANCEMAIL_TELEGRAM_ADMIN_CHAT=4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &rig{
		cfg: Config{Mode: mode, Sysfs: sys, StateDir: filepath.Join(dir, "state"), EnvFile: env,
			Mapper: "uplance-data", DataDir: "/data", Service: "uplancemail", ServiceUser: "uplancemail"},
		rec: &recorder{},
		out: &bytes.Buffer{},
	}
}

func (r *rig) run(t *testing.T, events string) {
	t.Helper()
	w := New(r.cfg, r.rec, r.out)
	if err := w.Run(context.Background(), OpenFile(strings.NewReader(events))); err != nil {
		t.Fatal(err)
	}
}

const (
	evNewUSB = "add@" + usbNew + "\nSUBSYSTEM=usb\nDEVTYPE=usb_device\n\n"
	evOldUSB = "add@" + usbTablet + "\nSUBSYSTEM=usb\n\n"
	evRmUSB  = "remove@" + usbTablet + "\nSUBSYSTEM=usb\n\n"
	evLoop   = "add@/devices/virtual/block/loop9\nSUBSYSTEM=block\nDEVNAME=loop9\n\nchange@/devices/virtual/block/loop9\nSUBSYSTEM=block\nDEVNAME=loop9\nDISK_MEDIA_CHANGE=1\n\n"
	evDM     = "change@" + dm0 + "\nSUBSYSTEM=block\nDEVNAME=dm-0\n\n"
	evMedia  = "change@" + sr0 + "\nSUBSYSTEM=block\nDEVNAME=sr0\nDISK_MEDIA_CHANGE=1\n\n"
)

func TestLockSequence(t *testing.T) {
	r := newRig(t, ModeLock)
	r.run(t, evOldUSB+evRmUSB+evLoop+evDM+evNewUSB+evMedia)
	want := []string{
		"exec cryptsetup luksSuspend uplance-data",
		"start rc-service uplancemail stop",
		"kill uplancemail",
		"exec fuser -m -k -KILL /data",
		"start sh -c [ ! -e /etc/init.d/tor ] || rc-service tor stop",
		"remove " + r.cfg.EnvFile,
		"exec sync",
		"write /proc/sys/vm/drop_caches 3",
		"notify",
	}
	if strings.Join(r.rec.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(r.rec.calls, "\n"), strings.Join(want, "\n"))
	}
	if len(r.rec.dms) != 1 || r.rec.dms[0] != "⚠️ Uplance Mail: neues Gerät erkannt (usb 1-2). Server gesperrt. Zum Entsperren: Server neu starten und uplance-unlock." {
		t.Fatalf("dms: %q", r.rec.dms)
	}
	b, _ := os.ReadFile(filepath.Join(r.cfg.StateDir, fileTripped))
	if !strings.HasPrefix(string(b), "add "+usbNew+" usb 1-2") {
		t.Fatalf("tripped file %q", b)
	}
	st, _ := os.ReadFile(filepath.Join(r.cfg.StateDir, fileState))
	if !strings.Contains(string(st), "state=tripped") {
		t.Fatalf("state file %q", st)
	}
	for _, l := range r.rec.logs {
		if strings.Contains(l, testToken) || strings.Contains(l, "AAH-") {
			t.Fatalf("token in log: %q", l)
		}
	}

	// A restart (respawn, uplance-update) stays tripped and does nothing.
	r.rec.calls = nil
	r.run(t, evMedia)
	if len(r.rec.calls) != 0 {
		t.Fatalf("restart after trip acted: %v", r.rec.calls)
	}
}

func TestMediaChangeTriggers(t *testing.T) {
	r := newRig(t, ModeLock)
	r.run(t, evMedia)
	if len(r.rec.calls) == 0 || r.rec.calls[0] != "exec cryptsetup luksSuspend uplance-data" {
		t.Fatalf("media change: %v", r.rec.calls)
	}
	if !strings.Contains(r.rec.dms[0], "(block sr0)") {
		t.Fatalf("dm %q", r.rec.dms[0])
	}
}

func TestNoTriggerOnOwnOrKnownDevices(t *testing.T) {
	r := newRig(t, ModeLock)
	r.run(t, evOldUSB+evRmUSB+evLoop+evDM+"remove@"+usbNew+"\nSUBSYSTEM=usb\n\n")
	if len(r.rec.calls) != 0 {
		t.Fatalf("acted: %v", r.rec.calls)
	}
}

func TestAlertMode(t *testing.T) {
	r := newRig(t, ModeAlert)
	r.run(t, evNewUSB+evNewUSB)
	if strings.Join(r.rec.calls, ",") != "notify" {
		t.Fatalf("alert mode calls: %v", r.rec.calls)
	}
	if !strings.Contains(r.rec.dms[0], "Nur Alarm") {
		t.Fatalf("dm %q", r.rec.dms[0])
	}
	found := false
	for _, l := range r.rec.logs {
		found = found || strings.HasPrefix(l, "ALERT: usb 1-2")
	}
	if !found {
		t.Fatalf("no alert log: %v", r.rec.logs)
	}
}

func TestPoweroffMode(t *testing.T) {
	r := newRig(t, ModePoweroff)
	r.run(t, evNewUSB)
	n := len(r.rec.calls)
	if n < 3 || r.rec.calls[0] != "exec cryptsetup luksSuspend uplance-data" ||
		r.rec.calls[n-3] != "notify" || r.rec.calls[n-2] != "exec poweroff" || r.rec.calls[n-1] != "exec poweroff -f" {
		t.Fatalf("poweroff calls: %v", r.rec.calls)
	}
}

func TestOffOnTest(t *testing.T) {
	r := newRig(t, ModeLock)
	r.run(t, "!off\n\n"+evNewUSB+"!status\n\n")
	if strings.Contains(strings.Join(r.rec.calls, ","), "cryptsetup") {
		t.Fatalf("disarmed watcher locked: %v", r.rec.calls)
	}
	if !strings.Contains(r.out.String(), "ctl off: disarmed") || !strings.Contains(r.out.String(), "state=disarmed") {
		t.Fatalf("out: %s", r.out.String())
	}
	if len(r.rec.dms) != 1 || !strings.Contains(r.rec.dms[0], "Wächter deaktiviert") {
		t.Fatalf("off dm: %q", r.rec.dms)
	}

	// Still disarmed after a restart.
	r.rec.calls = nil
	r.run(t, evNewUSB)
	if len(r.rec.calls) != 0 {
		t.Fatalf("restart re-armed: %v", r.rec.calls)
	}

	// on takes a new baseline: a device present now is accepted, a later one is not.
	addDevice(t, r.cfg.Sysfs, usbNew, "usb")
	r.rec.calls, r.rec.dms = nil, nil
	r.run(t, "!on\n\n"+evNewUSB+"!test\n\n")
	if strings.Contains(strings.Join(r.rec.calls, ","), "cryptsetup") {
		t.Fatalf("device in the new baseline locked: %v", r.rec.calls)
	}
	if len(r.rec.dms) != 2 || !strings.HasPrefix(r.rec.dms[1], "[Test, nichts gesperrt] ⚠️") {
		t.Fatalf("dms: %q", r.rec.dms)
	}
	r.run(t, "add@"+usbNew+"/1-2.1\nSUBSYSTEM=usb\n\n")
	if len(r.rec.calls) == 0 || !strings.Contains(strings.Join(r.rec.calls, ","), "luksSuspend") {
		t.Fatalf("new device after on: %v", r.rec.calls)
	}
	// off is refused once tripped.
	r.run(t, "!off\n\n")
	if !strings.Contains(r.out.String(), "ctl off: error:") {
		t.Fatalf("off after trip: %s", r.out.String())
	}
}

func TestRestartRescanFindsDeviceAddedMeanwhile(t *testing.T) {
	r := newRig(t, ModeLock)
	r.run(t, "") // arms, saves the baseline
	addDevice(t, r.cfg.Sysfs, usbNew, "usb")
	r.run(t, "") // restart: baseline kept, rescan
	if len(r.rec.calls) == 0 || r.rec.calls[0] != "exec cryptsetup luksSuspend uplance-data" {
		t.Fatalf("rescan: %v", r.rec.calls)
	}
}

func TestTelegram(t *testing.T) {
	r := newRig(t, ModeLock)
	tg, why := LoadTelegram(r.cfg.EnvFile)
	if why != "" || tg.Token != testToken || tg.Chat != "4242" || !tg.OK() {
		t.Fatalf("LoadTelegram: %+v %q", tg, why)
	}
	cfg := tg.curlConfig("a \"quoted\"\nline \\ x")
	want := "url = \"https://api.telegram.org/bot" + testToken + "/sendMessage\"\n" +
		"data-urlencode = \"chat_id=4242\"\n" +
		"data-urlencode = \"text=a \\\"quoted\\\"\\nline \\\\ x\"\n"
	if cfg != want {
		t.Fatalf("curl config:\n%s\nwant:\n%s", cfg, want)
	}
	bad := filepath.Join(t.TempDir(), "env")
	os.WriteFile(bad, []byte("UPLANCEMAIL_TELEGRAM_BOT_TOKEN=x\"y\nUPLANCEMAIL_TELEGRAM_ADMIN_CHAT=1\n"), 0o600)
	if _, why := LoadTelegram(bad); !strings.Contains(why, "malformed") || strings.Contains(why, "x\"y") {
		t.Fatalf("malformed token: %q", why)
	}
	if _, why := LoadTelegram(filepath.Join(t.TempDir(), "none")); why == "" {
		t.Fatal("missing env accepted")
	}

	var out bytes.Buffer
	if err := NewDryRun(&out).Notify(tg, "hi", notifyTimeout); err != nil || strings.Contains(out.String(), testToken) ||
		!strings.Contains(out.String(), "telegram chat=4242 text=hi") {
		t.Fatalf("dry-run notify: %q %v", out.String(), err)
	}
}

func TestGraceDelaysArming(t *testing.T) {
	r := newRig(t, ModeLock)
	r.cfg.Grace = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	src := make(chan Input)
	done := make(chan error)
	go func() { done <- New(r.cfg, r.rec, r.out).Run(ctx, src) }()
	ev, _ := ParseUevent([]byte(strings.ReplaceAll(strings.TrimSpace(evNewUSB), "\n", "\x00")))
	src <- Input{Ev: &ev}
	src <- Input{Cmd: "status"}
	cancel()
	<-done
	if len(r.rec.calls) != 0 {
		t.Fatalf("acted during grace: %v", r.rec.calls)
	}
	if !strings.Contains(r.out.String(), "state=arming") {
		t.Fatalf("status during grace: %s", r.out.String())
	}
	if _, err := os.Stat(filepath.Join(r.cfg.StateDir, fileBaseline)); err == nil {
		t.Fatal("baseline taken during grace")
	}
}

func TestParseMode(t *testing.T) {
	for in, want := range map[string]Mode{"": ModeLock, "lock": ModeLock, "alert": ModeAlert, " poweroff ": ModePoweroff} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseMode("reboot"); err == nil {
		t.Error("ParseMode(reboot) accepted")
	}
}

// Package tamper is the device tamper watcher of the RAM-only host
// (deploy/ramos, docs/RAMOS.md "Tamper watcher").
//
// After uplance-unlock it records the devices present (the baseline) and
// listens to kernel uevents (NETLINK_KOBJECT_UEVENT). A device that was not
// there when it armed (USB, a disk, a medium in a drive, PCI, FireWire,
// Thunderbolt) locks the encrypted volume: cryptsetup luksSuspend wipes the
// volume key from kernel memory, the mail server is stopped, caches are
// dropped and the owner gets a Telegram message.
//
// This file holds the pure part: parsing uevents and deciding whether one is
// tampering. It has no side effects and is what the unit tests cover.
package tamper

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// Event is one kernel uevent.
type Event struct {
	Action    string // add, remove, change, bind, unbind, move, online, offline
	DevPath   string // sysfs path below /sys, e.g. /devices/pci0000:00/0000:00:01.2/usb1/1-2
	Subsystem string // usb, block, scsi, pci, ...
	DevName   string // DEVNAME (block: sda1; usb: bus/usb/001/002)
	DevType   string // DEVTYPE (disk, partition, usb_device, ...)
	Env       map[string]string
	ID        string // identity read from sysfs (DeviceID); "" if unknown
	Rescan    bool   // synthesised by a sysfs rescan, not received from the kernel
}

// ErrNotKernel marks a netlink message that is not a kernel uevent (udevd
// rebroadcasts start with "libudev").
var ErrNotKernel = errors.New("tamper: not a kernel uevent")

// ParseUevent parses a kernel uevent: "ACTION@DEVPATH\0KEY=VALUE\0...".
func ParseUevent(b []byte) (Event, error) {
	if bytes.HasPrefix(b, []byte("libudev\x00")) {
		return Event{}, ErrNotKernel
	}
	parts := bytes.Split(b, []byte{0})
	head := string(parts[0])
	at := strings.IndexByte(head, '@')
	if at <= 0 || at == len(head)-1 {
		return Event{}, fmt.Errorf("tamper: malformed uevent header %q", truncate(head, 80))
	}
	ev := Event{Action: head[:at], DevPath: head[at+1:], Env: map[string]string{}}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(string(p), "=")
		if !ok || k == "" {
			continue
		}
		ev.Env[k] = v
	}
	if a := ev.Env["ACTION"]; a != "" {
		ev.Action = a
	}
	if d := ev.Env["DEVPATH"]; d != "" {
		ev.DevPath = d
	}
	ev.DevPath = path.Clean("/" + ev.DevPath)
	ev.Subsystem = ev.Env["SUBSYSTEM"]
	ev.DevName = ev.Env["DEVNAME"]
	ev.DevType = ev.Env["DEVTYPE"]
	return ev, nil
}

// Name is the kernel name of the device: the block device name for block
// devices, otherwise the last element of DEVPATH (1-2, 0000:00:05.0, ...).
func (e Event) Name() string {
	if e.Subsystem == "block" && e.DevName != "" {
		return path.Base(e.DevName)
	}
	return path.Base(e.DevPath)
}

// String is "<subsystem> <name>", safe for logs and messages.
func (e Event) String() string {
	return clean(e.Subsystem) + " " + clean(e.Name())
}

// mediaChange reports a medium inserted into (or removed from) a drive.
func (e Event) mediaChange() bool {
	return e.Action == "change" && e.Subsystem == "block" && e.Env["DISK_MEDIA_CHANGE"] == "1"
}

// Watched are the subsystems whose new devices count as tampering.
var Watched = map[string]bool{
	"usb":         true,
	"block":       true,
	"scsi":        true,
	"nvme":        true,
	"pci":         true,
	"firewire":    true,
	"thunderbolt": true,
}

// ignoredBlock are block devices the host creates itself: loop devices
// (modloop, apkovl), RAM disks, zram, and device-mapper (our own
// uplance-data mapping; luksSuspend/luksResume send change events on it).
var ignoredBlock = []string{"loop", "ram", "zram", "dm-"}

// Ignored reports a device of our own that never counts.
func Ignored(subsystem, name string) bool {
	if subsystem != "block" {
		return false
	}
	for _, p := range ignoredBlock {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Baseline maps the sysfs device paths present when the watcher armed to
// their identity (DeviceID: USB vendor/product/serial, PCI vendor/device, the
// medium in a removable drive; "" when the device has none).
type Baseline map[string]string

// Has reports whether devpath was present at arm time (and not removed since).
func (b Baseline) Has(devpath string) bool {
	_, ok := b[path.Clean("/"+devpath)]
	return ok
}

// Get returns the identity recorded for devpath.
func (b Baseline) Get(devpath string) (string, bool) {
	id, ok := b[path.Clean("/"+devpath)]
	return id, ok
}

// Drop removes devpath and every device below it (a removed USB device takes
// its interfaces with it) and returns how many entries it removed.
func (b Baseline) Drop(devpath string) int {
	devpath = path.Clean("/" + devpath)
	n := 0
	for p := range b {
		if p == devpath || strings.HasPrefix(p, devpath+"/") {
			delete(b, p)
			n++
		}
	}
	return n
}

// Verdict is the decision about one event.
type Verdict struct {
	Trigger bool
	Why     string
}

// Decide applies the rules to one event:
//
//   - only add events in a watched subsystem, and change events on block
//     devices carrying DISK_MEDIA_CHANGE=1 (a medium inserted or swapped);
//   - never remove (or bind, unbind, move, online, offline) events;
//   - never our own loop/ram/zram/dm-* block devices;
//   - never a device that was in the baseline (add events of devices that
//     were present at arm time, e.g. a driver re-probe), unless its identity
//     differs from the recorded one: a different device on a known port, or
//     a different medium in a drive.
func Decide(ev Event, base Baseline) Verdict {
	if !Watched[ev.Subsystem] {
		return Verdict{Why: "subsystem not watched"}
	}
	if Ignored(ev.Subsystem, ev.Name()) {
		return Verdict{Why: "own device (ignore list)"}
	}
	switch {
	case ev.Action == "add":
		if id, ok := base.Get(ev.DevPath); ok {
			if diff := idDiff(id, ev); diff != "" {
				return Verdict{Trigger: true, Why: diff}
			}
			return Verdict{Why: "in baseline"}
		}
		if ev.Rescan {
			return Verdict{Trigger: true, Why: "new device (found by sysfs rescan)"}
		}
		return Verdict{Trigger: true, Why: "new device"}
	case ev.mediaChange():
		return Verdict{Trigger: true, Why: "medium inserted or changed"}
	}
	return Verdict{Why: "action " + clean(ev.Action) + " ignored"}
}

// idDiff compares the identity recorded in the baseline with the device now
// at that path. The identity comes from sysfs (ev.ID); when it could not be
// read (the device is gone again), a USB device's PRODUCT (vid/pid/bcd in
// hex) is compared with the recorded vendor and product. "" = same or
// unknown.
func idDiff(was string, ev Event) string {
	if was == "" {
		return ""
	}
	now := ev.ID
	if now == "" {
		vid, pid, ok := productIDs(ev.Env["PRODUCT"])
		f := strings.SplitN(strings.TrimPrefix(was, "usb="), ":", 3)
		if !ok || !strings.HasPrefix(was, "usb=") || len(f) < 2 {
			return ""
		}
		wv, err1 := strconv.ParseUint(f[0], 16, 16)
		wp, err2 := strconv.ParseUint(f[1], 16, 16)
		if err1 != nil || err2 != nil || (wv == vid && wp == pid) {
			return ""
		}
		now = fmt.Sprintf("usb=%04x:%04x", vid, pid)
	}
	if now == was {
		return ""
	}
	if strings.HasPrefix(was, "media=") {
		return "medium changed (was " + was + ", now " + now + ")"
	}
	return "different device on a known port (was " + was + ", now " + now + ")"
}

// productIDs parses a USB PRODUCT value "vid/pid/bcd" (hex, no padding).
func productIDs(p string) (vid, pid uint64, ok bool) {
	f := strings.Split(p, "/")
	if len(f) != 3 {
		return 0, 0, false
	}
	v, err1 := strconv.ParseUint(f[0], 16, 16)
	d, err2 := strconv.ParseUint(f[1], 16, 16)
	return v, d, err1 == nil && err2 == nil
}

// clean keeps names printable and short: they come from the kernel but end
// up in syslog and a Telegram message.
func clean(s string) string {
	s = truncate(s, 64)
	b := []byte(s)
	for i, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == ':' || c == '/'
		if !ok {
			b[i] = '_'
		}
	}
	if len(b) == 0 {
		return "?"
	}
	return string(b)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

package tamper

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Input is one item for the watcher's loop: a uevent, a note that the
// kernel dropped events (socket buffer overflow), a control command, or the
// error that ended the source.
type Input struct {
	Ev       *Event
	Overflow bool
	Cmd      string
	Reply    chan string // for Cmd; nil = print the reply
	Err      error
}

// Device is one device directory below <sysfs>/devices.
type Device struct {
	DevPath   string // /devices/...
	Subsystem string // basename of the "subsystem" link; "" if unknown
	ID        string // DeviceID
}

// Scan lists every device in <sysfs>/devices (each directory holding a
// "uevent" file). Symbolic links are not followed, so every device is listed
// once, under the same path the kernel puts in DEVPATH.
func Scan(sysfs string) ([]Device, error) {
	root := filepath.Join(sysfs, "devices")
	var out []Device
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil // unreadable corner of sysfs: skip it
		}
		if !d.IsDir() {
			return nil
		}
		if _, err := os.Lstat(filepath.Join(p, "uevent")); err != nil {
			return nil
		}
		rel, err := filepath.Rel(sysfs, p)
		if err != nil {
			return nil
		}
		dev := Device{DevPath: path.Clean("/" + filepath.ToSlash(rel))}
		dev.Subsystem = subsystemOf(p)
		dev.ID = DeviceID(p, dev.Subsystem)
		out = append(out, dev)
		return nil
	})
	return out, err
}

// DeviceID is the identity of the device in the sysfs directory dir, so that
// a different device at a known path is noticed:
//
//	usb=<idVendor>:<idProduct>:<serial>   USB devices (not interfaces)
//	pci=<vendor>:<device>                 PCI functions
//	media=none | media=disc:<size>        removable block devices (sr0)
//
// "" for every other device. Values are sanitised (they end up in logs).
func DeviceID(dir, subsystem string) string {
	attr := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		return idClean(strings.TrimSpace(string(b)))
	}
	if vid := attr("idVendor"); vid != "" { // only USB devices have it
		return "usb=" + strings.ToLower(vid) + ":" + strings.ToLower(attr("idProduct")) + ":" + attr("serial")
	}
	if subsystem == "pci" {
		if v := attr("vendor"); v != "" {
			return "pci=" + v + ":" + attr("device")
		}
		return ""
	}
	if attr("removable") == "1" && attr("size") != "" { // block devices: removable is "1"
		var disc, ok bool
		if strings.HasPrefix(filepath.ToSlash(dir), "/sys/") { // the real drive, not a test tree
			disc, ok = driveHasDisc(path.Base(filepath.ToSlash(dir)))
		}
		size := attr("size") // after driveHasDisc: opening the drive revalidates it
		if !ok {
			disc = size != "0"
		}
		if !disc {
			return "media=none"
		}
		return "media=disc:" + size
	}
	return ""
}

// idClean keeps an identity value printable and free of spaces.
func idClean(s string) string {
	s = truncate(s, 64)
	b := []byte(s)
	for i, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == ':' || c == '='
		if !ok {
			b[i] = '_'
		}
	}
	return string(b)
}

// subsystemOf reads the "subsystem" link of a device directory ("" if
// unknown). In sysfs it is always a symbolic link; a small regular file
// holding the link target is accepted too, for test trees on systems
// without symbolic links.
func subsystemOf(dir string) string {
	p := filepath.Join(dir, "subsystem")
	l, err := os.Readlink(p)
	if err != nil {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 256 {
			return ""
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		l = strings.TrimSpace(string(b))
	}
	return path.Base(filepath.ToSlash(l))
}

// BaselineOf turns a scan into a baseline.
func BaselineOf(devs []Device) Baseline {
	b := make(Baseline, len(devs))
	for _, d := range devs {
		b[d.DevPath] = d.ID
	}
	return b
}

// Lines is the baseline as sorted lines (its file format): "<devpath>" or
// "<devpath> <id>". uplance-unlock reads the first field.
func (b Baseline) Lines() string {
	keys := make([]string, 0, len(b))
	for k := range b {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		sb.WriteString(k)
		if id := b[k]; id != "" {
			sb.WriteString(" " + id)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// ParseBaseline reads the file format of Lines (also a plain list of paths:
// the old format and the snapshot taken before unlocking).
func ParseBaseline(s string) Baseline {
	b := Baseline{}
	for _, l := range strings.Split(s, "\n") {
		p, id, _ := strings.Cut(strings.TrimSpace(l), " ")
		if strings.HasPrefix(p, "/") {
			b[path.Clean(p)] = idClean(strings.TrimSpace(id))
		}
	}
	return b
}

// PathsOnlyMark is the first line of a device list written without the
// binary (uplance-tamper-run at boot, before uplance-unlock has installed
// it: find in sh). Such a list has paths, no identities.
const PathsOnlyMark = "# paths only"

// PathsOnly reports whether the device list s was written without
// identities (PathsOnlyMark).
func PathsOnly(s string) bool {
	first, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(first) == PathsOnlyMark
}

// UpgradeSnapshot adds identities to a paths-only device list (devices.start
// from boot) as soon as the binary is there: a path of old that is present
// now gets its identity now, a path that is gone stays without one. Devices
// that are not in old are not added: they appeared after it was taken and
// are to be reported when the watcher arms.
func UpgradeSnapshot(old string, devs []Device) string {
	prev := ParseBaseline(old)
	out := make(Baseline, len(prev))
	for p := range prev {
		out[p] = ""
	}
	for _, d := range devs {
		if prev.Has(d.DevPath) {
			out[d.DevPath] = d.ID
		}
	}
	return out.Lines()
}

// Finding is a watched device present now that the baseline does not
// account for.
type Finding struct {
	Name    string // "<subsystem> <name>"
	DevPath string
	Why     string
}

// Foreign lists the watched devices in devs that are not in base, or whose
// identity differs from the recorded one (uplancemail tamper check, run by
// uplance-unlock before it resumes a suspended volume).
func Foreign(devs []Device, base Baseline) []Finding {
	var out []Finding
	for _, d := range devs {
		ev := Event{Action: "add", DevPath: d.DevPath, Subsystem: d.Subsystem, ID: d.ID}
		if v := Decide(ev, base); v.Trigger {
			out = append(out, Finding{Name: ev.String(), DevPath: d.DevPath, Why: v.Why})
		}
	}
	return out
}

// Summary names devices for a message: devices below one already listed
// (the interfaces of a new USB device, its disk, ...) are left out, and the
// list is cut after max names. devpaths are in scan order (parents first).
func Summary(names, devpaths []string, max int) string {
	var keep []string
	var seen []string
outer:
	for i, p := range devpaths {
		for _, s := range seen {
			if strings.HasPrefix(p, s+"/") {
				continue outer
			}
		}
		seen = append(seen, p)
		keep = append(keep, names[i])
	}
	if len(keep) > max {
		keep = append(keep[:max], fmt.Sprintf("+%d weitere", len(keep)-max))
	}
	return strings.Join(keep, ", ")
}

// OpenFile feeds simulated uevents from r (tests and TAMPER_DRYRUN runs).
// Format: blocks separated by blank lines; a block is either a kernel event
// written one field per line,
//
//	add@/devices/pci0000:00/0000:00:01.2/usb1/1-2
//	SUBSYSTEM=usb
//	DEVTYPE=usb_device
//
// or a control command line "!status", "!off", "!on", "!test". Lines
// starting with "#" are comments. The channel closes at EOF.
func OpenFile(r io.Reader) <-chan Input {
	ch := make(chan Input)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(r)
		var block []string
		flush := func() {
			if len(block) == 0 {
				return
			}
			ev, err := ParseUevent([]byte(strings.Join(block, "\x00")))
			block = nil
			if err != nil {
				ch <- Input{Err: err}
				return
			}
			ch <- Input{Ev: &ev}
		}
		for sc.Scan() {
			l := strings.TrimRight(sc.Text(), "\r")
			switch {
			case strings.HasPrefix(l, "#"):
			case strings.TrimSpace(l) == "":
				flush()
			case strings.HasPrefix(l, "!") && len(block) == 0:
				ch <- Input{Cmd: strings.TrimSpace(l[1:])}
			default:
				block = append(block, l)
			}
		}
		flush()
		if err := sc.Err(); err != nil {
			ch <- Input{Err: err}
		}
	}()
	return ch
}

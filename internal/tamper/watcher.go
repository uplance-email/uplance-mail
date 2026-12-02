package tamper

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Mode is what a trigger does (TAMPER_MODE in /etc/conf.d/uplance-tamper).
type Mode string

const (
	ModeLock     Mode = "lock"     // suspend the volume, stop the server, notify
	ModeAlert    Mode = "alert"    // notify and log only
	ModePoweroff Mode = "poweroff" // lock, notify, power off
)

// ParseMode validates a mode ("" = lock).
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.TrimSpace(s)); m {
	case "":
		return ModeLock, nil
	case ModeLock, ModeAlert, ModePoweroff:
		return m, nil
	}
	return "", fmt.Errorf("tamper: unknown mode %q (lock, alert or poweroff)", s)
}

// Config of a watcher.
type Config struct {
	Mode         Mode
	Grace        time.Duration // wait after start before taking the baseline
	Rescan       time.Duration // sysfs rescan interval (0 = off)
	ArmRetry     time.Duration // first retry delay when taking the baseline fails (0 = 5 s); doubles up to 2 min
	Sysfs        string        // /sys
	StateDir     string        // /run/uplance-tamper (RAM): baseline, flags, state, ctl socket
	EnvFile      string        // /run/uplancemail/env: the app's Telegram settings
	TelegramFile string        // /etc/conf.d/uplance-tamper: optional own bot (TAMPER_TELEGRAM_TOKEN/CHAT)
	Mapper       string        // uplance-data
	DataDir      string        // /data
	Service      string        // uplancemail (OpenRC service)
	ServiceUser  string        // uplancemail
	Control      bool          // listen on StateDir/ctl
	DryRun       bool          // actions only printed: a trip is not persisted (a restart re-arms)
}

// States.
const (
	StateArming   = "arming"   // grace period after start (and retries until a baseline is taken)
	StateArmed    = "armed"    // watching
	StateDisarmed = "disarmed" // uplance-tamper off
	StateTripped  = "tripped"  // locked (lock/poweroff mode); until the next uplance-unlock
)

// Files in StateDir. uplance-unlock removes baseline, disarmed and tripped
// (a fresh baseline after every unlock); a restart of the service (respawn,
// uplance-update) keeps them, so it neither opens a new grace window nor
// accepts devices plugged in meanwhile.
//
// devices.start is the list of devices from before the grace window: taken
// by uplance-tamper-run when the service starts at boot (before unlock), or
// by uplance-unlock if there is none (a resume copies the baseline that
// passed its device check). Watched devices that are in the baseline but not
// in it, or whose identity differs, are reported when the watcher arms;
// afterwards it holds the baseline. Written by the binary it has identities
// (uplancemail tamper snapshot); at boot only paths (PathsOnlyMark) until
// uplance-unlock adds them.
const (
	fileBaseline = "baseline"
	fileDisarmed = "disarmed"
	fileTripped  = "tripped"
	fileState    = "state"
	fileControl  = "ctl"
	fileStart    = "devices.start"
)

// Messages to the owner (German, like the rest of the owner's Telegram).
func alertText(dev string) string {
	return "⚠️ Uplance Mail: neues Gerät erkannt (" + dev + "). Server gesperrt. Zum Entsperren: Server neu starten und uplance-unlock."
}

func alertOnlyText(dev string) string {
	return "⚠️ Uplance Mail: neues Gerät erkannt (" + dev + "). Nur Alarm (TAMPER_MODE=alert), der Server läuft weiter."
}

func lockFailedText(dev, reason string) string {
	return "🚨 Uplance Mail: neues Gerät erkannt (" + dev + "). SPERREN FEHLGESCHLAGEN (cryptsetup luksSuspend: " + reason +
		"), der Schlüssel war noch im RAM. Der Server wird hart ausgeschaltet. Danach: Server starten und uplance-unlock."
}

// windowText reports the grace window: devices that appeared (added) and
// devices or media that changed at a known path (swapped).
func windowText(added, swapped string) string {
	var parts []string
	if added != "" {
		parts = append(parts, "Gerät während der Scharfschaltung aufgetaucht: "+added)
	}
	if swapped != "" {
		parts = append(parts, "anderes Gerät oder Medium am selben Anschluss während der Scharfschaltung: "+swapped)
	}
	return "⚠️ Uplance Mail: " + strings.Join(parts, "; ") +
		". Es gehört jetzt zur Baseline und sperrt nicht. Bitte prüfen (logread | grep uplance-tamper); unerwartet: uplance-lock oder Server neu starten."
}

func armFailText(err string) string {
	return "⚠️ Uplance Mail: Wächter konnte nicht scharfschalten (" + err + "). Neue Geräte werden NICHT erkannt; er versucht es weiter. uplance-tamper status"
}

func keepText(list string) string {
	return "⚠️ Uplance Mail: Entsperrt trotz fremder Geräte: " + list + " (uplance-unlock --keep-devices)."
}

// refusedText: uplance-unlock found a device after luksResume (plugged in
// while it waited for the passphrase) and suspended the volume again.
func refusedText(list string) string {
	return "🚨 Uplance Mail: Gerät während uplance-unlock aufgetaucht (" + list +
		"). Das Volume wurde sofort wieder gesperrt, der Server bleibt aus. Gerät prüfen und entfernen, dann uplance-unlock."
}

// refusedFailedText: as refusedText, but luksSuspend failed: uplance-unlock
// powers the server off hard.
func refusedFailedText(list string) string {
	return "🚨 Uplance Mail: Gerät während uplance-unlock aufgetaucht (" + list +
		"). Erneutes SPERREN FEHLGESCHLAGEN, der Server wird hart ausgeschaltet. Danach: Server starten und uplance-unlock."
}

const (
	offText = "⚠️ Uplance Mail: Wächter deaktiviert (uplance-tamper off). Neue Geräte sperren den Server nicht, bis uplance-tamper on oder zum nächsten uplance-unlock."
	onText  = "✅ Uplance Mail: Wächter wieder aktiv (uplance-tamper on)."
)

const (
	alertGap      = 5 * time.Second // minimum time between two alert-mode messages
	armFailNotify = 3               // failed attempts to take the baseline before the owner is told
	armRetryMax   = 2 * time.Minute // longest retry delay
	notifyTimeout = 5 * time.Second // Telegram message (curl)
	fastNotify    = 2 * time.Second // after a failed luksSuspend: curl gets this, then poweroff -f (at most 3 s in all)
	windowMax     = 8               // devices named in the grace-window message
)

// Watcher is the tamper watcher.
type Watcher struct {
	cfg Config
	act Actions
	out io.Writer // replies to control commands read from an event file
	now func() time.Time

	tg         Telegram
	tgFrom     string // "tamper" (own bot) or "app"
	state      string
	base       Baseline
	since      time.Time
	last       string
	lockFailed bool
	armFails   int
	armErr     string
	alerted    map[string]bool
	recorded   map[string]bool // devpaths in the tripped file
	lastDM     time.Time
}

// New returns a watcher. out receives the replies to control commands that
// come from an event file (tests).
func New(cfg Config, act Actions, out io.Writer) *Watcher {
	return &Watcher{cfg: cfg, act: act, out: out, now: time.Now, alerted: map[string]bool{}, recorded: map[string]bool{}}
}

func (w *Watcher) file(name string) string { return filepath.Join(w.cfg.StateDir, name) }

func (w *Watcher) exists(name string) bool {
	_, err := os.Stat(w.file(name))
	return err == nil
}

// Run watches until ctx ends or src closes (an event file at EOF). src is
// OpenKernel's channel in production.
func (w *Watcher) Run(ctx context.Context, src <-chan Input) error {
	if err := os.MkdirAll(w.cfg.StateDir, 0o700); err != nil {
		return err
	}
	w.loadTelegram()

	var grace <-chan time.Time
	restarted := false
	if b, err := os.ReadFile(w.file(fileBaseline)); err == nil {
		w.base = ParseBaseline(string(b))
		restarted = true
	}
	switch {
	case w.exists(fileTripped):
		w.loadTripped()
		w.setState(StateTripped)
		w.act.Log("started in tripped state (" + w.last + "); run uplance-unlock")
		w.rescan()
	case w.exists(fileDisarmed):
		w.setState(StateDisarmed)
		w.act.Log("started disarmed (uplance-tamper off); uplance-tamper on arms it")
	case restarted:
		w.setState(StateArmed)
		w.act.Log(fmt.Sprintf("restarted: armed with the existing baseline (%d devices), mode=%s", len(w.base), w.cfg.Mode))
		w.rescan()
	case w.cfg.Grace <= 0:
		w.setState(StateArming)
		grace = w.tryArm()
	default:
		w.setState(StateArming)
		w.act.Log(fmt.Sprintf("arming in %s (mode=%s)", w.cfg.Grace, w.cfg.Mode))
		grace = time.After(w.cfg.Grace)
	}

	var ctl chan Input
	if w.cfg.Control {
		ctl = make(chan Input)
		ln, err := w.listen(ctl)
		if err != nil {
			return err
		}
		defer ln.Close()
	}
	var tick <-chan time.Time
	if w.cfg.Rescan > 0 {
		t := time.NewTicker(w.cfg.Rescan)
		defer t.Stop()
		tick = t.C
	}

	for {
		select {
		case <-ctx.Done():
			w.act.Log("stopped (" + w.state + ")")
			return nil
		case <-grace:
			grace = nil
			if w.state == StateArming {
				grace = w.tryArm()
			}
		case <-tick:
			w.rescan()
		case in := <-ctl:
			in.Reply <- w.command(in.Cmd)
		case in, ok := <-src:
			if !ok {
				return nil
			}
			switch {
			case in.Err != nil:
				return in.Err
			case in.Overflow:
				w.act.Log("kernel event buffer overflowed; rescanning sysfs")
				w.rescan()
			case in.Cmd != "":
				fmt.Fprintf(w.out, "ctl %s: %s\n", in.Cmd, strings.ReplaceAll(strings.TrimSpace(w.command(in.Cmd)), "\n", "; "))
			case in.Ev != nil:
				w.handle(*in.Ev)
			}
		}
	}
}

// loadTelegram picks the bot for the messages: the watcher's own
// (TAMPER_TELEGRAM_TOKEN in a root-only file) if configured, else the app's
// from the env file. Read into memory now: after a lock the env file is gone.
func (w *Watcher) loadTelegram() {
	own, set, why := LoadTamperTelegram(w.cfg.TelegramFile)
	if why != "" {
		w.act.Log("warning: " + why + "; using the app's bot")
	}
	if set && why == "" {
		if own.Chat == "" {
			own.Chat = adminChat(w.cfg.EnvFile)
		}
		if own.OK() {
			w.tg, w.tgFrom = own, "tamper"
			return
		}
		w.act.Log("warning: TAMPER_TELEGRAM_CHAT is not set and there is no admin chat in " + w.cfg.EnvFile + "; using the app's bot")
	}
	tg, why := LoadTelegram(w.cfg.EnvFile)
	if why != "" {
		w.act.Log("warning: Telegram alerts are off: " + why)
		return
	}
	w.tg, w.tgFrom = tg, "app"
}

// loadTripped reads the tripped file after a restart: the first line is the
// device that locked the volume, later lines devices added after that.
func (w *Watcher) loadTripped() {
	b, _ := os.ReadFile(w.file(fileTripped))
	for i, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			w.recorded[f[1]] = true
		}
		if i == 0 {
			w.last = strings.TrimSpace(l)
		}
	}
}

// tryArm takes the baseline; if that fails it schedules a retry (doubling
// delay) and tells the owner after armFailNotify failures. The state stays
// "arming" with the error in the status, never silently.
func (w *Watcher) tryArm() <-chan time.Time {
	err := w.arm("armed", true)
	if err == nil {
		return nil
	}
	w.armFails++
	w.armErr = printable(err.Error())
	d := w.cfg.ArmRetry
	if d <= 0 {
		d = 5 * time.Second
	}
	for i := 1; i < w.armFails && d < armRetryMax; i++ {
		d *= 2
	}
	if d > armRetryMax {
		d = armRetryMax
	}
	w.act.Log(fmt.Sprintf("arming failed (attempt %d), retrying in %s", w.armFails, d))
	if w.armFails == armFailNotify {
		w.notify(armFailText(w.armErr))
	}
	w.writeState()
	return time.After(d)
}

// arm takes a fresh baseline and starts watching. With window, watched
// devices that appeared since devices.start (during the grace window) are
// reported: they become part of the baseline, the owner decides.
func (w *Watcher) arm(verb string, window bool) error {
	devs, err := Scan(w.cfg.Sysfs)
	if err != nil {
		w.act.Log("error: cannot scan " + w.cfg.Sysfs + ": " + err.Error())
		return err
	}
	w.base = BaselineOf(devs)
	w.saveBaseline()
	_ = os.Remove(w.file(fileDisarmed))
	w.armFails, w.armErr = 0, ""
	w.setState(StateArmed)
	w.act.Log(fmt.Sprintf("%s: baseline of %d devices, mode=%s, telegram=%s", verb, len(w.base), w.cfg.Mode, w.telegramStatus()))
	if window {
		w.checkWindow(devs)
	}
	// The next grace window is compared with this baseline.
	_ = writeFileAtomic(w.file(fileStart), w.base.Lines())
	return nil
}

// checkWindow reports watched devices that are not in devices.start, and
// watched devices whose identity (USB/PCI ids, the medium) differs from the
// one recorded there: a different device or medium at a known path. A list
// written without the binary (PathsOnly, at boot) is compared by path only.
func (w *Watcher) checkWindow(devs []Device) {
	b, err := os.ReadFile(w.file(fileStart))
	if err != nil {
		w.act.Log("note: no device list from before the unlock (" + fileStart + "); devices added during the grace window cannot be reported")
		return
	}
	ids := !PathsOnly(string(b))
	if !ids {
		w.act.Log("note: " + fileStart + " has paths only (taken without the binary); a different device at a known path during the grace window cannot be reported")
	}
	snap := ParseBaseline(string(b))
	var names, paths, swNames, swPaths, swWhy []string
	for _, d := range devs {
		ev := Event{Action: "add", DevPath: d.DevPath, Subsystem: d.Subsystem, ID: d.ID}
		if !Watched[d.Subsystem] || Ignored(d.Subsystem, ev.Name()) {
			continue
		}
		was, ok := snap.Get(d.DevPath)
		switch {
		case !ok:
			names = append(names, ev.String())
			paths = append(paths, d.DevPath)
		case ids && was != "" && d.ID != "" && d.ID != was:
			swNames = append(swNames, ev.String())
			swPaths = append(swPaths, d.DevPath)
			swWhy = append(swWhy, ev.String()+" ("+idDiff(was, ev)+")")
		}
	}
	if len(names) > 0 {
		w.act.Log("devices appeared during the grace window (now in the baseline, not locked): " + strings.Join(names, ", "))
	}
	if len(swNames) > 0 {
		w.act.Log("different device or medium at a known path during the grace window (now in the baseline, not locked): " + strings.Join(swWhy, ", "))
	}
	if len(names) == 0 && len(swNames) == 0 {
		return
	}
	w.notify(windowText(Summary(names, paths, windowMax), Summary(swNames, swPaths, windowMax)))
}

// saveBaseline writes the baseline (atomically: a restart reads it).
func (w *Watcher) saveBaseline() {
	if err := writeFileAtomic(w.file(fileBaseline), w.base.Lines()); err != nil {
		w.act.Log("warning: cannot save the baseline: " + err.Error())
	}
}

// rescan looks for watched devices that are not in the baseline or whose
// identity changed (missed events: buffer overflow, or devices added while
// the watcher restarted) and drops baseline devices that are gone (a missed
// remove). After a trip it keeps recording new devices.
func (w *Watcher) rescan() {
	if w.state != StateArmed && w.state != StateTripped {
		return
	}
	devs, err := Scan(w.cfg.Sysfs)
	if err != nil {
		return
	}
	present := make(map[string]bool, len(devs))
	for _, d := range devs {
		present[d.DevPath] = true
	}
	var gone []string
	for p := range w.base {
		if !present[p] {
			gone = append(gone, p)
		}
	}
	if len(gone) > 0 {
		for _, p := range gone {
			delete(w.base, p)
		}
		w.saveBaseline()
		w.act.Log(fmt.Sprintf("rescan: %d baseline devices are gone; a device added there now counts as new", len(gone)))
	}
	for _, d := range devs {
		if w.state != StateArmed && w.state != StateTripped {
			return
		}
		if !Watched[d.Subsystem] {
			continue
		}
		if id, ok := w.base.Get(d.DevPath); ok && (id == "" || id == d.ID) {
			continue
		}
		w.handle(Event{Action: "add", DevPath: d.DevPath, Subsystem: d.Subsystem, ID: d.ID, Rescan: true})
	}
}

func (w *Watcher) handle(ev Event) {
	if w.state != StateArmed && w.state != StateTripped {
		return
	}
	if !Watched[ev.Subsystem] || Ignored(ev.Subsystem, ev.Name()) {
		return
	}
	if ev.Action == "remove" {
		w.removed(ev)
		return
	}
	if ev.ID == "" && !ev.Rescan && (ev.Action == "add" || ev.mediaChange()) {
		ev.ID = DeviceID(filepath.Join(w.cfg.Sysfs, filepath.FromSlash(ev.DevPath)), ev.Subsystem)
	}
	v := Decide(ev, w.base)
	if !v.Trigger {
		return
	}
	if w.state == StateTripped {
		w.record(ev, v.Why)
		return
	}
	w.trigger(ev, v.Why)
}

// removed drops a removed baseline device and everything below it from the
// baseline, so that whatever is plugged in there next counts as new. A
// remove never trips.
func (w *Watcher) removed(ev Event) {
	n := w.base.Drop(ev.DevPath)
	if n == 0 {
		if w.cfg.Mode == ModeAlert {
			w.act.Log("removed: " + ev.String())
		}
		return
	}
	w.saveBaseline()
	w.act.Log(fmt.Sprintf("baseline device removed: %s (%d entries left the baseline; a device added there now counts as new)", ev.String(), n))
}

// trippedLine is a line of the tripped file: "<kind> <devpath> <description>".
func (w *Watcher) trippedLine(ev Event) string {
	kind := "add"
	if id, _ := w.base.Get(ev.DevPath); ev.mediaChange() || strings.HasPrefix(id, "media=") {
		kind = "media"
	}
	return kind + " " + ev.DevPath + " " + ev.String() + "\n"
}

// record notes a device that appeared after the lock in the tripped file
// (uplance-unlock lists it; its own check of /sys refuses to resume while
// any device outside the baseline is attached).
func (w *Watcher) record(ev Event, why string) {
	if w.recorded[ev.DevPath] {
		return
	}
	w.recorded[ev.DevPath] = true
	w.act.Log("TAMPER (already locked): " + ev.String() + ": " + why)
	if w.cfg.DryRun {
		return
	}
	f, err := os.OpenFile(w.file(fileTripped), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		w.act.Log("warning: cannot record it: " + err.Error())
		return
	}
	_, _ = f.WriteString(w.trippedLine(ev))
	_ = f.Close()
}

// trigger reacts to a tampering event according to the mode.
func (w *Watcher) trigger(ev Event, why string) {
	dev := ev.String()
	w.last = dev + ": " + why
	if w.cfg.Mode == ModeAlert {
		key := ev.DevPath + " " + ev.ID
		if w.alerted[key] {
			return
		}
		w.alerted[key] = true
		w.act.Log("ALERT: " + w.last + " (mode=alert, nothing locked)")
		if w.now().Sub(w.lastDM) < alertGap {
			w.act.Log("alert message skipped (rate limit)")
			return
		}
		w.lastDM = w.now()
		w.notify(alertOnlyText(dev))
		w.writeState()
		return
	}

	// Lock first; the order matters (docs/RAMOS.md).
	// 1. Wipe the volume key from kernel memory and block all I/O.
	suspend := w.act.Exec(10*time.Second, "", "cryptsetup", "luksSuspend", w.cfg.Mapper)
	w.lockFailed = suspend != nil
	w.recorded[ev.DevPath] = true
	w.setState(StateTripped)
	if !w.cfg.DryRun {
		_ = os.WriteFile(w.file(fileTripped), []byte(w.trippedLine(ev)), 0o600)
	}
	w.act.Log("TAMPER: " + w.last + ": locking (mode=" + string(w.cfg.Mode) + ")")
	if suspend != nil {
		// The key is still in RAM: stopping, killing, syncing and dropping
		// caches protect nothing then, and every second counts. A short
		// message, then power off at once, without init (which could hang
		// on /data).
		w.act.Log("TAMPER: cryptsetup luksSuspend FAILED (" + suspend.Error() + "): the volume key is still in RAM; message, then poweroff -f")
		tg := w.notifyWithin(lockFailedText(dev, failReason(suspend)), fastNotify)
		w.act.Log("lock FAILED: suspend=" + result(suspend) + " telegram=" + result(tg) + "; forcing power off now (poweroff -f): the volume key must leave RAM")
		w.writeState()
		if err := w.act.Exec(5*time.Second, "", "poweroff", "-f"); err != nil {
			w.act.Log("error: poweroff -f failed: " + err.Error())
		}
		return
	}
	res := []string{"suspend=" + result(suspend)}

	// 2. Stop the server; whatever still runs as its user or uses /data is
	//    killed (processes blocked on the suspended volume die once it is
	//    resumed, or with the reboot).
	stop := w.act.Start("rc-service", w.cfg.Service, "stop")
	w.act.Sleep(time.Second)
	n, err := w.act.KillUser(w.cfg.ServiceUser)
	res = append(res, "killed="+strconv.Itoa(n)+okOr(err))
	fuser := w.act.Exec(5*time.Second, "", "fuser", "-m", "-k", "-KILL", w.cfg.DataDir)
	var exit interface{ ExitCode() int }
	switch {
	case fuser == nil:
	case errors.As(fuser, &exit) && exit.ExitCode() == 1:
		fuser = nil // nothing used it
	default:
		w.act.Log("warning: fuser -k on " + w.cfg.DataDir + " failed: " + fuser.Error())
	}
	res = append(res, "fuser="+result(fuser), "stop="+result(stop(15*time.Second)))
	// The Tor onion service's key (its .onion name, read from /data at
	// start) leaves RAM with tor; uplance-unlock starts it again.
	tor := w.act.Start("sh", "-c", "[ ! -e /etc/init.d/tor ] || rc-service tor stop")
	res = append(res, "tor="+result(tor(15*time.Second)))
	// The generated env holds the server's secrets; the binary stays.
	res = append(res, "env="+result(w.act.Remove(w.cfg.EnvFile)))

	// 3. Flush what can still be flushed, drop clean caches (plaintext of
	//    /data files in the page cache).
	res = append(res, "sync="+result(w.act.Exec(5*time.Second, "", "sync")))
	res = append(res, "caches="+result(w.act.WriteFile("/proc/sys/vm/drop_caches", "3\n", 5*time.Second)))

	// 4. Tell the owner.
	res = append(res, "telegram="+result(w.notify(alertText(dev))))
	w.act.Log("locked: " + strings.Join(res, " "))
	w.writeState()

	// 5. Power off (poweroff mode); forced if init hangs on the volume.
	if w.cfg.Mode == ModePoweroff {
		w.act.Log("powering off")
		_ = w.act.Exec(10*time.Second, "", "poweroff")
		w.act.Sleep(30 * time.Second)
		_ = w.act.Exec(5*time.Second, "", "poweroff", "-f")
	}
}

// failReason is a short German reason for the owner's message.
func failReason(err error) string {
	var exit interface{ ExitCode() int }
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return "cryptsetup fehlt"
	case errors.Is(err, errTimeout):
		return "Zeitüberschreitung"
	case errors.As(err, &exit):
		return "Exit-Code " + strconv.Itoa(exit.ExitCode())
	}
	return "Fehler"
}

func (w *Watcher) notify(text string) error { return w.notifyWithin(text, notifyTimeout) }

func (w *Watcher) notifyWithin(text string, timeout time.Duration) error {
	err := w.act.Notify(w.tg, text, timeout)
	if err != nil && !errors.Is(err, errNoTelegram) {
		w.act.Log("warning: Telegram message failed: " + err.Error())
	}
	return err
}

// command runs a control command (uplance-tamper status|on|off|test;
// "keep <devices>" from uplance-unlock --keep-devices; "refused <devices>"
// and "refused-failed <devices>" from uplance-unlock when a device appeared
// while luksResume waited for the passphrase).
func (w *Watcher) command(cmd string) string {
	name, arg, _ := strings.Cut(cmd, " ")
	switch name {
	case "status":
		return w.status()
	case "off":
		if w.state == StateTripped {
			return "error: the watcher has locked the volume; run uplance-unlock"
		}
		if err := os.WriteFile(w.file(fileDisarmed), []byte(w.now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
			return "error: " + err.Error()
		}
		w.setState(StateDisarmed)
		w.act.Log("disarmed (uplance-tamper off)")
		w.notify(offText)
		return "disarmed until uplance-tamper on or the next uplance-unlock"
	case "on":
		if w.state == StateTripped {
			return "error: the watcher has locked the volume; run uplance-unlock"
		}
		if err := w.arm("armed (uplance-tamper on)", false); err != nil {
			return "error: cannot scan the devices"
		}
		w.notify(onText)
		return fmt.Sprintf("armed: baseline of %d devices", len(w.base))
	case "test":
		w.act.Log("test message (uplance-tamper test)")
		return w.send("[Test, nichts gesperrt] "+alertText("test test"), "test message sent")
	case "keep":
		list := printable(arg)
		if list == "" {
			list = "?"
		}
		w.act.Log("uplance-unlock --keep-devices: resuming with devices not in the baseline: " + list)
		return w.send(keepText(list), "message sent")
	case "refused", "refused-failed":
		list := printable(arg)
		if list == "" {
			list = "?"
		}
		if name == "refused" {
			w.act.Log("uplance-unlock: device appeared after luksResume, volume suspended again: " + list)
			return w.send(refusedText(list), "message sent")
		}
		w.act.Log("uplance-unlock: device appeared after luksResume and luksSuspend FAILED, powering off: " + list)
		// The volume key is still in RAM and uplance-unlock powers off as
		// soon as this returns: same short limit as the watcher's own path.
		return w.sendWithin(refusedFailedText(list), "message sent", fastNotify)
	}
	return "error: unknown command " + strconv.Quote(cmd) + " (status, on, off, test)"
}

// send delivers a message for a control command and says what happened.
func (w *Watcher) send(text, ok string) string { return w.sendWithin(text, ok, notifyTimeout) }

// sendWithin is send with its own limit for the Telegram request.
func (w *Watcher) sendWithin(text, ok string, timeout time.Duration) string {
	if err := w.notifyWithin(text, timeout); err != nil {
		if errors.Is(err, errNoTelegram) {
			return "error: no Telegram bot token / admin chat (" + w.cfg.EnvFile + " when the watcher started, or TAMPER_TELEGRAM_TOKEN)"
		}
		return "error: Telegram message failed: " + err.Error()
	}
	if w.cfg.DryRun {
		return "dry run: no message sent"
	}
	return ok
}

func (w *Watcher) status() string {
	var b strings.Builder
	fmt.Fprintf(&b, "state=%s\n", w.state)
	fmt.Fprintf(&b, "mode=%s\n", w.cfg.Mode)
	fmt.Fprintf(&b, "baseline=%d\n", len(w.base))
	fmt.Fprintf(&b, "since=%s\n", w.since.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "telegram=%s\n", w.telegramStatus())
	if w.armFails > 0 {
		fmt.Fprintf(&b, "arm_attempts=%d\n", w.armFails)
	}
	if w.armErr != "" {
		fmt.Fprintf(&b, "error=%s\n", w.armErr)
	}
	if w.lockFailed {
		b.WriteString("lock=FAILED (luksSuspend; powering off)\n")
	}
	if w.last != "" {
		fmt.Fprintf(&b, "last=%s\n", w.last)
	}
	return b.String()
}

func (w *Watcher) telegramStatus() string {
	if !w.tg.OK() {
		return "no"
	}
	if w.tgFrom == "tamper" {
		return "yes (own bot)"
	}
	return "yes"
}

func (w *Watcher) setState(s string) {
	w.state = s
	w.since = w.now()
	w.writeState()
}

// writeState mirrors the status into StateDir/state for uplance-tamper
// status when the daemon does not answer.
func (w *Watcher) writeState() {
	_ = os.WriteFile(w.file(fileState), []byte(w.status()), 0o644)
}

// listen serves control commands on StateDir/ctl (root only).
func (w *Watcher) listen(ctl chan<- Input) (net.Listener, error) {
	p := w.file(fileControl)
	_ = os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, fmt.Errorf("tamper: control socket: %w", err)
	}
	_ = os.Chmod(p, 0o600)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(20 * time.Second))
				line, err := bufio.NewReader(io.LimitReader(c, 256)).ReadString('\n')
				if err != nil && line == "" {
					return
				}
				reply := make(chan string, 1)
				select {
				case ctl <- Input{Cmd: strings.TrimSpace(line), Reply: reply}:
				case <-time.After(15 * time.Second):
					io.WriteString(c, "error: the watcher is busy\n")
					return
				}
				io.WriteString(c, <-reply)
			}()
		}
	}()
	return ln, nil
}

// Control sends cmd to a running watcher's socket and returns its reply.
func Control(socket, cmd string) (string, error) {
	c, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(c, cmd+"\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(c)
	return string(b), err
}

// writeFileAtomic writes data to a temporary file and renames it over name.
func writeFileAtomic(name, data string) error {
	tmp := name + ".new"
	if err := os.WriteFile(tmp, []byte(data), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

// printable keeps text from a control command or an error readable and
// short for logs and messages (no control characters).
func printable(s string) string {
	s = truncate(strings.TrimSpace(s), 200)
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func result(err error) string {
	if err == nil {
		return "ok"
	}
	return "FAILED(" + strings.ReplaceAll(err.Error(), " ", "_") + ")"
}

func okOr(err error) string {
	if err == nil {
		return ""
	}
	return "(" + strings.ReplaceAll(err.Error(), " ", "_") + ")"
}

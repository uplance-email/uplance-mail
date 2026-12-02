package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"uplancemail/internal/tamper"
)

// tamperWatch runs the device tamper watcher of the RAM-only host
// (internal/tamper, deploy/ramos/overlay/etc/init.d/uplance-tamper). It runs
// as root under OpenRC; it needs no app configuration.
func (c *cli) tamperWatch(args []string) error {
	fs := flag.NewFlagSet("tamper watch", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	mode := fs.String("mode", c.getenv("TAMPER_MODE"), "lock, alert or poweroff (default lock; env TAMPER_MODE)")
	grace := fs.Duration("grace", 30*time.Second, "wait this long after start before taking the baseline")
	rescan := fs.Duration("rescan", 10*time.Second, "sysfs rescan interval (0 = off)")
	dry := fs.Bool("dry-run", c.getenv("TAMPER_DRYRUN") == "1", "print the actions instead of running them (env TAMPER_DRYRUN=1)")
	sysfs := fs.String("sysfs", "/sys", "sysfs mount point")
	stateDir := fs.String("state-dir", "/run/uplance-tamper", "state directory (RAM)")
	envFile := fs.String("env-file", "/run/uplancemail/env", "env file with the Telegram settings")
	tgFile := fs.String("telegram-file", "/etc/conf.d/uplance-tamper", "root-only file with an own bot: TAMPER_TELEGRAM_TOKEN, TAMPER_TELEGRAM_CHAT (optional)")
	dryFail := fs.String("dry-run-fail", "", "with -dry-run: report a failure of this `COMMAND` (tests: cryptsetup)")
	mapper := fs.String("mapper", "uplance-data", "device-mapper name of the encrypted volume")
	data := fs.String("data", "/data", "mount point of the encrypted volume")
	service := fs.String("service", "uplancemail", "OpenRC service to stop")
	user := fs.String("user", "uplancemail", "user whose processes are killed")
	events := fs.String("events", "", "read simulated uevents from `FILE` ('-' = stdin) instead of the kernel (tests)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	m, err := tamper.ParseMode(*mode)
	if err != nil {
		return err
	}
	cfg := tamper.Config{
		Mode: m, Grace: *grace, Rescan: *rescan, Sysfs: *sysfs, StateDir: *stateDir,
		EnvFile: *envFile, TelegramFile: *tgFile, Mapper: *mapper, DataDir: *data, Service: *service, ServiceUser: *user,
		DryRun: *dry,
	}
	var act tamper.Actions
	if *dry {
		d := tamper.NewDryRun(c.out)
		if *dryFail != "" {
			d.Fail(*dryFail)
		}
		act = d
	} else {
		if os.Geteuid() != 0 {
			return errors.New("tamper watch must run as root (or with -dry-run)")
		}
		act = tamper.NewSystem(c.errOut)
	}

	var src <-chan tamper.Input
	if *events != "" {
		var r io.Reader = c.stdin
		if *events != "-" {
			f, err := os.Open(*events)
			if err != nil {
				return err
			}
			defer f.Close()
			r = f
		}
		cfg.Rescan = 0
		src = tamper.OpenFile(r)
	} else {
		ch, stop, err := tamper.OpenKernel()
		if err != nil {
			return err
		}
		defer stop()
		cfg.Control = true
		src = ch
	}
	return tamper.New(cfg, act, c.out).Run(c.ctx, src)
}

// errForeign: tamper check found devices that are not in the baseline (exit 3).
var errForeign = errors.New("devices not in the baseline")

// tamperCheck compares the devices present now with the watcher's baseline
// (uplance-unlock runs it before resuming a suspended volume). Prints one
// line per watched device the baseline does not account for: "<subsystem>
// <name> TAB <devpath> TAB <why>". Exit 0 = none, 3 = some, 1 = cannot check.
func (c *cli) tamperCheck(args []string) error {
	fs := flag.NewFlagSet("tamper check", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	sysfs := fs.String("sysfs", "/sys", "sysfs mount point")
	stateDir := fs.String("state-dir", "/run/uplance-tamper", "state directory of the watcher (baseline)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	b, err := os.ReadFile(filepath.Join(*stateDir, "baseline"))
	if err != nil {
		return fmt.Errorf("no baseline to compare with: %v", err)
	}
	devs, err := tamper.Scan(*sysfs)
	if err != nil {
		return err
	}
	found := tamper.Foreign(devs, tamper.ParseBaseline(string(b)))
	for _, f := range found {
		fmt.Fprintf(c.out, "%s\t%s\t%s\n", f.Name, f.DevPath, f.Why)
	}
	if len(found) > 0 {
		return errForeign
	}
	return nil
}

// tamperSnapshot writes the devices present now, with their identities (USB
// vid:pid:serial, PCI ids, the medium; the baseline's format), to -out:
// devices.start, the list the watcher compares its baseline with when it
// arms (grace window). With -merge an existing paths-only list (written at
// boot without the binary) gets the identities of its devices; devices it
// does not list stay out, and a list that has identities already is left
// alone.
func (c *cli) tamperSnapshot(args []string) error {
	fs := flag.NewFlagSet("tamper snapshot", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	sysfs := fs.String("sysfs", "/sys", "sysfs mount point")
	out := fs.String("out", "", "write the list to `FILE` (atomically, mode 0600)")
	merge := fs.Bool("merge", false, "add identities to the paths-only list in -out instead of replacing it")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if *out == "" || fs.NArg() != 0 {
		fmt.Fprintln(c.errOut, "usage: uplancemail tamper snapshot [-sysfs DIR] [-merge] -out FILE")
		return errUsage
	}
	var old []byte
	if *merge {
		b, err := os.ReadFile(*out)
		if err != nil {
			return err
		}
		if !tamper.PathsOnly(string(b)) {
			return nil
		}
		old = b
	}
	devs, err := tamper.Scan(*sysfs)
	if err != nil {
		return err
	}
	data := tamper.BaselineOf(devs).Lines()
	if *merge {
		data = tamper.UpgradeSnapshot(string(old), devs)
	}
	tmp := *out + ".new"
	if err := os.WriteFile(tmp, []byte(data), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, *out)
}

// tamperCtl sends a command to the running watcher (uplance-tamper).
func (c *cli) tamperCtl(args []string) error {
	fs := flag.NewFlagSet("tamper ctl", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	socket := fs.String("socket", filepath.Join("/run/uplance-tamper", "ctl"), "control socket")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(c.errOut, "usage: uplancemail tamper ctl status|on|off|test|'keep DEVICES'|'refused DEVICES'|'refused-failed DEVICES'")
		return errUsage
	}
	reply, err := tamper.Control(*socket, fs.Arg(0))
	if err != nil {
		return fmt.Errorf("the tamper watcher does not answer (%v); is uplance-tamper running and armed?", err)
	}
	fmt.Fprint(c.out, reply)
	if strings.HasPrefix(reply, "error:") {
		return errors.New("command failed")
	}
	return nil
}

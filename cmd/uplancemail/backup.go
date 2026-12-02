package main

// Backup commands (internal/backup, docs/BACKUP.md).

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"filippo.io/age"

	"uplancemail/internal/app"
	"uplancemail/internal/backup"
)

// backupRun makes one backup now and records it like a scheduled one.
func (c *cli) backupRun(args []string) error {
	if err := c.open("backup run", args, 0, "", nil); err != nil {
		return err
	}
	c.cfg.LogLevel = "info"
	svc := backup.New(c.cfg, c.st, nil, app.NewLogger(c.cfg, c.errOut))
	if !svc.Config().Ready() {
		return notConfigured(svc.Config())
	}
	r, err := svc.RunNow(c.ctx, backup.TriggerCLI, "cli")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Uploaded %s (%s, %d files, %d blobs", r.Key, bytesHuman(r.Bytes), r.Objects, r.Blobs)
	if r.Pruned > 0 {
		fmt.Fprintf(c.out, ", %d old archives pruned", r.Pruned)
	}
	fmt.Fprintln(c.out, ").")
	// Keep this hash outside the bucket: restore -sha256 proves origin with it.
	fmt.Fprintln(c.out, "Archive sha256:", r.ArchiveSHA256)
	if r.Warning != "" {
		fmt.Fprintln(c.out, "Warning:", r.Warning)
	}
	return nil
}

// backupList lists the archives in the bucket.
func (c *cli) backupList(args []string) error {
	if err := c.parse("backup list", args, nil); err != nil {
		return err
	}
	cfg := backup.LoadConfig(c.cfg.Getenv)
	b, err := backup.Open(cfg, false)
	if err != nil {
		if err == backup.ErrNotConfigured {
			return notConfigured(cfg)
		}
		return err
	}
	items, err := backup.ListRemote(c.ctx, b, cfg.Prefix)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tCREATED (UTC)\tSIZE\tCOMPLETE")
	for _, it := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.Key, it.CreatedAt.Format("2006-01-02 15:04:05"), bytesHuman(it.Size), yesNo(it.HasManifest))
	}
	tw.Flush()
	if len(items) == 0 {
		fmt.Fprintf(c.out, "No archives under %q.\n", cfg.Prefix)
	}
	return nil
}

// backupRestore downloads (or reads), decrypts, extracts and verifies one archive.
func (c *cli) backupRestore(args []string) error {
	var from, to, pass, identity, wantSum string
	var opt backup.RestoreOptions
	err := c.parse("backup restore", args, func(fs *flag.FlagSet) {
		fs.StringVar(&from, "from", "", "archive: an object key in the bucket (or its file name), or a local .tar.gz.age file")
		fs.StringVar(&to, "to", "", "empty (or new) directory to restore into, e.g. a fresh data volume")
		fs.StringVar(&pass, "passphrase", "", `"-" reads the decryption passphrase from stdin (default UPLANCEMAIL_BACKUP_PASSPHRASE)`)
		fs.StringVar(&identity, "identity", "", `age identity file (age-keygen output) holding the private key ("-" reads it from stdin)`)
		fs.StringVar(&wantSum, "sha256", "", "expected sha256 of the archive (backup.succeeded event, \"backup run\" output, server log); refuses any other archive")
		fs.Int64Var(&opt.MaxBytes, "max-bytes", 0, "refuse an archive that extracts to more bytes (default: the free space of -to)")
		fs.IntVar(&opt.MaxFiles, "max-files", backup.DefaultMaxFiles, "refuse an archive with more entries")
	})
	if err != nil {
		return err
	}
	if from == "" || to == "" || len(c.args) > 0 {
		fmt.Fprintln(c.errOut, "usage: uplancemail backup restore -from <key | file> -to <empty dir> [-identity FILE|- | -passphrase -] [-sha256 HEX]")
		return errUsage
	}
	if pass != "" && pass != "-" {
		// A value on the command line is visible to every user (ps, /proc).
		fmt.Fprintln(c.errOut, "uplancemail backup restore: -passphrase only takes \"-\" (read it from stdin) or set "+backup.EnvPassphrase)
		return errUsage
	}
	if wantSum != "" {
		if b, err := hex.DecodeString(wantSum); err != nil || len(b) != sha256.Size {
			fmt.Fprintln(c.errOut, "uplancemail backup restore: -sha256 must be 64 hex digits")
			return errUsage
		}
		opt.SHA256 = wantSum
	}
	if identity == "-" && pass == "-" {
		fmt.Fprintln(c.errOut, "uplancemail backup restore: -identity - and -passphrase - cannot both read stdin")
		return errUsage
	}
	if pass == "-" {
		line, err := bufio.NewReader(c.stdin).ReadString('\n')
		if err != nil && line == "" {
			return fmt.Errorf("read passphrase: %w", err)
		}
		pass = strings.TrimRight(line, "\r\n")
	} else if pass == "" && identity == "" {
		pass = c.cfg.Getenv(backup.EnvPassphrase)
	}
	var ids []age.Identity
	if identity == "-" {
		// The key is piped in (e.g. over SSH from the admin's machine) and
		// only ever held in memory: it never touches the server's disk.
		if ids, err = readIdentities(c.stdin); err != nil {
			return err
		}
		identity = ""
	}
	if identity != "" || pass != "" || len(ids) == 0 {
		more, err := backup.Identities(identity, pass)
		if err != nil {
			return err
		}
		ids = append(ids, more...)
	}

	var src io.Reader
	if f, err := os.Open(from); err == nil {
		defer f.Close()
		src = f
		fmt.Fprintf(c.errOut, "Restoring %s into %s\n", from, to)
	} else {
		cfg := backup.LoadConfig(c.cfg.Getenv)
		b, err := backup.Open(cfg, false)
		if err != nil {
			if err == backup.ErrNotConfigured {
				return fmt.Errorf("%s is not a local file and the bucket is not configured", from)
			}
			return err
		}
		key := from
		if !strings.HasPrefix(key, cfg.Prefix) {
			key = cfg.Prefix + key
		}
		rc, err := b.Get(c.ctx, key)
		if err != nil {
			return err
		}
		defer rc.Close()
		if m, err := backup.FetchManifest(c.ctx, b, key); err == nil {
			opt.ManifestSHA256 = m.ArchiveSHA256 // catches a corrupt download only
		} else {
			fmt.Fprintln(c.errOut, "Warning: no manifest next to the archive:", err)
		}
		src = rc
		fmt.Fprintf(c.errOut, "Restoring %s from the bucket into %s\n", key, to)
	}

	start := time.Now()
	rep, err := backup.RestoreWith(c.ctx, src, ids, to, opt)
	if err != nil {
		if _, serr := os.Stat(filepath.Join(to, backup.IncompleteMarker)); serr == nil {
			return fmt.Errorf("%w (%s is incomplete; remove it)", err, to)
		}
		return err
	}
	// Everything from the archive is quoted: it may carry terminal escapes.
	m := rep.Manifest
	if m != nil {
		fmt.Fprintf(c.out, "Archive:    %q, made %s by %q (version %q)\n", m.ArchiveKey, m.CreatedAt.Format(time.RFC3339), m.Host, m.Version)
	}
	fmt.Fprintf(c.out, "sha256:     %s\n", rep.ArchiveSHA256)
	fmt.Fprintf(c.out, "Extracted:  %d files, %d blobs, %s in %s\n", rep.Files, rep.Blobs, bytesHuman(rep.Bytes), time.Since(start).Round(time.Second))
	fmt.Fprintf(c.out, "Database:   integrity_check %q, sha256 %s\n", orDash(rep.Integrity), short12(rep.DBSHA256))
	for _, w := range rep.Warnings {
		fmt.Fprintln(c.out, "Warning:   ", w)
	}
	for _, p := range rep.Problems {
		fmt.Fprintln(c.out, "PROBLEM:   ", p)
	}
	if !rep.OK() {
		return fmt.Errorf("restore verification failed (%d problems); do not use %s", len(rep.Problems), to)
	}
	if opt.SHA256 == "" && pubKeyMode(ids) {
		// The recipient key is public: anyone who can write to the bucket can
		// make an archive that decrypts and verifies (e.g. with their own admin).
		fmt.Fprintf(c.out, "Warning:    origin NOT checked (anyone with bucket write access can plant an archive).\n"+
			"            Compare the sha256 above with the one the server recorded (backup.succeeded event,\n"+
			"            \"backup: uploaded\" log line, \"backup run\" output), or pass -sha256.\n")
		fmt.Fprintf(c.out, "Verified (contents only). %s can be used as the data directory once the sha256 is confirmed.\n", to)
		return nil
	}
	fmt.Fprintf(c.out, "Verified. %s is ready to be used as the data directory.\n", to)
	return nil
}

// pubKeyMode reports whether ids include a private key (not only a
// passphrase): only the passphrase authenticates who made the archive.
func pubKeyMode(ids []age.Identity) bool {
	for _, id := range ids {
		if _, ok := id.(*age.ScryptIdentity); !ok {
			return true
		}
	}
	return false
}

// maxIdentityBytes bounds an identity read from stdin (a key file is ~200 bytes).
const maxIdentityBytes = 64 << 10

// readIdentities parses age identities (age-keygen output, comments
// allowed) from r, keeping them in memory only.
func readIdentities(r io.Reader) ([]age.Identity, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxIdentityBytes+1))
	defer clear(b)
	if err != nil {
		return nil, fmt.Errorf("read identity from stdin: %w", err)
	}
	if len(b) > maxIdentityBytes {
		return nil, errors.New("identity on stdin is too large")
	}
	// A key piped from Windows (cmd, PowerShell) may come with CRLF line
	// ends and a UTF-8 byte order mark; drop both in place (b is cleared).
	key := bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	n := 0
	for _, c := range key {
		if c != '\r' {
			key[n] = c
			n++
		}
	}
	key = key[:n]
	if len(bytes.TrimSpace(key)) == 0 {
		return nil, errors.New("no identity on stdin (pipe the age key file in, e.g. ssh server uplancemail backup restore ... -identity - < backup.key)")
	}
	ids, err := age.ParseIdentities(bytes.NewReader(key))
	if err != nil {
		return nil, fmt.Errorf("identity from stdin: %w", err)
	}
	return ids, nil
}

func notConfigured(cfg backup.Config) error {
	msg := "backups are not configured"
	if len(cfg.Missing) > 0 {
		msg += "; set " + strings.Join(cfg.Missing, ", ")
	}
	if len(cfg.Problems) > 0 {
		msg += "; " + strings.Join(cfg.Problems, "; ")
	}
	return fmt.Errorf("%s (see docs/BACKUP.md)", msg)
}

func bytesHuman(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func short12(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return orDash(s)
}

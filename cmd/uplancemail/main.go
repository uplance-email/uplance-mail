// Command uplancemail is the Uplance Mail server and its admin CLI.
//
//	uplancemail serve                              run the server
//	uplancemail domain add <name> [-signup-open]   add a platform domain
//	uplancemail domain list
//	uplancemail user add <email> [-password ..] [-admin]  prints a setup link without -password
//	uplancemail user list
//	uplancemail user passwd <email> [-password ..]
//	uplancemail user 2fa-reset <email>             turn a user's two-factor authentication off
//	uplancemail user delete <email> -yes           delete an account (refuses the owner and the last admin)
//	uplancemail alias add <address> <target>...    alias, forward or catch-all (*@domain)
//	uplancemail alias list [<domain>]              list aliases and catch-alls
//	uplancemail alias set <address> <target>...    replace the targets of an existing alias
//	uplancemail alias rm <address>                 delete an alias or catch-all
//	uplancemail import poste -source <dir>         migrate a Poste.io data volume (internal/importer)
//	uplancemail import poste-inspect -source <dir> show what the importer sees, read-only
//	uplancemail backup run|list|restore            encrypted off-site backups (internal/backup)
//	uplancemail tamper watch|ctl|check|snapshot|probe device tamper watcher of the RAM-only host (internal/tamper)
//	uplancemail billing setup-catalog              Stripe products and prices of the paid plans (internal/billing)
//	uplancemail booking page add <email> -slug S -title T [...]  a booking page for an account (internal/booking)
//	uplancemail booking page list [<email>]        booking pages of one or all accounts
//	uplancemail filter add <email> -name N -to a,b [...]  a mail filter for a user (internal/store)
//	uplancemail filter list <email>                a user's filters, read-only
//	uplancemail filter rm <email> <id>             delete one of a user's filters
//	uplancemail version
//
// Every command takes the configuration flags of internal/config (-env,
// -data-dir, ...; also as UPLANCEMAIL_* environment variables). Flags may be
// given before or after positional arguments.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/admin"
	"uplancemail/internal/app"

	"uplancemail/internal/auth"
	"uplancemail/internal/config"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/domains"
	_ "uplancemail/internal/features" // link all feature modules
	"uplancemail/internal/importer"
	"uplancemail/internal/keyring"
	"uplancemail/internal/paired"
	"uplancemail/internal/store"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv)
	stop()
	os.Exit(code)
}

const usage = `Usage: uplancemail <command> [flags]

Commands:
  serve                               run the mail server (needs UPLANCEMAIL_ENV=prod, or dev locally)
  domain add <name> [-signup-open]    add a platform domain (verified, DKIM key generated)
  domain list                         list domains
  domain pair-backfill [-dry-run]     give every account the partner address of its address on a
                                      paired domain (UPLANCEMAIL_DOMAINS_PAIRED; idempotent, audited)
  user add <email> [-password P] [-password-hash H] [-name N] [-admin] [-quota BYTES]
                                      without -password: prints a setup link (7 days, single use);
                                      -password: first password, changed at the first sign-in;
                                      -password-hash: legacy import, stays on sign-in v1
  user list                           list users
  user v1                             list the accounts still on sign-in v1 (they switch at their next
                                      web sign-in; exempt system accounts left out), read-only
  user role <email> <role>            set a team role: owner, admin, moderator, support or none
                                      (owner hands ownership over; the previous owner becomes admin)
  user passwd <email> [-password P]   set a user's password
  user 2fa-reset <email>              turn a user's 2FA off (authenticator app, passkeys, recovery
                                      codes) and end their sessions, like the admin page does
  user delete <email> -yes            delete an account like the admin page does (mail, sessions, keys,
                                      addresses); without -yes only lists what would go; refuses the
                                      owner and the last administrator; audited
  setting list|get <key>|set <key> <value>
                                      instance settings root may change (Discord role ids, the staff
                                      two-factor rule, ...); each checked like its admin page, audited
  document add -title T -file F.md [-required] [-slug S]
                                      add a document team members sign (with -slug: its next
                                      version); saved under the owner, audited
  document list                       list the documents and their versions
  alias add <address> <target>...     alias / forward; <address> may be *@domain (catch-all)
  alias list [<domain>]               list aliases and catch-alls (mailbox, forwards, enabled), read-only
  alias set <address> <target>...     replace the targets of an existing alias (keeps its id), audited
  alias rm <address>                  delete an alias or catch-all (never a mailbox), audited
  import poste -source DIR [-domains a,b] [-users x@a,..] [-dry-run] [-messages=false]
                                      import a Poste.io /data volume (idempotent, resumable)
  import poste-inspect -source DIR    print the Poste.io schema and mail layout (read-only)
  backup run                          make an encrypted backup to the S3 bucket now
  backup list                         list the archives in the bucket
  backup restore -from KEY|FILE -to DIR [-identity FILE | -passphrase P|-]
                                      download, decrypt, extract and verify a backup
  tamper watch [-mode lock|alert|poweroff] [-dry-run] [-events FILE]
                                      device tamper watcher of the RAM-only host (root, OpenRC)
  tamper ctl status|on|off|test       talk to the running tamper watcher
  tamper check                        list devices not in the watcher's baseline (exit 3 if any)
  tamper snapshot -out FILE [-merge]  record the devices present now with their identities
  billing setup-catalog [-replace-prices]
                                      create the Stripe products and prices of the paid plans
                                      (idempotent) and print UPLANCEMAIL_BILLING_PLANS; the key comes
                                      from UPLANCEMAIL_STRIPE_SETUP_KEY (else ..._STRIPE_API_KEY)
  booking page add <owner-email> -slug S -title T [-description D] [-minutes 30]
             [-hours "mon-fri 10:00-12:00,14:00-17:00"] [-tz Europe/Berlin] [-buffer 10]
             [-notice-hours 24] [-horizon-days 30] [-daily 4] [-location L]
                                      create a booking page for an account with the owner's checks
                                      (slug, plan limit, spam scan, page changes); free/busy off; audited
  booking page list [<owner-email>]   list the booking pages of one account or of all, read-only
  filter add <user-email> -name N (-to a@x,b@y | -from ... | -subject ...) [-all] [-move Folder] [-flag] [-mark-read] [-stop]
                                      create a mail filter for a user (one "contains" condition per
                                      listed value, any may match unless -all; at least one action)
  filter list <user-email>            list a user's filters, read-only
  filter rm <user-email> <id>         delete one of a user's filters
  version                             print the version

Run "uplancemail <command> -h" for the flags of a command.
`

// cli is the state of one admin command invocation.
type cli struct {
	ctx    context.Context // cancelled by SIGINT / SIGTERM: serve shuts down gracefully
	stdin  io.Reader
	out    io.Writer
	errOut io.Writer
	getenv func(string) string

	cfg  *config.Config
	args []string // positional arguments
	st   *store.Store
}

func run(ctx context.Context, args []string, stdin io.Reader, out, errOut io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		fmt.Fprint(errOut, usage)
		return 2
	}
	c := &cli{ctx: ctx, stdin: stdin, out: out, errOut: errOut, getenv: getenv}
	cmd, rest := args[0], args[1:]
	sub := ""
	switch cmd {
	case "domain", "user", "alias", "import", "backup", "tamper", "setting", "billing", "document", "booking", "filter":
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			fmt.Fprintf(errOut, "uplancemail %s: missing subcommand\n\n%s", cmd, usage)
			return 2
		}
		sub, rest = rest[0], rest[1:]
		// booking has one more level: booking page add|list.
		if cmd == "booking" && sub == "page" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			sub, rest = "page "+rest[0], rest[1:]
		}
	}
	var err error
	switch cmd + " " + sub {
	case "serve ":
		err = c.serve(rest)
	case "domain add":
		err = c.domainAdd(rest)
	case "domain list":
		err = c.domainList(rest)
	case "domain pair-backfill":
		err = c.domainPairBackfill(rest)
	case "user add":
		err = c.userAdd(rest)
	case "user list":
		err = c.userList(rest)
	case "user v1":
		err = c.userV1(rest)
	case "user passwd":
		err = c.userPasswd(rest)
	case "user role":
		err = c.userRole(rest)
	case "setting list":
		err = c.settingList(rest)
	case "setting get":
		err = c.settingGet(rest)
	case "setting set":
		err = c.settingSet(rest)
	case "user 2fa-reset":
		err = c.userTwoFAReset(rest)
	case "user delete":
		err = c.userDelete(rest)
	case "document add":
		err = c.documentAdd(rest)
	case "document list":
		err = c.documentList(rest)
	case "alias add":
		err = c.aliasAdd(rest)
	case "alias list":
		err = c.aliasList(rest)
	case "alias set":
		err = c.aliasSet(rest)
	case "alias rm":
		err = c.aliasRm(rest)
	case "import poste":
		err = c.importPoste(rest)
	case "import poste-inspect":
		err = c.importPosteInspect(rest)
	case "backup run":
		err = c.backupRun(rest)
	case "backup list":
		err = c.backupList(rest)
	case "backup restore":
		err = c.backupRestore(rest)
	case "tamper watch":
		err = c.tamperWatch(rest)
	case "tamper ctl":
		err = c.tamperCtl(rest)
	case "tamper check":
		err = c.tamperCheck(rest)
	case "tamper snapshot":
		err = c.tamperSnapshot(rest)
	case "tamper probe":
		fmt.Fprintln(out, "tamper ok")
	case "billing setup-catalog":
		err = c.billingSetupCatalog(rest)
	case "booking page add":
		err = c.bookingPageAdd(rest)
	case "booking page list":
		err = c.bookingPageList(rest)
	case "filter add":
		err = c.filterAdd(rest)
	case "filter list":
		err = c.filterList(rest)
	case "filter rm":
		err = c.filterRm(rest)
	case "version ":
		fmt.Fprintln(out, "uplancemail", version())
	case "help ", "-h ", "--help ":
		fmt.Fprint(out, usage)
	default:
		fmt.Fprintf(errOut, "uplancemail: unknown command %q\n\n%s", strings.TrimSpace(cmd+" "+sub), usage)
		return 2
	}
	if c.st != nil {
		c.st.Close()
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	case errors.Is(err, errForeign):
		return 3
	}
	fmt.Fprintln(errOut, "uplancemail:", err)
	return 1
}

var errUsage = errors.New("usage error")

// version is the release tag set at link time (app.Version), else the VCS
// revision or "dev".
func version() string { return app.Version() }

// parse loads the configuration for a command. define may add the
// command's own flags. Flags and positional arguments can be interleaved.
func (c *cli) parse(name string, args []string, define func(fs *flag.FlagSet)) error {
	fs := flag.NewFlagSet("uplancemail "+name, flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	cfg, err := config.Bind(fs, args, c.getenv)
	if err != nil {
		return err
	}
	if define != nil {
		define(fs)
	}
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return err
			}
			return errUsage
		}
		if args = fs.Args(); len(args) == 0 {
			break
		}
		c.args = append(c.args, args[0])
		args = args[1:]
	}
	if err := cfg.Finish(); err != nil {
		return err
	}
	c.cfg = cfg
	return nil
}

// open is parse + opening the store, for the admin commands.
func (c *cli) open(name string, args []string, nargs int, argUsage string, define func(fs *flag.FlagSet)) error {
	if err := c.parse(name, args, define); err != nil {
		return err
	}
	if (nargs >= 0 && len(c.args) != nargs) || (nargs < 0 && len(c.args) < -nargs) {
		fmt.Fprintf(c.errOut, "usage: uplancemail %s %s\n", name, argUsage)
		return errUsage
	}
	return c.openStore()
}

// openStore opens the store once the arguments are parsed.
func (c *cli) openStore() error {
	c.cfg.LogLevel = "warn" // keep command output clean
	st, err := app.OpenStore(context.Background(), c.cfg, app.NewLogger(c.cfg, c.errOut), nil)
	if err != nil {
		return err
	}
	c.st = st
	// Paired domains are enforced by the store on every write (internal/store/paired.go).
	pairs, err := paired.FromConfig(c.cfg)
	if err != nil {
		return err
	}
	paired.Install(st, pairs)
	return nil
}

func (c *cli) audit(action, target string, detail map[string]any) {
	_ = c.st.Audit(context.Background(), store.AuditEntry{Actor: "cli", Action: action, Target: target, Detail: detail})
}

// ---------------------------------------------------------------- serve

func (c *cli) serve(args []string) error {
	if err := c.parse("serve", args, nil); err != nil {
		return err
	}
	if len(c.args) > 0 {
		fmt.Fprintf(c.errOut, "uplancemail serve: unexpected argument %q\n", c.args[0])
		return errUsage
	}
	if err := c.cfg.RequireExplicitEnv(); err != nil {
		return err
	}
	log := app.NewLogger(c.cfg, c.errOut)
	ctx := c.ctx
	a, err := app.New(ctx, c.cfg, log)
	if err != nil {
		return err
	}
	var mods []string
	for _, m := range app.Modules() {
		mods = append(mods, m.Name)
	}
	log.Info("starting Uplance Mail", "version", version(), "env", c.cfg.Env, "hostname", c.cfg.Hostname,
		"data", c.cfg.DataDir, "tls", c.cfg.TLSMode, "modules", strings.Join(mods, ","))
	err = a.Run(ctx)
	log.Info("stopped")
	return err
}

// ---------------------------------------------------------------- domain

func (c *cli) domainAdd(args []string) error {
	var signupOpen, noDKIM bool
	err := c.open("domain add", args, 1, "<name> [-signup-open] [-no-dkim]", func(fs *flag.FlagSet) {
		fs.BoolVar(&signupOpen, "signup-open", false, "offer the domain on the public signup page")
		fs.BoolVar(&noDKIM, "no-dkim", false, "do not generate a DKIM key")
	})
	if err != nil {
		return err
	}
	ctx := context.Background()
	if signupOpen {
		name, err := store.NormalizeDomain(c.args[0])
		if err != nil {
			return err
		}
		if blocked, err := paired.Load(c.cfg).SignupBlocked(ctx, c.st, name); err != nil {
			return err
		} else if blocked {
			return fmt.Errorf("%s is paired and its backfill has not run: add it without -signup-open, run \"uplancemail domain pair-backfill\", then open sign-up", name)
		}
	}
	p := store.CreateDomainParams{Name: c.args[0], Kind: store.DomainPlatform, SignupOpen: signupOpen, Verified: true}
	if !noDKIM {
		if p.DKIMPrivateKey, err = dkimkeys.Generate(); err != nil {
			return err
		}
		p.DKIMSelector = dkimkeys.DefaultSelector
	}
	d, err := c.st.CreateDomain(ctx, p)
	if err != nil {
		return err
	}
	c.audit("domain.create", d.Name, map[string]any{"kind": d.Kind, "signupOpen": d.SignupOpen})
	fmt.Fprintf(c.out, "Added platform domain %s (signup %s).\n", d.Name, onOff(d.SignupOpen))
	if d.DKIMPrivateKey != "" {
		txt, err := dkimkeys.TXTRecord(d.DKIMPrivateKey)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.out, "\nDNS records to publish:\n  %s.  MX 10 %s.\n  %s.  TXT \"v=spf1 mx -all\"\n  %s._domainkey.%s.  TXT \"%s\"\n",
			d.Name, c.cfg.Hostname, d.Name, d.DKIMSelector, d.Name, txt)
	}
	return nil
}

func onOff(b bool) string {
	if b {
		return "open"
	}
	return "closed"
}

func (c *cli) domainList(args []string) error {
	if err := c.open("domain list", args, 0, "", nil); err != nil {
		return err
	}
	ds, err := c.st.ListDomains(context.Background(), 0)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "DOMAIN\tKIND\tVERIFIED\tSIGNUP\tDKIM")
	for _, d := range ds {
		dkim := "-"
		if d.DKIMPrivateKey != "" {
			dkim = d.DKIMSelector
		}
		fmt.Fprintf(w, "%s\t%s\t%v\t%s\t%s\n", d.Name, d.Kind, d.Verified(), onOff(d.SignupOpen), dkim)
	}
	return w.Flush()
}

// domainPairBackfill gives every account with local@a the address local@b of
// the paired domain b (internal/paired). Run it with -dry-run first.
func (c *cli) domainPairBackfill(args []string) error {
	var dryRun bool
	err := c.open("domain pair-backfill", args, 0, "[-dry-run]", func(fs *flag.FlagSet) {
		fs.BoolVar(&dryRun, "dry-run", false, "only count and list, change nothing")
	})
	if err != nil {
		return err
	}
	pairs, err := paired.FromConfig(c.cfg)
	if err != nil {
		return err
	}
	if pairs.Len() == 0 {
		return fmt.Errorf("no paired domains: set %s, e.g. uplance.cloud:uplance.email", paired.Env)
	}
	// Audited like the admin panel's run: a start entry, then the result
	// (or the partial result of a failed run).
	rep, err := admin.RunBackfill(context.WithoutCancel(c.ctx), c.st, pairs, dryRun, func(action string, detail map[string]any) {
		c.audit(action, "", detail)
	})
	if err != nil {
		return err
	}
	verb := "Added"
	if dryRun {
		verb = "Would add (dry run)"
	}
	for _, p := range rep.Pairs {
		fmt.Fprintf(c.out, "Pair %s : %s\n", p[0], p[1])
	}
	for _, d := range rep.Missing {
		fmt.Fprintf(c.out, "Not here or not verified, nothing added on it: %s\n", d)
	}
	fmt.Fprintf(c.out, "Addresses checked: %d\nAlready paired: %d\n%s: %d\nRole names copied: %d %v\nSkipped: %d\n",
		rep.Checked, rep.Already, verb, len(rep.Added), len(rep.Roles), rep.Roles, len(rep.Skipped))
	if len(rep.Skipped) == 0 {
		return nil
	}
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SKIPPED\tFOR\tREASON")
	for _, sk := range rep.Skipped {
		fmt.Fprintf(w, "%s\t%s\t%s\n", sk.Address, sk.For, sk.Reason)
	}
	return w.Flush()
}

// ---------------------------------------------------------------- user

// passwordFlags are the ways to supply a password on the command line.
type passwordFlags struct {
	password string
	stdin    bool
}

func (p *passwordFlags) define(fs *flag.FlagSet) {
	fs.StringVar(&p.password, "password", "", "password (default: generate one and print it)")
	fs.BoolVar(&p.stdin, "password-stdin", false, "read the password from standard input")
}

// resolve returns the password to set and whether it was generated.
func (p *passwordFlags) resolve(stdin io.Reader) (pw string, generated bool, err error) {
	switch {
	case p.stdin:
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", false, fmt.Errorf("reading password: %w", err)
		}
		pw = strings.TrimRight(line, "\r\n")
	case p.password != "":
		pw = p.password
	default:
		const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
		buf := make([]byte, 20)
		if _, err := rand.Read(buf); err != nil {
			return "", false, err
		}
		for i, b := range buf {
			buf[i] = alphabet[int(b)%len(alphabet)]
		}
		pw, generated = string(buf), true
	}
	return pw, generated, auth.ValidatePassword(pw)
}

// userAdd makes an account. Never on sign-in v1 unless -password-hash
// imports one (docs/E2EE.md, "Account creation"): by default it prints a
// setup link for the person the account is for, who chooses the password
// in the browser; with -password (or -password-stdin) that is the first
// password, which they must change at the first sign-in.
func (c *cli) userAdd(args []string) error {
	var pf passwordFlags
	var hash, name string
	var admin bool
	var quota int64
	err := c.open("user add", args, 1, "<email> [-password P | -password-stdin | -password-hash H] [-admin] [-name N]", func(fs *flag.FlagSet) {
		fs.StringVar(&pf.password, "password", "", "first password, to be changed at the first sign-in (default: print a setup link)")
		fs.BoolVar(&pf.stdin, "password-stdin", false, "read the first password from standard input")
		fs.StringVar(&hash, "password-hash", "", "legacy: existing hash to import ($argon2id$, $6$ or bcrypt); the account stays on sign-in v1")
		fs.StringVar(&name, "name", "", "display name")
		fs.BoolVar(&admin, "admin", false, "grant administrator rights")
		fs.Int64Var(&quota, "quota", 0, "mailbox quota in bytes (0 = the tier's default, -1 = unlimited)")
	})
	if err != nil {
		return err
	}
	ctx := context.Background()
	byPassword := pf.password != "" || pf.stdin
	if hash != "" {
		if byPassword {
			return errors.New("-password-hash and -password exclude each other")
		}
		if !auth.KnownHashFormat(hash) {
			return errors.New("unsupported -password-hash format")
		}
		// An imported hash (a move from another server, whose mail apps
		// keep their password): the one sign-in v1 account this makes.
		u, err := c.st.CreateUser(ctx, store.CreateUserParams{Email: c.args[0], DisplayName: name,
			PasswordHash: hash, AllowV1: true, IsAdmin: admin, QuotaBytes: quota})
		if err != nil {
			return err
		}
		c.audit("user.create", u.Email, map[string]any{"admin": u.IsAdmin, "setup": "hash"})
		c.created(u)
		fmt.Fprintln(c.errOut, "Warning: legacy sign-in v1 account (imported hash). It moves to sign-in v2 at its first web sign-in;")
		fmt.Fprintln(c.errOut, "until then the server checks its password itself (docs/E2EE.md).")
		return nil
	}
	var pw string
	if byPassword {
		if pw, _, err = pf.resolve(c.stdin); err != nil {
			return err
		}
		// Checked before the account exists (SetInitialByOther checks again).
		if err := auth.ValidatePassword(pw, c.args[0], name); err != nil {
			return err
		}
	}
	kr := keyring.New(c.st, app.NewLogger(c.cfg, c.errOut))
	kr.SetExempt(keyring.ExemptDMARC(c.st))
	u, err := c.st.CreateUser(ctx, store.CreateUserParams{Email: c.args[0], DisplayName: name,
		PendingSetup: true, AuthKDF: kr.KDF().String(), IsAdmin: admin, QuotaBytes: quota})
	if err != nil {
		return err
	}
	var sl *store.SetupLink
	if byPassword {
		err = kr.SetInitialByOther(ctx, u, pw)
	} else {
		sl, err = c.st.NewSetupToken(ctx, u.ID, 0) // 0: the CLI
	}
	if errors.Is(err, store.ErrSetupDone) {
		return fmt.Errorf("%s already has a password (set through its setup link); nothing changed", u.Email)
	}
	if err != nil {
		if derr := c.st.DeleteUser(ctx, u.ID); derr != nil {
			fmt.Fprintf(c.errOut, "Deleting %s failed: %v\n", u.Email, derr)
		}
		return err
	}
	setup := "link"
	if byPassword {
		setup = "password"
	}
	c.audit("user.create", u.Email, map[string]any{"admin": u.IsAdmin, "setup": setup})
	c.created(u)
	if byPassword {
		fmt.Fprintln(c.out, "The password must be changed at the first sign-in.")
		return nil
	}
	fmt.Fprintf(c.out, "Setup link (valid %d days, once; it gives access to the new account, hand it over privately):\n%s\n",
		int(store.SetupTokenTTL.Hours()/24), c.cfg.WebURL(store.SetupPath(sl.Token)))
	return nil
}

func (c *cli) created(u *store.User) {
	fmt.Fprintf(c.out, "Created user %s", u.Email)
	if u.IsAdmin {
		fmt.Fprint(c.out, " (admin)")
	}
	fmt.Fprintln(c.out, ".")
}

func (c *cli) userList(args []string) error {
	if err := c.open("user list", args, 0, "", nil); err != nil {
		return err
	}
	us, err := c.st.ListUsers(context.Background())
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "EMAIL\tSTATUS\tROLE\tUSED\tQUOTA\tLAST LOGIN")
	for _, u := range us {
		quota, last := "unlimited", "never"
		if u.QuotaBytes > 0 {
			quota = fmt.Sprintf("%d MB", u.QuotaBytes>>20)
		}
		if !u.LastLoginAt.IsZero() {
			last = u.LastLoginAt.Format("2006-01-02 15:04")
		}
		role := u.StaffRole
		if role == "" {
			role = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d MB\t%s\t%s\n", u.Email, u.Status, role, u.UsedBytes>>20, quota, last)
	}
	return w.Flush()
}

// userV1 lists the accounts still on sign-in v1 that switch at their next
// web sign-in (store.SignInV1Where; the exempt accounts, which stay on v1,
// are left out). The 409 switch path goes once this is empty (docs/E2EE.md,
// "Retiring v1"). Read-only.
func (c *cli) userV1(args []string) error {
	if err := c.open("user v1", args, 0, "", nil); err != nil {
		return err
	}
	ctx := context.Background()
	us, err := c.st.SignInV1Users(ctx, keyring.ExemptUserIDs(ctx, c.st))
	if err != nil {
		return err
	}
	if len(us) == 0 {
		fmt.Fprintln(c.out, "No account is on sign-in v1 any more.")
		return nil
	}
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tACCOUNT NUMBER\tEMAIL\tSTATUS\tCREATED\tLAST WEB SIGN-IN")
	for _, u := range us {
		last := "never"
		if !u.LastLoginAt.IsZero() {
			last = u.LastLoginAt.Format("2006-01-02 15:04")
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", u.ID, accountnum.Format(u.AccountNumber), u.Email, u.Status,
			u.CreatedAt.Format("2006-01-02"), last)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d account(s); each switches to sign-in v2 at its next web sign-in.\n", len(us))
	return nil
}

// userRole sets a team role (store/staff.go) as root on the server: the
// way to name the first owner, and the way back in when nobody can sign in
// as owner any more. "none" takes the role away.
func (c *cli) userRole(args []string) error {
	if err := c.open("user role", args, 2, "<email> owner|admin|moderator|support|none", nil); err != nil {
		return err
	}
	ctx := context.Background()
	u, err := c.st.UserByEmail(ctx, c.args[0])
	if err != nil {
		return fmt.Errorf("user %s: %w", c.args[0], err)
	}
	role := strings.ToLower(c.args[1])
	if role == "none" {
		role = store.RoleNone
	}
	if !store.ValidStaffRole(role) {
		return fmt.Errorf("unknown role %q: owner, admin, moderator, support or none", c.args[1])
	}
	if role != store.RoleNone && u.Status != store.UserActive {
		return fmt.Errorf("%s is not active", u.Email)
	}
	var prevOwner *store.User
	if role == store.RoleOwner {
		if o, err := c.st.Owner(ctx); err == nil && o.ID != u.ID {
			prevOwner = o
		}
	}
	prev, err := c.st.SetStaffRole(ctx, u.ID, role)
	if err != nil {
		return err
	}
	c.audit("user.role", u.Email, map[string]any{"from": prev, "to": role})
	if prevOwner != nil {
		c.audit("user.role", prevOwner.Email, map[string]any{"from": store.RoleOwner, "to": store.RoleAdmin})
		fmt.Fprintf(c.out, "%s is now admin (was owner).\n", prevOwner.Email)
	}
	shown := role
	if shown == "" {
		shown = "no role"
	}
	fmt.Fprintf(c.out, "%s: %s.\n", u.Email, shown)
	return nil
}

func (c *cli) userPasswd(args []string) error {
	var pf passwordFlags
	if err := c.open("user passwd", args, 1, "<email> [-password P]", pf.define); err != nil {
		return err
	}
	ctx := context.Background()
	u, err := c.st.UserByEmail(ctx, c.args[0])
	if err != nil {
		return fmt.Errorf("user %s: %w", c.args[0], err)
	}
	pw, generated, err := pf.resolve(c.stdin)
	if err != nil {
		return err
	}
	// As for an admin reset on the web (docs/E2EE.md): the account is on
	// sign-in v2 under the new password, with a new key generation whose
	// recovery key nobody sees; the user is asked to make one. Ends all of
	// the user's web sessions as well. The DMARC report mailboxes never get
	// a key and keep a password hash.
	if err := auth.ValidatePassword(pw); err != nil {
		return err
	}
	kr := keyring.New(c.st, app.NewLogger(c.cfg, c.errOut))
	kr.SetExempt(keyring.ExemptDMARC(c.st))
	if err := kr.ResetByOther(ctx, u, pw, ""); err != nil {
		return fmt.Errorf("new password: %w", err)
	}
	c.audit("user.password", u.Email, nil)
	fmt.Fprintf(c.out, "Password of %s changed; web sessions ended.\n", u.Email)
	if generated {
		fmt.Fprintf(c.out, "Password: %s\n", pw)
	}
	return nil
}

// userTwoFAReset is the admin route POST /api/admin/users/{id}/2fa/reset
// (internal/accounts) from the command line, e.g. for an administrator who
// lost their second factor: the authenticator app, passkeys and recovery
// codes go, and the user's web sessions and cached protocol logins end.
// Audited like the route (action admin.user.2fa_reset), with actor "cli".
func (c *cli) userTwoFAReset(args []string) error {
	if err := c.open("user 2fa-reset", args, 1, "<email>", nil); err != nil {
		return err
	}
	ctx := context.Background()
	u, err := c.st.UserByEmail(ctx, c.args[0])
	if err != nil {
		return fmt.Errorf("user %s: %w", c.args[0], err)
	}
	// No acting user: the zero admin (ID 0) makes the audit entry say "cli".
	had, err := auth.New(c.st, auth.Options{}).AdminResetMFA(ctx, &store.User{}, u.ID)
	if err != nil {
		return err
	}
	if had {
		fmt.Fprintf(c.out, "Two-factor authentication of %s is off; sessions ended. They sign in with their password and can set it up again.\n", u.Email)
	} else {
		fmt.Fprintf(c.out, "%s had no two-factor authentication; sessions ended anyway.\n", u.Email)
	}
	return nil
}

// userDelete is the admin route DELETE /api/admin/users/{id} from the command
// line: the same store.DeleteUser (the account, its addresses, mail, sessions
// and keys go; it refuses while the user owns domains with other people's
// mailboxes), audited as admin.user.delete with actor "cli". The route's rank
// rule has no actor here, so the owner and the last administrator are
// refused explicitly. Without -yes it only lists what would be deleted.
func (c *cli) userDelete(args []string) error {
	yes := false
	if err := c.open("user delete", args, 1, "<email> -yes", func(fs *flag.FlagSet) {
		fs.BoolVar(&yes, "yes", false, "really delete the account")
	}); err != nil {
		return err
	}
	ctx := context.Background()
	u, err := c.st.UserByEmail(ctx, c.args[0])
	if err != nil {
		return fmt.Errorf("user %s: %w", c.args[0], err)
	}
	if o, err := c.st.Owner(ctx); err == nil && o.ID == u.ID {
		return fmt.Errorf("%s is the owner; hand ownership over first (user role)", u.Email)
	}
	isAdmin := func(x *store.User) bool { return x.IsAdmin || x.StaffRole == store.RoleAdmin }
	if isAdmin(u) {
		others := 0
		if o, err := c.st.Owner(ctx); err == nil && o.ID != u.ID {
			others++
		}
		all, err := c.st.ListUsers(ctx)
		if err != nil {
			return err
		}
		for _, x := range all {
			if x.ID != u.ID && isAdmin(x) {
				others++
			}
		}
		if others == 0 {
			return fmt.Errorf("%s is the last administrator", u.Email)
		}
	}
	addrs, err := c.st.ListAddresses(ctx, store.AddressFilter{UserID: u.ID})
	if err != nil {
		return err
	}
	if !yes {
		fmt.Fprintf(c.out, "Would delete %s with its mail, sessions and keys, and %d address(es):\n", u.Email, len(addrs))
		for _, a := range addrs {
			fmt.Fprintf(c.out, "  %s (%s)\n", a.Email(), a.Kind)
		}
		fmt.Fprintln(c.out, "Nothing deleted; repeat with -yes to delete.")
		return errUsage
	}
	if err := c.st.DeleteUser(ctx, u.ID); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			return fmt.Errorf("%s owns domains with other people's mailboxes; delete those mailboxes first", u.Email)
		}
		return err
	}
	c.audit("admin.user.delete", u.Email, nil)
	fmt.Fprintf(c.out, "Deleted %s.\n", u.Email)
	return nil
}

// ---------------------------------------------------------------- alias

// aliasAdd creates <address> delivering to the targets. A target that is the
// login of a local user makes the alias deliver into that user's mailbox
// (at most one; the alias then also becomes a send-as address for them);
// every other target is a forward, local or external.
func (c *cli) aliasAdd(args []string) error {
	if err := c.open("alias add", args, -2, "<address> <target>...", nil); err != nil {
		return err
	}
	ctx := context.Background()
	local, domain, err := store.SplitAddress(c.args[0])
	if err != nil {
		return err
	}
	d, err := c.st.DomainByName(ctx, domain)
	if err != nil {
		return fmt.Errorf("domain %s: %w", domain, err)
	}
	p := store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias}
	if local == store.CatchAllLocalPart {
		p.Kind = store.AddressCatchAll
	}
	p.UserID, p.Forwards, err = c.splitTargets(ctx, c.args[1:])
	if err != nil {
		return err
	}
	a, err := c.st.CreateAddress(ctx, p)
	if err != nil {
		return err
	}
	// Set by the operator: delivery follows outside targets unconfirmed.
	if err := domains.ApproveForwards(ctx, c.st, a.ID, p.Forwards); err != nil {
		return err
	}
	c.audit("address.create", a.Email(), map[string]any{"kind": a.Kind, "forwards": a.Forwards})
	fmt.Fprintf(c.out, "Added %s %s", a.Kind, a.Email())
	if a.UserID != 0 {
		u, _ := c.st.UserByID(ctx, a.UserID)
		if u != nil {
			fmt.Fprintf(c.out, " -> mailbox of %s", u.Email)
		}
	}
	if len(a.Forwards) > 0 {
		fmt.Fprintf(c.out, " -> forwards to %s", strings.Join(a.Forwards, ", "))
	}
	fmt.Fprintln(c.out, ".")
	return nil
}

// splitTargets sorts alias targets: the first that is the login of a local
// user becomes the owning mailbox, all others are forwards.
func (c *cli) splitTargets(ctx context.Context, targets []string) (userID int64, forwards []string, err error) {
	for _, t := range targets {
		tl, td, err := store.SplitAddress(t)
		if err != nil {
			return 0, nil, err
		}
		target := tl + "@" + td
		if u, err := c.st.UserByEmail(ctx, target); err == nil && u.Email == target && userID == 0 {
			userID = u.ID
			continue
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return 0, nil, err
		}
		forwards = append(forwards, target)
	}
	return userID, forwards, nil
}

// findAlias resolves an alias or catch-all address; mailboxes are refused.
func (c *cli) findAlias(ctx context.Context, address string) (*store.Address, error) {
	local, domain, err := store.SplitAddress(address)
	if err != nil {
		return nil, err
	}
	d, err := c.st.DomainByName(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("domain %s: %w", domain, err)
	}
	as, err := c.st.ListAddresses(ctx, store.AddressFilter{DomainID: d.ID})
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		if a.LocalPart == local {
			if a.Kind != store.AddressAlias && a.Kind != store.AddressCatchAll {
				return nil, fmt.Errorf("%s is a %s, not an alias", a.Email(), a.Kind)
			}
			return a, nil
		}
	}
	return nil, fmt.Errorf("address %s: %w", local+"@"+domain, store.ErrNotFound)
}

func (c *cli) ownerEmail(ctx context.Context, userID int64) string {
	if userID == 0 {
		return ""
	}
	if u, err := c.st.UserByID(ctx, userID); err == nil && u != nil {
		return u.Email
	}
	return fmt.Sprintf("user#%d", userID)
}

// aliasList prints the aliases and catch-alls of all domains or one.
func (c *cli) aliasList(args []string) error {
	if err := c.parse("alias list", args, nil); err != nil {
		return err
	}
	if len(c.args) > 1 {
		fmt.Fprintln(c.errOut, "usage: uplancemail alias list [<domain>]")
		return errUsage
	}
	if err := c.openStore(); err != nil {
		return err
	}
	ctx := context.Background()
	var f store.AddressFilter
	if len(c.args) == 1 {
		d, err := c.st.DomainByName(ctx, strings.ToLower(c.args[0]))
		if err != nil {
			return fmt.Errorf("domain %s: %w", c.args[0], err)
		}
		f.DomainID = d.ID
	}
	as, err := c.st.ListAddresses(ctx, f)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ADDRESS	MAILBOX	FORWARDS	ENABLED")
	for _, a := range as {
		if a.Kind != store.AddressAlias && a.Kind != store.AddressCatchAll {
			continue
		}
		owner, fwd := c.ownerEmail(ctx, a.UserID), strings.Join(a.Forwards, ", ")
		if owner == "" {
			owner = "-"
		}
		if fwd == "" {
			fwd = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%v\n", a.Email(), owner, fwd, a.Enabled)
	}
	return w.Flush()
}

// aliasSet replaces the targets of an existing alias in place (same id).
func (c *cli) aliasSet(args []string) error {
	if err := c.open("alias set", args, -2, "<address> <target>...", nil); err != nil {
		return err
	}
	ctx := context.Background()
	a, err := c.findAlias(ctx, c.args[0])
	if err != nil {
		return err
	}
	userID, forwards, err := c.splitTargets(ctx, c.args[1:])
	if err != nil {
		return err
	}
	oldOwner := c.ownerEmail(ctx, a.UserID)
	if err := c.st.Write(ctx, func(tx *store.Tx) error {
		return tx.SetAddressDestination(ctx, a.ID, userID, forwards)
	}); err != nil {
		return err
	}
	if err := domains.ApproveForwards(ctx, c.st, a.ID, forwards); err != nil {
		return err
	}
	n, err := c.st.AddressByID(ctx, a.ID)
	if err != nil {
		return err
	}
	c.audit("address.update", n.Email(), map[string]any{
		"old_owner": oldOwner, "old_forwards": a.Forwards,
		"owner": c.ownerEmail(ctx, n.UserID), "forwards": n.Forwards,
	})
	fmt.Fprintf(c.out, "Updated %s %s", n.Kind, n.Email())
	if n.UserID != 0 {
		fmt.Fprintf(c.out, " -> mailbox of %s", c.ownerEmail(ctx, n.UserID))
	}
	if len(n.Forwards) > 0 {
		fmt.Fprintf(c.out, " -> forwards to %s", strings.Join(n.Forwards, ", "))
	}
	fmt.Fprintln(c.out, ".")
	return nil
}

// aliasRm deletes an alias or catch-all; mailboxes are refused.
func (c *cli) aliasRm(args []string) error {
	if err := c.open("alias rm", args, 1, "<address>", nil); err != nil {
		return err
	}
	ctx := context.Background()
	a, err := c.findAlias(ctx, c.args[0])
	if err != nil {
		return err
	}
	if err := c.st.DeleteAddress(ctx, a.ID); err != nil {
		return err
	}
	c.audit("address.delete", a.Email(), map[string]any{
		"kind": a.Kind, "owner": c.ownerEmail(ctx, a.UserID), "forwards": a.Forwards,
	})
	fmt.Fprintf(c.out, "Removed %s %s.\n", a.Kind, a.Email())
	return nil
}

// ---------------------------------------------------------------- import

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// importPoste migrates a Poste.io data directory (a copy of its /data
// volume); see internal/importer.
func (c *cli) importPoste(args []string) error {
	var source, domains, users string
	var quota int64
	// Accounts without a supported hash wait for their setup with the
	// keyring's KDF, as accounts made in the admin panel do.
	opts := importer.Options{Progress: c.errOut, AuthKDF: keyring.New(c.st, nil).KDF().String()}
	err := c.open("import poste", args, 0, "-source <dir> [-domains a,b] [-users x@a,...] [-dry-run] [-messages=false]", func(fs *flag.FlagSet) {
		fs.StringVar(&source, "source", "", "Poste.io data directory (its /data volume, or a copy)")
		fs.StringVar(&domains, "domains", "", "comma-separated domains to import (default: all)")
		fs.StringVar(&users, "users", "", "comma-separated addresses to import (default: all)")
		fs.BoolVar(&opts.DryRun, "dry-run", false, "only report what would be imported")
		fs.BoolVar(&opts.Messages, "messages", true, "import the Maildir messages")
		fs.BoolVar(&opts.DKIM, "dkim", true, "give new domains a DKIM key (Poste.io's if found, else a new one)")
		fs.Int64Var(&quota, "default-quota", 0, "quota in bytes for users without one in Poste.io (0 = tier default, -1 = unlimited)")
	})
	if err != nil {
		return err
	}
	if source == "" {
		fmt.Fprintln(c.errOut, "uplancemail import poste: -source is required")
		return errUsage
	}
	opts.Domains, opts.Users, opts.DefaultQuota, opts.MaxMessageBytes = splitList(domains), splitList(users), quota, c.cfg.MaxMessageBytes
	src, err := importer.OpenSource(c.ctx, source)
	if err != nil {
		return err
	}
	rep, err := importer.Run(c.ctx, c.st, src, opts)
	if rep != nil {
		rep.Print(c.out)
	}
	return err
}

func (c *cli) importPosteInspect(args []string) error {
	var source string
	if err := c.parse("import poste-inspect", args, func(fs *flag.FlagSet) {
		fs.StringVar(&source, "source", "", "Poste.io data directory (its /data volume, or a copy)")
	}); err != nil {
		return err
	}
	if source == "" || len(c.args) > 0 {
		fmt.Fprintln(c.errOut, "usage: uplancemail import poste-inspect -source <dir>")
		return errUsage
	}
	return importer.Inspect(c.ctx, source, c.out)
}

// Package app assembles the server: it owns the lifecycle (open store, wire
// services, start listeners, graceful shutdown) and the module registry
// through which feature packages plug in without editing shared files.
//
// A feature package registers itself from an init function:
//
//	func init() {
//		app.Register(app.Module{
//			Name:       "outbound",
//			Migrations: migrationsFS,                 // optional
//			Init:       func(a *app.App) error {...}, // register routes/checks/hooks
//			Start:      func(ctx context.Context, a *app.App) error {...},
//			Stop:       func(ctx context.Context) error {...},
//		})
//	}
//
// and is linked into the binary by internal/features (one blank import per
// feature package, already in place for every planned package).
//
// What a module finds on *App — the seams of the system:
//
//	a.API       httpapi.Server    register HTTP routes (Init)
//	a.Inbound   smtpin.Pipeline   add inbound SMTP checks (Init)
//	a.Delivery  delivery.Service  deliver into local mailboxes; SetRules (Init)
//	a.Outbound  submit.Switch     send mail; the outbound module calls Set (Init)
//	a.Store     store.Store       all persistent state, incl. the module's own tables
//	a.Bus       events.Bus        change notifications (IMAP IDLE, SSE)
//	a.Auth      auth.Service      passwords, sessions, protocol logins, rate limits
//	a.TLS       tlsprov.Provider  certificates for mail listeners and native HTTPS (read in Start)
//	a.Listen    bind a listener for one of the Cfg addresses (Start)
//	a.Go        run a tracked goroutine (Start)
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/config"
	"uplancemail/internal/delivery"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
	"uplancemail/internal/logip"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
	"uplancemail/internal/tlsprov"
	"uplancemail/internal/webui"
)

// Module is a feature plugged into the server. All fields but Name are
// optional.
type Module struct {
	// Name is the feature's unique lowercase identifier. It is also the
	// migration owner and the prefix of the feature's tables ("<name>_"),
	// settings keys ("<name>.") and UPLANCEMAIL_<NAME>_* environment variables.
	Name string

	// Migrations is a flat fs.FS of NNNN_name.sql files (see SubFS and
	// store.RegisterMigrations for the naming and ownership rules).
	Migrations fs.FS

	// Init runs once after the core services exist and before anything
	// listens. Register HTTP routes (a.API), inbound checks (a.Inbound), the
	// rules stage (a.Delivery.SetRules) and the submitter (a.Outbound.Set)
	// here. Must not start goroutines, bind sockets or block. Modules are
	// initialized in Name order and must not depend on that order: anything
	// another module installs (a.Outbound, a.TLS) is only used from Start on.
	Init func(a *App) error

	// Start launches the feature's listeners/workers and returns promptly.
	// ctx is cancelled when shutdown begins. Use a.Listen for sockets and
	// a.Go for long-running goroutines so a fatal error stops the server.
	Start func(ctx context.Context, a *App) error

	// Stop is called during shutdown, in reverse start order; ctx carries
	// the shutdown deadline. Stop accepting, finish in-flight work, return.
	Stop func(ctx context.Context) error
}

var (
	regMu   sync.Mutex
	modules []Module
)

// Register adds a module. Call from an init function; panics on misuse.
func Register(m Module) {
	regMu.Lock()
	defer regMu.Unlock()
	if m.Name == "" || m.Name == "core" {
		panic("app: invalid module name " + fmt.Sprintf("%q", m.Name))
	}
	for _, x := range modules {
		if x.Name == m.Name {
			panic("app: module registered twice: " + m.Name)
		}
	}
	if m.Migrations != nil {
		store.RegisterMigrations(m.Name, m.Migrations)
	}
	modules = append(modules, m)
	sort.SliceStable(modules, func(i, j int) bool { return modules[i].Name < modules[j].Name })
}

// SubFS returns the directory dir of fsys as the flat file system that
// Module.Migrations expects:
//
//	//go:embed migrations/*.sql
//	var migrationsFS embed.FS
//	... Migrations: app.SubFS(migrationsFS, "migrations"),
//
// It panics if dir does not exist, like the rest of the registration API.
func SubFS(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err == nil {
		_, err = fs.ReadDir(sub, ".")
	}
	if err != nil {
		panic("app: SubFS " + dir + ": " + err.Error())
	}
	return sub
}

// Modules returns the registered modules in Name order.
func Modules() []Module {
	regMu.Lock()
	defer regMu.Unlock()
	return append([]Module(nil), modules...)
}

// Listener names used with App.Listen / App.Addr.
const (
	ListenHTTP        = "http"
	ListenSMTP        = "smtp"        // inbound MX
	ListenSubmission  = "submission"  // 587, STARTTLS (outbound module)
	ListenSubmissions = "submissions" // 465, implicit TLS (outbound module)
	ListenIMAP        = "imap"        // 143, STARTTLS (imap module)
	ListenIMAPS       = "imaps"       // 993, implicit TLS (imap module)
)

// App holds the shared services. Fields are set by New and read-only
// afterwards.
type App struct {
	Cfg      *config.Config
	Log      *slog.Logger
	Store    *store.Store
	Bus      *events.Bus
	Auth     *auth.Service
	Keys     *keyring.Service  // zero-access storage: account keys, unlock (docs/E2EE.md)
	Delivery *delivery.Service // into local mailboxes (+ rules stage)
	Outbound *submit.Switch    // out of the system; implemented by the outbound module
	API      *httpapi.Server   // shared HTTP mux: register routes in Init
	Inbound  *smtpin.Pipeline  // inbound SMTP check chain: Add checks in Init
	TLS      tlsprov.Provider  // certificate source for all mail listeners; call TLSConfig() in Start

	mods      []Module
	httpSrv   *http.Server
	httpsSrv  *http.Server // native HTTPS (https.go); nil behind a proxy
	onionSrv  *http.Server // Tor onion service (onion.go); nil when off
	httpsAddr string       // UPLANCEMAIL_HTTPS_ADDR, "" = off
	smtpSrv   *smtpin.Server

	addrMu sync.Mutex
	addrs  map[string]net.Addr

	runCtx   context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	fatal    chan error
	started  []Module
	shutOnce sync.Once
	shutErr  error
}

// NewLogger builds the process logger from the configuration.
func NewLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if cfg.LogFormat == "json" {
		return slog.New(logip.Handler(slog.NewJSONHandler(w, opts))) // no IP addresses in the log (privacy)
	}
	return slog.New(logip.Handler(slog.NewTextHandler(w, opts)))
}

// OpenStore opens the database with all registered migration sets. It is
// used by New and by the CLI admin commands.
func OpenStore(ctx context.Context, cfg *config.Config, log *slog.Logger, bus *events.Bus) (*store.Store, error) {
	opts := store.Options{Dir: cfg.DataDir, Logger: log, MaxMessageBytes: cfg.MaxMessageBytes, SpoolDir: cfg.SpoolDir}
	if bus != nil {
		opts.Bus = bus
	}
	return store.Open(ctx, opts)
}

// New opens the store, builds the core services and initializes all
// registered modules. Nothing listens until Start.
func New(ctx context.Context, cfg *config.Config, log *slog.Logger) (*App, error) {
	if log == nil {
		log = NewLogger(cfg, os.Stderr)
	}
	if err := checkProd(cfg); err != nil {
		return nil, err
	}
	httpsAddr, err := checkHTTPS(cfg)
	if err != nil {
		return nil, err
	}
	a := &App{Cfg: cfg, Log: log, Bus: events.New(), Inbound: &smtpin.Pipeline{}, Outbound: &submit.Switch{},
		fatal: make(chan error, 1), mods: Modules(), addrs: map[string]net.Addr{}, httpsAddr: httpsAddr}
	a.warnHTTPS()
	a.runCtx, a.cancel = context.WithCancel(context.Background())
	if a.Store, err = OpenStore(ctx, cfg, log.With("pkg", "store"), a.Bus); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			a.cancel()
			a.Store.Close()
		}
	}()
	a.Auth = auth.New(a.Store, auth.Options{SessionTTL: cfg.SessionTTL, Logger: log.With("pkg", "auth"),
		HashConcurrency: envInt(cfg, "UPLANCEMAIL_AUTH_HASH_CONCURRENCY", 0)})
	a.Keys = keyring.New(a.Store, log.With("pkg", "keyring"))
	a.Keys.SetExempt(a.keyExempt)
	a.Delivery = delivery.New(a.Store, a.Outbound, log.With("pkg", "delivery"))
	a.API = httpapi.New(httpapi.Options{Config: cfg, Store: a.Store, Auth: a.Auth, Keys: a.Keys, Bus: a.Bus, Logger: log.With("pkg", "http"),
		WebFS: webui.FS(cfg.WebDir)})
	if a.TLS, err = tlsprov.New(cfg.TLSMode, tlsprov.Params{Hostname: cfg.Hostname, DataDir: cfg.DataDir,
		CertFile: cfg.TLSCertFile, KeyFile: cfg.TLSKeyFile, Getenv: cfg.Getenv, Logger: log.With("pkg", "tls")}); err != nil {
		return nil, err
	}
	for _, m := range a.mods {
		if m.Init == nil {
			continue
		}
		if err := m.Init(a); err != nil {
			return nil, fmt.Errorf("module %s: init: %w", m.Name, err)
		}
	}
	ok = true
	return a, nil
}

// keyExempt names the accounts that never get a key (docs/E2EE.md): the
// DMARC report mailboxes, whose mail the server must parse, and the support
// addresses (internal/support), whose mail the team reads. Both settings are
// read by name in keyring because app cannot import feature packages.
func (a *App) keyExempt(ctx context.Context, u *store.User) bool {
	return keyring.ExemptDMARC(a.Store)(ctx, u)
}

// checkProd refuses configurations that are unsafe on a public server.
func checkProd(cfg *config.Config) error {
	if cfg.Env != config.EnvProd {
		return nil
	}
	if cfg.TLSMode == "selfsigned" {
		return fmt.Errorf("config: tls-mode selfsigned is not allowed in prod (mail clients would accept no certificate or any); use tls-mode files or acme")
	}
	if cfg.Offline() {
		return fmt.Errorf("config: %s=1 is not allowed in prod (it disables DNS checks, outbound mail and ACME)", config.EnvOffline)
	}
	return nil
}

// envInt reads a positive integer variable; def if unset or invalid.
func envInt(cfg *config.Config, key string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(cfg.Getenv(key))); err == nil && n > 0 {
		return n
	}
	return def
}

// envDuration reads a positive duration variable; def if unset or invalid.
func envDuration(cfg *config.Config, key string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(cfg.Getenv(key))); err == nil && d > 0 {
		return d
	}
	return def
}

// Go runs fn in a goroutine tracked by the app. If fn returns a non-nil
// error the server shuts down and Run returns that error. fn must return
// when the context passed to Module.Start is cancelled (or its listener is
// closed by the module's Stop).
func (a *App) Go(name string, fn func() error) {
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		if err := fn(); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			select {
			case a.fatal <- fmt.Errorf("%s: %w", name, err):
			default:
			}
		}
	}()
}

// Listen binds a TCP listener for a module and records the bound address
// under name (one of the Listen* constants, or the module's own). It returns
// (nil, nil) when addr is disabled ("" or "off"): the module then simply
// does not serve that protocol.
func (a *App) Listen(name, addr string) (net.Listener, error) {
	if !config.Enabled(addr) {
		return nil, nil
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	a.addrMu.Lock()
	a.addrs[name] = l.Addr()
	a.addrMu.Unlock()
	a.Log.Info("listening", "proto", name, "addr", l.Addr().String())
	return l, nil
}

// Addr returns the bound address of a listener opened with Listen, or "" if
// it is disabled or not started. With port 0 in the configuration (tests)
// this is how to learn the real port.
func (a *App) Addr(name string) string {
	a.addrMu.Lock()
	defer a.addrMu.Unlock()
	if ad := a.addrs[name]; ad != nil {
		return ad.String()
	}
	return ""
}

// HTTPAddr / SMTPAddr are shorthands for Addr(ListenHTTP) / Addr(ListenSMTP).
func (a *App) HTTPAddr() string { return a.Addr(ListenHTTP) }
func (a *App) SMTPAddr() string { return a.Addr(ListenSMTP) }

// Start binds the core listeners (HTTP, native HTTPS if configured,
// inbound SMTP) and starts all modules. It returns once everything is listening.
func (a *App) Start(ctx context.Context) error {
	// runCtx ends when either the caller's ctx ends or Shutdown begins.
	context.AfterFunc(ctx, a.cancel)
	// Native HTTPS first: the plain listener's redirects need its port.
	var handler http.Handler
	if a.httpsAddr != "" {
		port, err := a.startHTTPS()
		if err != nil {
			return err
		}
		handler = a.redirectHandler(port)
	} else {
		handler = a.API.Handler() // behind a TLS-terminating proxy
	}
	hl, err := a.Listen(ListenHTTP, a.Cfg.HTTPAddr)
	if err != nil {
		return err
	}
	if err := a.startOnion(); err != nil {
		return err
	}
	if hl != nil {
		a.httpSrv = a.newHTTPServer(handler)
		hl = a.webConnLimiter(httpRefusal).Wrap(hl)
		a.Go(ListenHTTP, func() error { return a.httpSrv.Serve(hl) })
	}
	sl, err := a.Listen(ListenSMTP, a.Cfg.SMTPAddr)
	if err != nil {
		return err
	}
	if sl != nil {
		a.smtpSrv = smtpin.New(a.Store, a.Delivery, a.Inbound, smtpin.Options{Hostname: a.Cfg.Hostname,
			MaxMessageBytes: a.Cfg.MaxMessageBytes, TLSConfig: a.TLS.TLSConfig(), Logger: a.Log.With("pkg", "smtpin"),
			MaxConnsPerIP: envInt(a.Cfg, "UPLANCEMAIL_SMTP_MAX_CONN_PER_IP", 0), MaxConns: envInt(a.Cfg, "UPLANCEMAIL_SMTP_MAX_CONN", 0),
			GreetingTimeout:  envDuration(a.Cfg, "UPLANCEMAIL_SMTP_GREETING_TIMEOUT", 0),
			WarnPrivatePeers: !a.Cfg.IsDev(), SpoolDir: a.Cfg.SpoolDir})
		a.Go(ListenSMTP, func() error { return a.smtpSrv.Serve(sl) })
		var checks []string
		for _, c := range a.Inbound.Checks() {
			checks = append(checks, c.Name())
		}
		a.Log.Info("inbound smtp ready", "checks", strings.Join(checks, ","), "outbound", a.Outbound.Available())
	}
	for _, m := range a.mods {
		if m.Start != nil {
			if err := m.Start(a.runCtx, a); err != nil {
				if a.runCtx.Err() != nil && errors.Is(err, context.Canceled) {
					// Told to stop while starting (a signal, a cancelled
					// context): not a failure. The rest is not started;
					// Shutdown stops what is.
					a.Log.Info("start interrupted by shutdown", "module", m.Name)
					return nil
				}
				return fmt.Errorf("module %s: start: %w", m.Name, err)
			}
		}
		a.started = append(a.started, m)
	}
	a.Go("maintenance", func() error { a.maintain(a.runCtx); return nil })
	return nil
}

func (a *App) maintain(ctx context.Context) {
	prune := time.NewTicker(time.Hour)
	gc := time.NewTicker(12 * time.Hour)
	defer prune.Stop()
	defer gc.Stop()
	first := time.NewTimer(2 * time.Minute) // collect crash leftovers shortly after boot
	defer first.Stop()
	runGC := func() {
		if n, err := a.Store.GCBlobs(ctx); err != nil && ctx.Err() == nil {
			a.Log.Warn("blob GC failed", "err", err)
		} else if n > 0 {
			a.Log.Info("blob GC removed orphaned files", "count", n)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-prune.C:
			if err := a.Store.Prune(ctx); err != nil && ctx.Err() == nil {
				a.Log.Warn("prune failed", "err", err)
			}
		case <-first.C:
			runGC()
		case <-gc.C:
			runGC()
		}
	}
}

// Shutdown stops modules (reverse order), then the core listeners, then
// closes the store. ctx bounds how long in-flight work may take. Further
// calls return the result of the first.
func (a *App) Shutdown(ctx context.Context) error {
	a.shutOnce.Do(func() { a.shutErr = a.shutdown(ctx) })
	return a.shutErr
}

func (a *App) shutdown(ctx context.Context) error {
	var errs []error
	a.cancel()
	for i := len(a.started) - 1; i >= 0; i-- {
		if m := a.started[i]; m.Stop != nil {
			if err := m.Stop(ctx); err != nil {
				errs = append(errs, fmt.Errorf("module %s: stop: %w", m.Name, err))
			}
		}
	}
	a.started = nil
	if a.smtpSrv != nil {
		if err := a.smtpSrv.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("smtp: %w", err))
		}
	}
	for name, srv := range map[string]*http.Server{ListenHTTP: a.httpSrv, ListenHTTPS: a.httpsSrv, ListenOnion: a.onionSrv} {
		if srv == nil {
			continue
		}
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close()
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	done := make(chan struct{})
	go func() { a.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		errs = append(errs, errors.New("shutdown: goroutines still running at deadline"))
	}
	if err := a.Store.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Run starts the server and blocks until ctx is cancelled (signal) or a
// component fails, then shuts down gracefully.
func (a *App) Run(ctx context.Context) error {
	if err := a.Start(ctx); err != nil {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		a.Shutdown(sctx)
		return err
	}
	var runErr error
	select {
	case <-ctx.Done():
		a.Log.Info("shutting down")
	case runErr = <-a.fatal:
		a.Log.Error("component failed, shutting down", "err", runErr)
	}
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := a.Shutdown(sctx); err != nil && runErr == nil {
		runErr = err
	}
	return runErr
}

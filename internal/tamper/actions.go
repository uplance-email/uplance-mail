package tamper

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Actions are the side effects of the watcher. System runs them; DryRun
// (TAMPER_DRYRUN=1) only prints them; the tests record them.
type Actions interface {
	// Exec runs a command with stdin (may be empty) and waits at most
	// timeout. A command stuck in uninterruptible sleep (I/O on the
	// suspended volume) is killed and abandoned, never waited for.
	Exec(timeout time.Duration, stdin, name string, args ...string) error
	// Start runs a command in the background; wait collects it.
	Start(name string, args ...string) (wait func(timeout time.Duration) error)
	KillUser(user string) (int, error)
	WriteFile(path, data string, timeout time.Duration) error
	Remove(path string) error
	// Notify sends text to the owner; curl gives up after timeout.
	Notify(t Telegram, text string, timeout time.Duration) error
	Sleep(d time.Duration)
	Log(msg string)
}

var errTimeout = errors.New("timed out")

// System performs the actions; log lines go to logw (stderr, which the
// OpenRC service hands to logger, i.e. the RAM syslog).
type System struct {
	logw io.Writer
	mu   sync.Mutex
}

// NewSystem returns the real actions.
func NewSystem(logw io.Writer) *System { return &System{logw: logw} }

func (s *System) Exec(timeout time.Duration, stdin, name string, args ...string) error {
	return s.spawn(stdin, name, args...)(timeout)
}

func (s *System) Start(name string, args ...string) func(time.Duration) error {
	return s.spawn("", name, args...)
}

// spawn starts name with stdin; the returned function waits for it.
func (s *System) spawn(stdin, name string, args ...string) func(time.Duration) error {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	// Stdout/stderr go to /dev/null: curl's messages could echo the URL,
	// which holds the bot token.
	if err := cmd.Start(); err != nil {
		return func(time.Duration) error { return err }
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return func(timeout time.Duration) error {
		select {
		case err := <-done:
			return err
		case <-time.After(timeout):
			_ = cmd.Process.Kill()
			return errTimeout
		}
	}
}

func (s *System) KillUser(user string) (int, error) { return killUser(user) }

func (s *System) WriteFile(path, data string, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err == nil {
			_, err = f.WriteString(data)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		return errTimeout
	}
}

func (s *System) Remove(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Notify sends text to the admin chat with curl (timeout: whole seconds,
// at least 1; curl is killed a second later at the latest). The request goes
// to curl as a config file on stdin, so the token is never on a command line
// (/proc/*/cmdline) or in a log.
func (s *System) Notify(t Telegram, text string, timeout time.Duration) error {
	if !t.OK() {
		return errNoTelegram
	}
	secs := int(timeout / time.Second)
	if secs < 1 {
		secs = 1
	}
	n := strconv.Itoa(secs)
	return s.Exec(time.Duration(secs+1)*time.Second, t.curlConfig(text), "curl", "-fsS", "--proto", "=https", "--tlsv1.2",
		"--connect-timeout", n, "--max-time", n, "-o", "/dev/null", "-K", "-")
}

func (s *System) Sleep(d time.Duration) { time.Sleep(d) }

func (s *System) Log(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintln(s.logw, msg)
}

// DryRun prints what System would do ("dry-run: ...") and does nothing.
type DryRun struct {
	w    io.Writer
	mu   sync.Mutex
	fail map[string]bool
}

// NewDryRun returns actions that print to w.
func NewDryRun(w io.Writer) *DryRun { return &DryRun{w: w, fail: map[string]bool{}} }

// Fail makes Exec of the command name report a failure (tests of the
// failure paths: uplancemail tamper watch -dry-run -dry-run-fail cryptsetup).
func (d *DryRun) Fail(name string) { d.fail[name] = true }

var errSimulated = errors.New("simulated failure")

func (d *DryRun) printf(format string, a ...any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fmt.Fprintf(d.w, format+"\n", a...)
}

func (d *DryRun) Exec(_ time.Duration, _ string, name string, args ...string) error {
	if d.fail[name] {
		d.printf("dry-run: exec %s (simulated failure)", strings.Join(append([]string{name}, args...), " "))
		return errSimulated
	}
	d.printf("dry-run: exec %s", strings.Join(append([]string{name}, args...), " "))
	return nil
}

func (d *DryRun) Start(name string, args ...string) func(time.Duration) error {
	d.printf("dry-run: start %s", strings.Join(append([]string{name}, args...), " "))
	return func(time.Duration) error { return nil }
}

func (d *DryRun) KillUser(user string) (int, error) {
	d.printf("dry-run: kill -KILL all processes of user %s", user)
	return 0, nil
}

func (d *DryRun) WriteFile(path, data string, _ time.Duration) error {
	d.printf("dry-run: write %q to %s", strings.TrimSpace(data), path)
	return nil
}

func (d *DryRun) Remove(path string) error {
	d.printf("dry-run: remove %s", path)
	return nil
}

func (d *DryRun) Notify(t Telegram, text string, _ time.Duration) error {
	if !t.OK() {
		d.printf("dry-run: telegram skipped (no bot token / admin chat)")
		return errNoTelegram
	}
	d.printf("dry-run: telegram chat=%s text=%s", t.Chat, text)
	return nil
}

func (d *DryRun) Sleep(time.Duration) {}

func (d *DryRun) Log(msg string) { d.printf("log: %s", msg) }

// ---------------------------------------------------------------- Telegram

// Telegram is the bot token and the owner's chat, read into memory when the
// watcher arms (the env file is gone once the volume is locked).
type Telegram struct {
	Token string
	Chat  string
}

var (
	errNoTelegram = errors.New("no Telegram bot token / admin chat")
	tokenRE       = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{20,100}$`)
	chatRE        = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{4,64})$`)
)

// OK reports whether both values are present and well-formed.
func (t Telegram) OK() bool { return tokenRE.MatchString(t.Token) && chatRE.MatchString(t.Chat) }

func (t Telegram) curlConfig(text string) string {
	return "url = " + curlQuote("https://api.telegram.org/bot"+t.Token+"/sendMessage") + "\n" +
		"data-urlencode = " + curlQuote("chat_id="+t.Chat) + "\n" +
		"data-urlencode = " + curlQuote("text="+text) + "\n"
}

// curlQuote quotes s for a curl config file.
func curlQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}

// LoadTelegram reads UPLANCEMAIL_TELEGRAM_BOT_TOKEN and
// UPLANCEMAIL_TELEGRAM_ADMIN_CHAT from an env file with Docker env-file
// semantics (KEY=value, no quoting, later lines win), like uplancemail-run.
// The second result says what is missing or malformed (never the values).
func LoadTelegram(file string) (Telegram, string) {
	b, _, err := readFileTimeout(file, 2*time.Second)
	if err != nil {
		return Telegram{}, "cannot read " + file
	}
	kv := envValues(string(b), false)
	t := Telegram{Token: kv["UPLANCEMAIL_TELEGRAM_BOT_TOKEN"], Chat: kv["UPLANCEMAIL_TELEGRAM_ADMIN_CHAT"]}
	switch {
	case t.Token == "" || t.Chat == "":
		return Telegram{}, "UPLANCEMAIL_TELEGRAM_BOT_TOKEN or UPLANCEMAIL_TELEGRAM_ADMIN_CHAT is not set"
	case !tokenRE.MatchString(t.Token):
		return Telegram{}, "UPLANCEMAIL_TELEGRAM_BOT_TOKEN is malformed"
	case !chatRE.MatchString(t.Chat):
		return Telegram{}, "UPLANCEMAIL_TELEGRAM_ADMIN_CHAT is malformed"
	}
	return t, ""
}

// adminChat reads only UPLANCEMAIL_TELEGRAM_ADMIN_CHAT (the default chat
// for the tamper bot).
func adminChat(file string) string {
	b, _, err := readFileTimeout(file, 2*time.Second)
	if err != nil {
		return ""
	}
	return envValues(string(b), false)["UPLANCEMAIL_TELEGRAM_ADMIN_CHAT"]
}

// LoadTamperTelegram reads the tamper watcher's own bot from file
// (/etc/conf.d/uplance-tamper or TAMPER_TELEGRAM_FILE; sh syntax, values may
// be quoted): TAMPER_TELEGRAM_TOKEN and TAMPER_TELEGRAM_CHAT (default: the
// app's admin chat). set is false when no token is configured. A token is
// only accepted from a file that belongs to root and is not readable by
// group or others, so the mail server's user can neither read it nor use it
// to forge or delete the watcher's messages.
func LoadTamperTelegram(file string) (t Telegram, set bool, why string) {
	if file == "" {
		return Telegram{}, false, ""
	}
	b, fi, err := readFileTimeout(file, 2*time.Second)
	if err != nil {
		return Telegram{}, false, ""
	}
	kv := envValues(string(b), true)
	t = Telegram{Token: kv["TAMPER_TELEGRAM_TOKEN"], Chat: kv["TAMPER_TELEGRAM_CHAT"]}
	if t.Token == "" {
		return Telegram{}, false, ""
	}
	if err := rootOnly(fi); err != nil {
		return Telegram{}, true, "TAMPER_TELEGRAM_TOKEN ignored: " + file + " is not root-only (" + err.Error() + ")"
	}
	if !tokenRE.MatchString(t.Token) {
		return Telegram{}, true, "TAMPER_TELEGRAM_TOKEN in " + file + " is malformed"
	}
	if t.Chat != "" && !chatRE.MatchString(t.Chat) {
		return Telegram{}, true, "TAMPER_TELEGRAM_CHAT in " + file + " is malformed"
	}
	return t, true, ""
}

// envValues parses KEY=value lines (later lines win). With unquote, a value
// in single or double quotes loses them (OpenRC conf.d files are sh).
func envValues(s string, unquote bool) map[string]string {
	kv := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimRight(l, "\r"), "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(k), "export "))
		v = strings.TrimSpace(v)
		if unquote && len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		kv[k] = v
	}
	return kv
}

// readFileTimeout reads a file but gives up after timeout: a file on the
// suspended volume would block forever (the reader is then abandoned).
func readFileTimeout(file string, timeout time.Duration) ([]byte, os.FileInfo, error) {
	type res struct {
		b   []byte
		fi  os.FileInfo
		err error
	}
	done := make(chan res, 1)
	go func() {
		f, err := os.Open(file)
		if err != nil {
			done <- res{err: err}
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			done <- res{err: err}
			return
		}
		b, err := io.ReadAll(io.LimitReader(f, 1<<20))
		done <- res{b, fi, err}
	}()
	select {
	case r := <-done:
		return r.b, r.fi, r.err
	case <-time.After(timeout):
		return nil, nil, errTimeout
	}
}

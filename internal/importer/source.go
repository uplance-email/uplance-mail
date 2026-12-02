package importer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

// Poste.io keeps its accounts in a SQLite database in the data volume
// (/data/users.db). Its schema is not documented, so the source is read by
// discovery: every table and column is listed, and the columns the importer
// needs are recognized by name (see the role tables below). Inspect prints
// what was found so the mapping can be checked before importing.

// Table is one table of the source database.
type Table struct {
	Name    string
	Columns []Column
	Rows    int64
}

type Column struct {
	Name, Type string
}

// Account is one Poste.io "box": a mailbox, or a redirect-only address.
type Account struct {
	Address      string // local@domain, lowercase
	Local        string
	Domain       string
	Name         string
	PasswordHash string // as stored, e.g. "{SHA512-CRYPT}$6$..."
	SuperAdmin   bool
	DomainAdmin  bool // Poste.io "domainAdmin": administers its own domain
	Disabled     bool
	RedirectOnly bool     // only meaningful with RedirectTo
	RedirectTo   []string // forward targets
	QuotaBytes   int64    // 0 = none found
	Home         string   // as stored (container path)
}

// Alias is an address from a separate alias/redirect table, if the source
// has one.
type Alias struct {
	Address string
	Targets []string
}

// DomainInfo is a domain known to the source.
type DomainInfo struct {
	Name         string
	DKIMSelector string
	DKIMKey      string // PEM private key, "" if none was found
	DKIMFrom     string // where the key was found (column or file)
}

// Source is a discovered Poste.io data directory.
type Source struct {
	Dir      string
	DBPath   string
	Tables   []Table
	UserTbl  string
	UserCols map[string]string // role -> column of UserTbl
	Accounts []Account
	Aliases  []Alias
	Domains  []DomainInfo
	Warnings []string
}

// Column roles, recognized by (lowercase) column name in order of preference.
var userRoles = map[string][]string{
	"address":     {"address", "email", "username", "user", "login", "mail"},
	"password":    {"password", "password_hash", "passwd", "pass", "crypt"},
	"name":        {"name", "display_name", "fullname", "full_name", "real_name"},
	"domain":      {"domain", "domain_name", "domainname"},
	"home":        {"home", "maildir", "home_dir", "homedir"},
	"superAdmin":  {"super_admin", "superadmin", "is_admin", "admin"},
	"domainAdmin": {"domain_admin", "domainadmin", "is_domain_admin"},
	"disabled":    {"disabled", "is_disabled"},
	"enabled":     {"enabled", "active", "is_active"},
	// Poste.io (confirmed on a live instance) uses camelCase: redirectTo, redirectOnly, domainName.
	"redirectTo":   {"redirect_to", "redirectto", "redirect", "forward_to", "forward", "redirects", "goto"},
	"redirectOnly": {"redirect_only", "redirectonly", "forward_only"},
	"quota":        {"storage_limit", "quota_bytes", "quota", "quota_limit", "storage_quota", "quota_storage", "mailbox_size"},
}

var (
	aliasSrcCols = []string{"source", "alias", "address", "email", "from"}
	aliasDstCols = []string{"destination", "target", "goto", "redirect_to", "forward_to", "to", "recipients"}
	domainCols   = []string{"name", "domain", "domain_name"}
	dkimKeyCols  = []string{"dkim_private", "dkim_private_key", "dkim_key", "private_key", "dkim"}
	dkimSelCols  = []string{"dkim_selector", "selector"}
)

func pick(cols []Column, names []string) string {
	have := map[string]string{}
	for _, c := range cols {
		have[strings.ToLower(c.Name)] = c.Name
	}
	for _, n := range names {
		if c, ok := have[n]; ok {
			return c
		}
	}
	return ""
}

// FindDB locates the account database in a Poste.io data directory.
func FindDB(dir string) (string, error) {
	p := filepath.Join(dir, "users.db")
	if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
		return p, nil
	}
	var cands []string
	for _, pat := range []string{"*.db", "*.sqlite", "*.sqlite3", "db/*.db"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		cands = append(cands, m...)
	}
	for _, c := range cands {
		db, err := openReadOnly(c)
		if err != nil {
			continue
		}
		tables, err := listTables(context.Background(), db)
		db.Close()
		if err == nil && findUserTable(tables) != "" {
			return c, nil
		}
	}
	return "", fmt.Errorf("no Poste.io account database (users.db) found in %s", dir)
}

// openReadOnly opens a SQLite file without ever writing to it. With
// mode=ro SQLite may still need the -shm file of a WAL database; immutable
// is the fallback for a copy on read-only media.
func openReadOnly(path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") { // Windows drive path: file:///C:/...
		p = "/" + p
	}
	u := "file://" + strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(p)
	for _, q := range []string{"?mode=ro&_pragma=query_only(1)", "?mode=ro&immutable=1&_pragma=query_only(1)"} {
		db, err := sql.Open("sqlite", u+q)
		if err != nil {
			return nil, err
		}
		if err = db.Ping(); err == nil {
			if _, err = db.Exec(`SELECT count(*) FROM sqlite_master`); err == nil {
				return db, nil
			}
		}
		db.Close()
	}
	return nil, fmt.Errorf("cannot open %s read-only", path)
}

func listTables(ctx context.Context, db *sql.DB) ([]Table, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, n)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	var out []Table
	for _, n := range names {
		t := Table{Name: n}
		cr, err := db.QueryContext(ctx, `SELECT name, type FROM pragma_table_info(?)`, n)
		if err != nil {
			return nil, err
		}
		for cr.Next() {
			var c Column
			if err := cr.Scan(&c.Name, &c.Type); err != nil {
				cr.Close()
				return nil, err
			}
			t.Columns = append(t.Columns, c)
		}
		if err := cr.Close(); err != nil {
			return nil, err
		}
		_ = db.QueryRowContext(ctx, `SELECT count(*) FROM `+quoteIdent(n)).Scan(&t.Rows)
		out = append(out, t)
	}
	return out, nil
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// findUserTable returns the table holding the accounts: one with an
// address and a password column, preferring the name "users".
func findUserTable(tables []Table) string {
	best := ""
	for _, t := range tables {
		if pick(t.Columns, userRoles["address"]) == "" || pick(t.Columns, userRoles["password"]) == "" {
			continue
		}
		if strings.EqualFold(t.Name, "users") {
			return t.Name
		}
		if best == "" {
			best = t.Name
		}
	}
	return best
}

func tableNamed(t Table, words ...string) bool {
	n := strings.ToLower(t.Name)
	for _, w := range words {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// OpenSource reads a Poste.io data directory (the volume mounted at /data).
// It never writes to it.
func OpenSource(ctx context.Context, dir string) (*Source, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	src := &Source{Dir: dir, UserCols: map[string]string{}}
	if src.DBPath, err = FindDB(dir); err != nil {
		return nil, err
	}
	db, err := openReadOnly(src.DBPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if src.Tables, err = listTables(ctx, db); err != nil {
		return nil, fmt.Errorf("reading schema of %s: %w", src.DBPath, err)
	}
	src.UserTbl = findUserTable(src.Tables)
	if src.UserTbl == "" {
		return nil, fmt.Errorf("%s: no table with an address and a password column", src.DBPath)
	}
	if err := src.readAccounts(ctx, db); err != nil {
		return nil, err
	}
	if err := src.readSideTables(ctx, db); err != nil {
		return nil, err
	}
	src.readDomains(ctx, db)
	return src, nil
}

func (src *Source) table(name string) Table {
	for _, t := range src.Tables {
		if t.Name == name {
			return t
		}
	}
	return Table{}
}

// queryMaps returns every row of a table as column -> value.
func queryMaps(ctx context.Context, db *sql.DB, table string) ([]map[string]any, error) {
	rows, err := db.QueryContext(ctx, `SELECT * FROM `+quoteIdent(table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			m[c] = vals[i]
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case []byte:
		return string(x)
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

func truthy(v any) bool {
	switch s := strings.ToLower(strings.TrimSpace(str(v))); s {
	case "", "0", "false", "f", "no", "n", "null", "off":
		return false
	}
	return true
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(str(v)), 10, 64)
	return n
}

// quotaBytes interprets a quota value. Poste.io shows quotas in MB; a value
// that is not plausible as megabytes (above 1 TiB) is taken as bytes, as is
// any column whose name says so.
func quotaBytes(col string, v any) int64 {
	n := toInt(v)
	if n <= 0 {
		return 0
	}
	if strings.Contains(strings.ToLower(col), "byte") || n > 1<<20 {
		return n
	}
	return n << 20
}

// splitTargets parses a list of addresses stored as a JSON array or as text
// separated by commas, semicolons or white space.
func splitTargets(v any) []string {
	s := strings.TrimSpace(str(v))
	if s == "" {
		return nil
	}
	var arr []string
	if strings.HasPrefix(s, "[") && json.Unmarshal([]byte(s), &arr) == nil {
		s = strings.Join(arr, ",")
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == '[' || r == ']' || r == '"'
	}) {
		f = strings.ToLower(strings.Trim(f, "<>'"))
		if strings.Count(f, "@") == 1 && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

func splitAddr(addr string) (local, domain string, ok bool) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	i := strings.LastIndexByte(addr, '@')
	if i <= 0 || i == len(addr)-1 {
		return "", "", false
	}
	return addr[:i], addr[i+1:], true
}

func (src *Source) readAccounts(ctx context.Context, db *sql.DB) error {
	t := src.table(src.UserTbl)
	for role, names := range userRoles {
		if c := pick(t.Columns, names); c != "" {
			src.UserCols[role] = c
		}
	}
	rows, err := queryMaps(ctx, db, src.UserTbl)
	if err != nil {
		return fmt.Errorf("reading %s: %w", src.UserTbl, err)
	}
	col := src.UserCols
	for _, r := range rows {
		addr := str(r[col["address"]])
		if !strings.Contains(addr, "@") && col["domain"] != "" {
			addr += "@" + str(r[col["domain"]])
		}
		local, domain, ok := splitAddr(addr)
		if !ok {
			src.Warnings = append(src.Warnings, fmt.Sprintf("%s: skipped row with unusable address %q", src.UserTbl, addr))
			continue
		}
		a := Account{Address: local + "@" + domain, Local: local, Domain: domain,
			Name: strings.TrimSpace(str(r[col["name"]])), PasswordHash: strings.TrimSpace(str(r[col["password"]])),
			Home: str(r[col["home"]])}
		if c := col["superAdmin"]; c != "" {
			a.SuperAdmin = truthy(r[c])
		}
		if c := col["domainAdmin"]; c != "" {
			a.DomainAdmin = truthy(r[c])
		}
		if c := col["disabled"]; c != "" {
			a.Disabled = truthy(r[c])
		} else if c := col["enabled"]; c != "" {
			a.Disabled = !truthy(r[c])
		}
		if c := col["redirectTo"]; c != "" {
			a.RedirectTo = splitTargets(r[c])
		}
		if c := col["redirectOnly"]; c != "" {
			a.RedirectOnly = truthy(r[c])
		}
		if c := col["quota"]; c != "" {
			a.QuotaBytes = quotaBytes(c, r[c])
		}
		src.Accounts = append(src.Accounts, a)
	}
	sort.Slice(src.Accounts, func(i, j int) bool { return src.Accounts[i].Address < src.Accounts[j].Address })
	return nil
}

// readSideTables picks up quotas and aliases kept in tables of their own.
func (src *Source) readSideTables(ctx context.Context, db *sql.DB) error {
	idx := map[string]int{}
	for i, a := range src.Accounts {
		idx[a.Address] = i
	}
	aliases := map[string][]string{}
	for _, t := range src.Tables {
		if t.Name == src.UserTbl {
			continue
		}
		switch {
		case tableNamed(t, "quota"):
			ac, qc := pick(t.Columns, userRoles["address"]), pick(t.Columns, userRoles["quota"])
			if ac == "" || qc == "" {
				continue
			}
			rows, err := queryMaps(ctx, db, t.Name)
			if err != nil {
				return fmt.Errorf("reading %s: %w", t.Name, err)
			}
			for _, r := range rows {
				if i, ok := idx[strings.ToLower(str(r[ac]))]; ok && src.Accounts[i].QuotaBytes == 0 {
					src.Accounts[i].QuotaBytes = quotaBytes(qc, r[qc])
				}
			}
		case tableNamed(t, "alias", "redirect", "forward", "virtual"):
			sc, dc := pick(t.Columns, aliasSrcCols), pick(t.Columns, aliasDstCols)
			if sc == "" || dc == "" || sc == dc {
				continue
			}
			rows, err := queryMaps(ctx, db, t.Name)
			if err != nil {
				return fmt.Errorf("reading %s: %w", t.Name, err)
			}
			for _, r := range rows {
				l, d, ok := splitAddr(str(r[sc]))
				if !ok {
					continue
				}
				aliases[l+"@"+d] = append(aliases[l+"@"+d], splitTargets(r[dc])...)
			}
		}
	}
	for addr, targets := range aliases {
		if len(targets) > 0 {
			src.Aliases = append(src.Aliases, Alias{Address: addr, Targets: targets})
		}
	}
	sort.Slice(src.Aliases, func(i, j int) bool { return src.Aliases[i].Address < src.Aliases[j].Address })
	return nil
}

// readDomains collects the domains of the domain table (if any), of all
// accounts and aliases, and any DKIM key found for them.
func (src *Source) readDomains(ctx context.Context, db *sql.DB) {
	byName := map[string]*DomainInfo{}
	add := func(name string) *DomainInfo {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || !strings.Contains(name, ".") {
			return nil
		}
		if d := byName[name]; d != nil {
			return d
		}
		d := &DomainInfo{Name: name}
		byName[name] = d
		return d
	}
	for _, t := range src.Tables {
		if t.Name == src.UserTbl || !tableNamed(t, "domain") {
			continue
		}
		nc := pick(t.Columns, domainCols)
		if nc == "" {
			continue
		}
		kc, sc := pick(t.Columns, dkimKeyCols), pick(t.Columns, dkimSelCols)
		rows, err := queryMaps(ctx, db, t.Name)
		if err != nil {
			src.Warnings = append(src.Warnings, fmt.Sprintf("reading %s: %v", t.Name, err))
			continue
		}
		for _, r := range rows {
			d := add(str(r[nc]))
			if d == nil {
				continue
			}
			if key := str(r[kc]); kc != "" && strings.Contains(key, "PRIVATE KEY") {
				d.DKIMKey, d.DKIMSelector, d.DKIMFrom = key, strings.TrimSpace(str(r[sc])), t.Name+"."+kc
			}
		}
	}
	for _, a := range src.Accounts {
		add(a.Domain)
	}
	for _, a := range src.Aliases {
		if _, d, ok := splitAddr(a.Address); ok {
			add(d)
		}
	}
	for _, d := range byName {
		if d.DKIMKey == "" {
			d.DKIMKey, d.DKIMSelector, d.DKIMFrom = findDKIMFile(src.Dir, d.Name)
		}
		src.Domains = append(src.Domains, *d)
	}
	sort.Slice(src.Domains, func(i, j int) bool { return src.Domains[i].Name < src.Domains[j].Name })
}

// findDKIMFile looks for a PEM private key stored next to the domain's
// mailboxes. Poste.io keeps it as domains/<domain>/private with the selector
// in domains/<domain>/selector (confirmed on a live instance). Otherwise a
// file named "<selector>.key" or "<selector>.private" gives the selector.
func findDKIMFile(dir, domain string) (key, selector, from string) {
	if !filepath.IsLocal(domain) || strings.ContainsAny(domain, `/\`) { // from the source database
		return "", "", ""
	}
	base := filepath.Join(dir, "domains", domain)
	if data, ok := readSmall(filepath.Join(base, "private"), maxKeyFile); ok && strings.Contains(string(data), "PRIVATE KEY") {
		sel, _ := readSmall(filepath.Join(base, "selector"), maxKeyFile)
		return string(data), strings.TrimSpace(string(sel)), filepath.Join(base, "private")
	}
	var cands []string
	for _, pat := range []string{"dkim/*", "*.key", "*.private", "*dkim*"} {
		m, _ := filepath.Glob(filepath.Join(dir, "domains", domain, pat))
		cands = append(cands, m...)
	}
	for _, c := range cands {
		data, ok := readSmall(c, maxKeyFile)
		if !ok || !strings.Contains(string(data), "PRIVATE KEY") {
			continue
		}
		base := filepath.Base(c)
		sel := strings.TrimSuffix(strings.TrimSuffix(base, ".key"), ".private")
		if sel == base || strings.Contains(strings.ToLower(sel), "dkim") || strings.EqualFold(sel, "private") {
			sel = ""
		}
		return string(data), sel, c
	}
	return "", "", ""
}

// maxKeyFile bounds a DKIM key or selector file (a 4096-bit PEM key is ~3 KiB).
const maxKeyFile = 64 << 10

// readSmall reads a regular file (not a symlink: the key must come from the
// source, not from wherever a link points) of at most max bytes, without
// reading more than that.
func readSmall(p string, max int64) ([]byte, bool) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, false
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return nil, false
	}
	return data, true
}

// HashScheme describes a stored hash without revealing it, e.g.
// "{SHA512-CRYPT}$6$".
func HashScheme(h string) string {
	if h == "" {
		return "(none)"
	}
	prefix := ""
	if strings.HasPrefix(h, "{") {
		if end := strings.IndexByte(h, '}'); end > 0 {
			prefix, h = h[:end+1], h[end+1:]
		}
	}
	if strings.HasPrefix(h, "$") {
		if end := strings.IndexByte(h[1:], '$'); end > 0 {
			return prefix + h[:end+2]
		}
	}
	if prefix != "" {
		return prefix
	}
	return "(unrecognized)"
}

// stripScheme removes a Dovecot "{SCHEME}" prefix.
func stripScheme(h string) string {
	if strings.HasPrefix(h, "{") {
		if end := strings.IndexByte(h, '}'); end > 0 {
			return h[end+1:]
		}
	}
	return h
}

// MaildirRoot returns the Maildir of an account: <home>/Maildir if it
// exists, else <home> if it is a Maildir itself. The stored home is a path
// inside the container (/data/domains/<domain>/<user>); it is re-rooted at
// the source directory.
func (src *Source) MaildirRoot(a Account) (string, error) {
	var homes []string
	if a.Home != "" {
		h := filepath.ToSlash(a.Home)
		if i := strings.Index(h, "/domains/"); i >= 0 {
			homes = append(homes, filepath.Join(src.Dir, filepath.FromSlash(h[i+1:])))
		}
		if strings.HasPrefix(h, "/data/") {
			homes = append(homes, filepath.Join(src.Dir, filepath.FromSlash(strings.TrimPrefix(h, "/data/"))))
		}
	}
	homes = append(homes, filepath.Join(src.Dir, "domains", a.Domain, a.Local))
	for _, h := range homes {
		for _, root := range []string{filepath.Join(h, "Maildir"), h} {
			// Home, domain and local part come from the source database: a
			// "../" or a symlink must not lead the import outside -source.
			if isMaildir(root) && within(src.Dir, root) {
				return root, nil
			}
		}
	}
	return "", errNoMaildir
}

var errNoMaildir = errors.New("no Maildir found")

// within reports whether p, with symlinks resolved, is dir or below it.
func within(dir, p string) bool {
	d, err := filepath.EvalSymlinks(dir)
	if err == nil {
		d, err = filepath.Abs(d)
	}
	if err != nil {
		return false
	}
	q, err := filepath.EvalSymlinks(p)
	if err == nil {
		q, err = filepath.Abs(q)
	}
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(d, q)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}
